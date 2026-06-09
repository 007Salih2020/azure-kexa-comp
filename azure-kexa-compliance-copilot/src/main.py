from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.ai.azure_openai_client import AzureOpenAIClient
from src.ai.summarizer import generate_summary, save_summary_artifacts
from src.evidence.bundle import create_evidence_bundle
from src.mappings.mapper import map_findings, save_mapped_findings
from src.notifications.teams import build_teams_payload, send_teams_notification
from src.parsers.findings_parser import parse_kexa_alerts, save_normalized_findings
from src.parsers.models import MappedFinding, NormalizedFinding
from src.reports.csv_export import export_csv_summary
from src.reports.html_report import generate_html_report
from src.reports.markdown_report import generate_markdown_report
from src.runner.kexa_runner import KexaRunError, run_kexa_scan
from src.runner.profiles import profile_names
from src.utils.config import load_app_config
from src.utils.logging import configure_logging, get_logger
from src.utils.paths import (
    create_profile_run_dir,
    latest_run_directory,
    read_json,
    read_text,
    write_json,
)

LOGGER = get_logger(__name__)


def load_scan_metadata(run_dir: Path) -> dict[str, Any]:
    return read_json(run_dir / "scan_metadata.json")


def load_normalized_findings(run_dir: Path) -> list[NormalizedFinding]:
    return [NormalizedFinding.from_dict(item) for item in read_json(run_dir / "normalized_findings.json")]


def load_mapped_findings(run_dir: Path) -> list[MappedFinding]:
    return [MappedFinding.from_dict(item) for item in read_json(run_dir / "mapped_findings.json")]


def resolve_run_dir(profile: str, explicit_run_dir: str | None = None) -> Path:
    if explicit_run_dir:
        return Path(explicit_run_dir)
    latest = latest_run_directory(profile)
    if latest is None:
        raise FileNotFoundError(f"No run directory found for profile {profile}.")
    return latest


def bootstrap_run_from_raw(profile: str, raw_file: str, explicit_run_dir: str | None = None) -> Path:
    run_dir = Path(explicit_run_dir) if explicit_run_dir else create_profile_run_dir(profile)
    run_dir.mkdir(parents=True, exist_ok=True)
    raw_output_path = run_dir / "raw_output.txt"
    shutil.copyfile(raw_file, raw_output_path)
    try:
        payload = json.loads(raw_output_path.read_text(encoding="utf-8"))
        timestamp = str(payload.get("timestamp") or "")
    except json.JSONDecodeError:
        timestamp = ""
    if not timestamp:
        timestamp = datetime.now(timezone.utc).isoformat()
    metadata = {
        "timestamp": timestamp,
        "profile": profile,
        "status": "sample_input",
        "duration_seconds": 0.0,
        "output_path": str(raw_output_path),
        "stderr_path": None,
        "command_used": f"seeded-from:{raw_file}",
        "run_dir": str(run_dir),
        "execution_mode": "sample",
        "kexa_config_path": "",
        "rules_directory": "",
    }
    write_json(run_dir / "scan_metadata.json", metadata)
    return run_dir


def run_scan_stage(profile: str, args: argparse.Namespace) -> Path:
    metadata = run_kexa_scan(
        profile,
        run_dir=args.run_dir,
        execution_mode=args.execution_mode,
        timeout_seconds=args.timeout_seconds,
    )
    LOGGER.info("Scan completed in %s", metadata["run_dir"])
    return Path(metadata["run_dir"])


def normalize_stage(profile: str, run_dir: Path, raw_file: str | None = None) -> Path:
    if raw_file:
        run_dir = bootstrap_run_from_raw(profile, raw_file, str(run_dir))

    raw_output = read_text(run_dir / "raw_output.txt")
    scan_metadata = load_scan_metadata(run_dir)
    findings = parse_kexa_alerts(
        raw_output,
        scan_profile=profile,
        scan_timestamp=scan_metadata.get("timestamp"),
    )
    output_path = save_normalized_findings(findings, run_dir / "normalized_findings.json")
    LOGGER.info("Normalized findings written to %s", output_path)
    return output_path


def map_stage(run_dir: Path) -> Path:
    findings = load_normalized_findings(run_dir)
    mapped = map_findings(findings)
    output_path = save_mapped_findings(mapped, run_dir / "mapped_findings.json")
    LOGGER.info("Mapped findings written to %s", output_path)
    return output_path


def summary_stage(run_dir: Path) -> tuple[Path, Path]:
    findings = load_mapped_findings(run_dir)
    scan_metadata = load_scan_metadata(run_dir)
    client = AzureOpenAIClient.from_app_config(load_app_config())
    summary = generate_summary(findings, scan_metadata, client=client)
    paths = save_summary_artifacts(
        summary,
        output_json_path=run_dir / "ai_summary.json",
        output_markdown_path=run_dir / "summary.md",
    )
    LOGGER.info("AI summary written to %s", paths[0])
    return paths


def report_stage(run_dir: Path) -> tuple[Path, Path, Path]:
    findings = load_mapped_findings(run_dir)
    scan_metadata = load_scan_metadata(run_dir)
    ai_summary = read_json(run_dir / "ai_summary.json") if (run_dir / "ai_summary.json").exists() else generate_summary(
        findings,
        scan_metadata,
        client=None,
    )
    markdown = generate_markdown_report(scan_metadata, findings, ai_summary)
    html_report = generate_html_report(scan_metadata, findings, ai_summary)
    markdown_path = run_dir / "report.md"
    html_path = run_dir / "report.html"
    markdown_path.write_text(markdown, encoding="utf-8")
    html_path.write_text(html_report, encoding="utf-8")
    csv_path = export_csv_summary(findings, run_dir / "report.csv")
    LOGGER.info("Reports written to %s", run_dir)
    return markdown_path, html_path, csv_path


def bundle_stage(run_dir: Path) -> Path:
    scan_metadata = load_scan_metadata(run_dir)
    bundle_path = create_evidence_bundle(run_dir, scan_metadata)
    LOGGER.info("Evidence bundle written to %s", bundle_path)
    return bundle_path


def notify_stage(run_dir: Path) -> dict[str, Any]:
    findings = load_mapped_findings(run_dir)
    scan_metadata = load_scan_metadata(run_dir)
    config = load_app_config()
    report_path = str(run_dir / "report.html")
    evidence_bundle_path = str(run_dir / "evidence_bundle")
    payload = build_teams_payload(
        scan_metadata,
        findings,
        report_path=report_path,
        evidence_bundle_path=evidence_bundle_path,
    )
    result = send_teams_notification(config.teams_webhook_url, payload)
    LOGGER.info("Teams notification status: %s", result.get("status"))
    write_json(run_dir / "teams_notification.json", result)
    return result


def full_run_pipeline(args: argparse.Namespace) -> Path:
    profile = args.profile
    run_dir = Path(args.run_dir) if args.run_dir else create_profile_run_dir(profile)
    if args.raw_file:
        bootstrap_run_from_raw(profile, args.raw_file, str(run_dir))
    else:
        metadata = run_kexa_scan(
            profile,
            run_dir=str(run_dir),
            execution_mode=args.execution_mode,
            timeout_seconds=args.timeout_seconds,
        )
        run_dir = Path(metadata["run_dir"])

    normalize_stage(profile, run_dir)
    map_stage(run_dir)
    summary_stage(run_dir)
    report_stage(run_dir)
    bundle_stage(run_dir)
    if not args.skip_notify:
        notify_stage(run_dir)
    return run_dir


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Azure Kexa Compliance Copilot")
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_common_arguments(subparser: argparse.ArgumentParser, *, include_scan_args: bool = False) -> None:
        subparser.add_argument("--profile", choices=profile_names(), default="basic")
        subparser.add_argument("--run-dir")
        subparser.add_argument("--raw-file")
        if include_scan_args:
            subparser.add_argument(
                "--execution-mode",
                choices=["auto", "local", "docker"],
                default="auto",
            )
            subparser.add_argument("--timeout-seconds", type=int)

    for command_name, profile in {
        "run-basic-scan": "basic",
        "run-cis-scan": "cis",
        "run-orphaned-scan": "orphaned",
    }.items():
        sub = subparsers.add_parser(command_name)
        sub.set_defaults(profile=profile)
        sub.add_argument("--run-dir")
        sub.add_argument("--execution-mode", choices=["auto", "local", "docker"], default="auto")
        sub.add_argument("--timeout-seconds", type=int)

    normalize_parser = subparsers.add_parser("normalize")
    add_common_arguments(normalize_parser)

    map_parser = subparsers.add_parser("map-controls")
    add_common_arguments(map_parser)

    report_parser = subparsers.add_parser("report")
    add_common_arguments(report_parser)

    notify_parser = subparsers.add_parser("notify")
    add_common_arguments(notify_parser)

    bundle_parser = subparsers.add_parser("bundle-evidence")
    add_common_arguments(bundle_parser)

    full_run = subparsers.add_parser("full-run")
    add_common_arguments(full_run, include_scan_args=True)
    full_run.add_argument("--skip-notify", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    configure_logging()
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command.startswith("run-") and args.command.endswith("-scan"):
            run_dir = run_scan_stage(args.profile, args)
            print(run_dir)
            return 0

        if args.command == "normalize":
            run_dir = resolve_run_dir(args.profile, args.run_dir)
            normalize_stage(args.profile, run_dir, args.raw_file)
            print(run_dir / "normalized_findings.json")
            return 0

        if args.command == "map-controls":
            run_dir = resolve_run_dir(args.profile, args.run_dir)
            map_stage(run_dir)
            print(run_dir / "mapped_findings.json")
            return 0

        if args.command == "report":
            run_dir = resolve_run_dir(args.profile, args.run_dir)
            if not (run_dir / "mapped_findings.json").exists():
                map_stage(run_dir)
            if not (run_dir / "ai_summary.json").exists():
                summary_stage(run_dir)
            report_stage(run_dir)
            print(run_dir / "report.html")
            return 0

        if args.command == "notify":
            run_dir = resolve_run_dir(args.profile, args.run_dir)
            notify_stage(run_dir)
            print(run_dir / "teams_notification.json")
            return 0

        if args.command == "bundle-evidence":
            run_dir = resolve_run_dir(args.profile, args.run_dir)
            bundle_stage(run_dir)
            print(run_dir / "evidence_bundle")
            return 0

        if args.command == "full-run":
            run_dir = full_run_pipeline(args)
            print(run_dir)
            return 0

        parser.error(f"Unsupported command: {args.command}")
    except (FileNotFoundError, ValueError, KexaRunError) as exc:
        LOGGER.error(str(exc))
        return 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
