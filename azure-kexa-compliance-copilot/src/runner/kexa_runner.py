from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.runner.profiles import get_profile
from src.utils.config import AppConfig, ProfileConfig, load_app_config, load_profile_config
from src.utils.logging import get_logger
from src.utils.paths import ROOT_DIR, create_profile_run_dir, ensure_directory, write_json

LOGGER = get_logger(__name__)


class KexaRunError(RuntimeError):
    pass


@dataclass
class ScanMetadata:
    timestamp: str
    profile: str
    status: str
    duration_seconds: float
    output_path: str
    stderr_path: str | None
    command_used: str
    run_dir: str
    execution_mode: str
    kexa_config_path: str
    rules_directory: str
    image_used: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "profile": self.profile,
            "status": self.status,
            "duration_seconds": round(self.duration_seconds, 3),
            "output_path": self.output_path,
            "stderr_path": self.stderr_path,
            "command_used": self.command_used,
            "run_dir": self.run_dir,
            "execution_mode": self.execution_mode,
            "kexa_config_path": self.kexa_config_path,
            "rules_directory": self.rules_directory,
            "image_used": self.image_used,
        }


def _resolve_run_directory(profile: str, run_dir: str | Path | None) -> Path:
    if run_dir:
        return ensure_directory(Path(run_dir))
    return create_profile_run_dir(profile)


def _local_kexa_available(app_config: AppConfig) -> bool:
    if not app_config.kexa_workdir:
        return False
    workdir = Path(app_config.kexa_workdir)
    return workdir.exists() and (workdir / "Kexa" / "main.ts").exists() and bool(shutil.which("bun"))


def _docker_available() -> bool:
    return bool(shutil.which("docker"))


def _resolve_execution_mode(mode: str, app_config: AppConfig) -> str:
    requested = mode.lower()
    if requested == "local":
        if not _local_kexa_available(app_config):
            raise KexaRunError("Local Kexa execution requested but bun or the Kexa source tree is missing.")
        return "local"
    if requested == "docker":
        if not _docker_available():
            raise KexaRunError("Docker execution requested but docker is not available.")
        return "docker"
    if _local_kexa_available(app_config):
        return "local"
    if _docker_available():
        return "docker"
    raise KexaRunError(
        "Neither local Kexa execution nor Docker is available. "
        "Set KEXA_WORKDIR with bun installed or make docker available."
    )


def _build_base_environment(app_config: AppConfig, rules_dir: Path, output_dir: Path, kexa_config: Path) -> dict[str, str]:
    env = os.environ.copy()
    env.update(app_config.azure_environment_for_kexa())
    env["RULESDIRECTORY"] = str(rules_dir)
    env["SPECIALCONFIG"] = str(kexa_config)
    env["OUTPUT"] = str(output_dir)
    return env


def _rule_file_has_entries(rule_path: Path) -> bool:
    try:
        content = rule_path.read_text(encoding="utf-8")
    except OSError:
        return False

    saw_rules_section = False
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "rules:":
            saw_rules_section = True
            continue
        if saw_rules_section and stripped.startswith("- name:"):
            return True
    return False


def _rule_directory_candidates(app_config: AppConfig, profile_config: ProfileConfig) -> list[Path]:
    candidates = [
        profile_config.rules_path,
        ROOT_DIR / "configs" / "kexa" / profile_config.profile / "rules",
    ]
    if app_config.kexa_workdir:
        candidates.append(Path(app_config.kexa_workdir) / "rules")

    ordered: list[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        ordered.append(resolved)
    return ordered


def _prepare_rules_directory(app_config: AppConfig, profile_config: ProfileConfig, run_dir: Path) -> Path:
    configured_rules_dir = profile_config.rules_path
    if not configured_rules_dir.exists():
        raise KexaRunError(f"Configured Kexa rules directory does not exist: {configured_rules_dir}")

    if not profile_config.rule_files:
        return configured_rules_dir

    staged_rules_dir = run_dir / "resolved_rules"
    if staged_rules_dir.exists():
        shutil.rmtree(staged_rules_dir)
    ensure_directory(staged_rules_dir)

    for rule_file in profile_config.rule_files:
        valid_source: Path | None = None
        attempted_locations: list[str] = []
        invalid_locations: list[str] = []
        for candidate_dir in _rule_directory_candidates(app_config, profile_config):
            candidate_path = candidate_dir / rule_file
            attempted_locations.append(str(candidate_path))
            if not candidate_path.exists():
                continue
            if _rule_file_has_entries(candidate_path):
                valid_source = candidate_path
                break
            invalid_locations.append(str(candidate_path))

        if valid_source is None:
            details = (
                f" Attempted: {', '.join(attempted_locations)}."
                if attempted_locations
                else ""
            )
            invalid_note = (
                f" Invalid rule file(s): {', '.join(invalid_locations)}."
                if invalid_locations
                else ""
            )
            raise KexaRunError(
                f"Unable to resolve a valid Kexa rule file for profile {profile_config.profile!r}: "
                f"{rule_file}.{invalid_note}{details}"
            )

        shutil.copy2(valid_source, staged_rules_dir / rule_file)

    return staged_rules_dir


def _build_local_command(
    app_config: AppConfig,
    profile_config: ProfileConfig,
    environment: dict[str, str],
) -> tuple[list[str], Path, dict[str, str]]:
    command = ["bun", "run", "./Kexa/main.ts", *profile_config.extra_args]
    return command, Path(app_config.kexa_workdir), environment


def _build_docker_command(
    app_config: AppConfig,
    profile_config: ProfileConfig,
    run_dir: Path,
    rules_dir: Path,
    output_dir: Path,
    kexa_config: Path,
    image: str,
) -> tuple[list[str], Path, dict[str, str]]:
    container_rules_dir = Path("/app/rules")
    container_output_dir = Path("/app/output")
    container_config = Path("/tmp/kexa-config.json")
    env = os.environ.copy()
    env.update(app_config.azure_environment_for_kexa())

    command = [
        "docker",
        "run",
        "--rm",
        "-i",
        "-v",
        f"{rules_dir.resolve()}:{container_rules_dir}:ro",
        "-v",
        f"{output_dir.resolve()}:{container_output_dir}",
        "-v",
        f"{kexa_config.resolve()}:{container_config}:ro",
        "-e",
        f"RULESDIRECTORY={container_rules_dir}",
        "-e",
        f"SPECIALCONFIG={container_config}",
        "-e",
        f"OUTPUT={container_output_dir}",
    ]
    for key, value in app_config.azure_environment_for_kexa().items():
        if value:
            command.extend(["-e", key])
    command.extend([image, "bun", "run", "Kexa/main.ts", *profile_config.extra_args])
    return command, run_dir, env


def _docker_image_candidates(app_config: AppConfig) -> list[str]:
    candidates = [app_config.kexa_image, "kexa/kexa:latest", "ghcr.io/kexa-io/kexa:latest"]
    seen: set[str] = set()
    ordered: list[str] = []
    for image in candidates:
        if image and image not in seen:
            seen.add(image)
            ordered.append(image)
    return ordered


def _is_registry_access_failure(stderr_value: str) -> bool:
    lowered = stderr_value.lower()
    return any(
        marker in lowered
        for marker in [
            "unable to find image",
            "pull access denied",
            "manifest unknown",
            "head \"https://ghcr.io",
            "denied",
        ]
    )


def _timestamp_for_run_directory(run_dir: Path) -> str:
    parent_name = run_dir.parent.name
    if run_dir.parent.name == "runs":
        return ""
    if len(parent_name) >= 8 and "T" in parent_name:
        return parent_name
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


def run_kexa_scan(
    profile: str,
    run_dir: str | Path | None = None,
    *,
    execution_mode: str = "auto",
    timeout_seconds: int | None = None,
    app_config: AppConfig | None = None,
) -> dict[str, Any]:
    get_profile(profile)
    app_config = app_config or load_app_config()
    profile_config = load_profile_config(profile)

    resolved_run_dir = _resolve_run_directory(profile, run_dir)
    output_dir = ensure_directory(resolved_run_dir / "kexa_output")
    raw_output_path = resolved_run_dir / "raw_output.txt"
    stderr_path = resolved_run_dir / "stderr.txt"
    metadata_path = resolved_run_dir / "scan_metadata.json"
    kexa_config_path = resolved_run_dir / "kexa_config.json"
    rules_dir = _prepare_rules_directory(app_config, profile_config, resolved_run_dir)

    write_json(kexa_config_path, profile_config.special_config)

    mode = _resolve_execution_mode(execution_mode, app_config)
    base_environment = _build_base_environment(app_config, rules_dir, output_dir, kexa_config_path)

    image_used: str | None = None

    if mode == "local":
        command, working_directory, environment = _build_local_command(
            app_config,
            profile_config,
            base_environment,
        )
    else:
        command = []
        working_directory = resolved_run_dir
        environment = os.environ.copy()

    LOGGER.info("Running Kexa profile %s using %s mode.", profile, mode)
    started = time.monotonic()
    stderr_value = ""
    stdout_value = ""
    timeout = timeout_seconds or app_config.kexa_default_timeout_seconds

    try:
        if mode == "docker":
            last_result: subprocess.CompletedProcess[str] | None = None
            for image in _docker_image_candidates(app_config):
                command, working_directory, environment = _build_docker_command(
                    app_config,
                    profile_config,
                    resolved_run_dir,
                    rules_dir,
                    output_dir,
                    kexa_config_path,
                    image,
                )
                result = subprocess.run(
                    command,
                    cwd=working_directory,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
                last_result = result
                stdout_value = result.stdout or ""
                stderr_value = result.stderr or ""
                image_used = image
                if result.returncode == 0:
                    break
                if not _is_registry_access_failure(stderr_value):
                    break
            if last_result is None:
                raise KexaRunError("Docker execution was selected but no Kexa image could be attempted.")
            result = last_result
        else:
            result = subprocess.run(
                command,
                cwd=working_directory,
                env=environment,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            stdout_value = result.stdout or ""
            stderr_value = result.stderr or ""

        raw_output_path.write_text(stdout_value, encoding="utf-8")
        stderr_path.write_text(stderr_value, encoding="utf-8")
        status = "completed" if result.returncode == 0 else "failed"
        duration = time.monotonic() - started
        metadata = ScanMetadata(
            timestamp=_timestamp_for_run_directory(resolved_run_dir),
            profile=profile,
            status=status,
            duration_seconds=duration,
            output_path=str(raw_output_path),
            stderr_path=str(stderr_path) if stderr_value else None,
            command_used=" ".join(command),
            run_dir=str(resolved_run_dir),
            execution_mode=mode,
            kexa_config_path=str(kexa_config_path),
            rules_directory=str(rules_dir),
            image_used=image_used,
        )
        write_json(metadata_path, metadata.to_dict())
        if result.returncode != 0:
            raise KexaRunError(
                f"Kexa scan failed for profile {profile}. Inspect {stderr_path} for details."
            )
        return metadata.to_dict()
    except subprocess.TimeoutExpired as exc:
        stdout_value = exc.stdout or ""
        stderr_value = exc.stderr or ""
        raw_output_path.write_text(stdout_value, encoding="utf-8")
        stderr_path.write_text(stderr_value, encoding="utf-8")
        duration = time.monotonic() - started
        metadata = ScanMetadata(
            timestamp=_timestamp_for_run_directory(resolved_run_dir),
            profile=profile,
            status="timed_out",
            duration_seconds=duration,
            output_path=str(raw_output_path),
            stderr_path=str(stderr_path),
            command_used=" ".join(command),
            run_dir=str(resolved_run_dir),
            execution_mode=mode,
            kexa_config_path=str(kexa_config_path),
            rules_directory=str(rules_dir),
            image_used=image_used,
        )
        write_json(metadata_path, metadata.to_dict())
        raise KexaRunError(
            f"Kexa scan timed out after {timeout} seconds for profile {profile}."
        ) from exc
