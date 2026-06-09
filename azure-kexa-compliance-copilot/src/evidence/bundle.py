from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from src.evidence.manifest import build_manifest
from src.utils.paths import existing_files, write_json


DEFAULT_BUNDLE_FILES = [
    "raw_output.txt",
    "stderr.txt",
    "scan_metadata.json",
    "kexa_config.json",
    "normalized_findings.json",
    "mapped_findings.json",
    "ai_summary.json",
    "summary.md",
    "report.md",
    "report.html",
    "report.csv",
]


def create_evidence_bundle(run_dir: Path | str, scan_metadata: dict[str, Any]) -> Path:
    source_run_dir = Path(run_dir)
    bundle_dir = source_run_dir / "evidence_bundle"
    bundle_dir.mkdir(parents=True, exist_ok=True)

    copied_files: list[Path] = []
    for source in existing_files(source_run_dir / name for name in DEFAULT_BUNDLE_FILES):
        destination = bundle_dir / source.name
        shutil.copy2(source, destination)
        copied_files.append(destination)

    manifest = build_manifest(scan_metadata, copied_files)
    manifest_path = write_json(bundle_dir / "manifest.json", manifest)
    copied_files.append(manifest_path)
    return bundle_dir
