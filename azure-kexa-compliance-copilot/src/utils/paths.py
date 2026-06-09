from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT_DIR = Path(__file__).resolve().parents[2]
RUNS_DIR = ROOT_DIR / "runs"
CONFIGS_DIR = ROOT_DIR / "configs"
EXAMPLES_DIR = ROOT_DIR / "examples"


def project_root() -> Path:
    return ROOT_DIR


def utc_timestamp(now: datetime | None = None) -> str:
    reference = now or datetime.now(timezone.utc)
    return reference.strftime("%Y%m%dT%H%M%SZ")


def ensure_directory(path: Path | str) -> Path:
    directory = Path(path)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def create_profile_run_dir(profile: str, timestamp: str | None = None) -> Path:
    return ensure_directory(RUNS_DIR / (timestamp or utc_timestamp()) / profile)


def list_run_directories(profile: str | None = None) -> list[Path]:
    if not RUNS_DIR.exists():
        return []

    candidates: list[Path] = []
    for timestamp_dir in RUNS_DIR.iterdir():
        if not timestamp_dir.is_dir() or timestamp_dir.name.startswith("."):
            continue
        if profile:
            profile_dir = timestamp_dir / profile
            if profile_dir.is_dir():
                candidates.append(profile_dir)
            continue
        for child in timestamp_dir.iterdir():
            if child.is_dir():
                candidates.append(child)

    return sorted(candidates, key=lambda item: item.stat().st_mtime, reverse=True)


def latest_run_directory(profile: str | None = None) -> Path | None:
    directories = list_run_directories(profile=profile)
    return directories[0] if directories else None


def relative_to_root(path: Path | str) -> str:
    resolved = Path(path).resolve()
    try:
        return str(resolved.relative_to(ROOT_DIR))
    except ValueError:
        return str(resolved)


def write_json(path: Path | str, payload: Any) -> Path:
    target = Path(path)
    ensure_directory(target.parent)
    target.write_text(json.dumps(payload, indent=2, sort_keys=False), encoding="utf-8")
    return target


def read_json(path: Path | str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_text(path: Path | str) -> str:
    return Path(path).read_text(encoding="utf-8")


def existing_files(paths: Iterable[Path | str]) -> list[Path]:
    return [Path(path) for path in paths if Path(path).exists()]
