from __future__ import annotations

import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from src.evidence.hashing import sha256_file
from src.utils.paths import relative_to_root


def build_manifest(
    scan_metadata: dict[str, Any],
    files: Sequence[Path],
) -> dict[str, Any]:
    return {
        "generation_timestamp": datetime.now(timezone.utc).isoformat(),
        "scan_profile": scan_metadata.get("profile", ""),
        "included_files": [
            {
                "path": relative_to_root(path),
                "sha256": sha256_file(path),
                "size_bytes": path.stat().st_size,
            }
            for path in files
        ],
        "tool_versions": {
            "python": platform.python_version(),
            "kexa_execution_mode": scan_metadata.get("execution_mode", "unknown"),
        },
    }
