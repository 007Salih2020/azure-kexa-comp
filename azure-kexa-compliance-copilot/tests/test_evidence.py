from __future__ import annotations

import json
from pathlib import Path

from src.evidence.bundle import create_evidence_bundle


def test_evidence_bundle_contains_manifest_and_hashes(tmp_path: Path) -> None:
    run_dir = tmp_path / "runs" / "demo" / "basic"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "raw_output.txt").write_text('{"ok": true}', encoding="utf-8")
    (run_dir / "normalized_findings.json").write_text("[]", encoding="utf-8")
    (run_dir / "mapped_findings.json").write_text("[]", encoding="utf-8")
    (run_dir / "ai_summary.json").write_text("{}", encoding="utf-8")
    (run_dir / "report.md").write_text("# report", encoding="utf-8")
    (run_dir / "report.html").write_text("<html></html>", encoding="utf-8")
    (run_dir / "report.csv").write_text("finding_id\n", encoding="utf-8")

    metadata = {
        "profile": "basic",
        "execution_mode": "sample",
    }
    bundle_dir = create_evidence_bundle(run_dir, metadata)
    manifest = json.loads((bundle_dir / "manifest.json").read_text(encoding="utf-8"))

    assert (bundle_dir / "raw_output.txt").exists()
    assert manifest["scan_profile"] == "basic"
    assert len(manifest["included_files"]) >= 1
    assert all("sha256" in file_entry for file_entry in manifest["included_files"])
