from __future__ import annotations

from pathlib import Path

from src.ai.summarizer import generate_summary
from src.mappings.mapper import map_findings
from src.parsers.findings_parser import parse_kexa_alerts
from src.reports.csv_export import export_csv_summary
from src.reports.html_report import generate_html_report
from src.reports.markdown_report import generate_markdown_report

ROOT_DIR = Path(__file__).resolve().parents[1]


def test_report_generation_outputs_expected_sections(tmp_path: Path) -> None:
    normalized = parse_kexa_alerts(ROOT_DIR / "examples" / "sample_findings.json", scan_profile="basic")
    mapped = map_findings(normalized)
    metadata = {
        "profile": "basic",
        "timestamp": "2026-03-25T09:00:00Z",
        "status": "sample_input",
        "duration_seconds": 0.0,
        "output_path": "runs/demo/basic/raw_output.txt",
        "run_dir": "runs/demo/basic",
    }
    summary = generate_summary(mapped, metadata, client=None)

    markdown = generate_markdown_report(metadata, mapped, summary)
    html = generate_html_report(metadata, mapped, summary)
    csv_path = export_csv_summary(mapped, tmp_path / "report.csv")

    assert "Azure Kexa Compliance Report" in markdown
    assert "Remediation Priorities" in markdown
    assert "<html" in html.lower()
    assert csv_path.read_text(encoding="utf-8").startswith("finding_id,severity")
