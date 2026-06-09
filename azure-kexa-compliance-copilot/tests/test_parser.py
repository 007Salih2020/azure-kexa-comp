from __future__ import annotations

from pathlib import Path

from src.parsers.findings_parser import parse_kexa_alerts

ROOT_DIR = Path(__file__).resolve().parents[1]


def test_parse_sample_findings_into_normalized_records() -> None:
    findings = parse_kexa_alerts(
        ROOT_DIR / "examples" / "sample_findings.json",
        scan_profile="basic",
    )

    assert len(findings) == 4
    assert {finding.severity for finding in findings} == {"critical", "high", "medium"}
    assert findings[0].provider == "azure"
    assert findings[0].resource_id.startswith("/subscriptions/")


def test_finding_identifier_is_stable_for_same_input() -> None:
    first = parse_kexa_alerts(ROOT_DIR / "examples" / "sample_findings.json", scan_profile="basic")
    second = parse_kexa_alerts(ROOT_DIR / "examples" / "sample_findings.json", scan_profile="basic")

    assert [item.finding_id for item in first] == [item.finding_id for item in second]
