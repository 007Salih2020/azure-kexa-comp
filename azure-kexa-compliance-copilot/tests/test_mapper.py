from __future__ import annotations

from pathlib import Path

from src.mappings.mapper import map_findings
from src.parsers.findings_parser import parse_kexa_alerts

ROOT_DIR = Path(__file__).resolve().parents[1]


def test_mappings_attach_controls_to_sample_findings() -> None:
    normalized = parse_kexa_alerts(ROOT_DIR / "examples" / "sample_findings.json", scan_profile="basic")
    mapped = map_findings(normalized)

    assert len(mapped) == 4
    nsg_finding = next(item for item in mapped if item.rule_name == "nsg-allows-internet-to-management-ports")
    assert any(control.control_id == "6.1" for control in nsg_finding.mapped_controls)
    assert any(control.framework == "Azure Security Benchmark" for control in nsg_finding.mapped_controls)


def test_each_sample_finding_has_at_least_one_control_mapping() -> None:
    normalized = parse_kexa_alerts(ROOT_DIR / "examples" / "sample_findings.json", scan_profile="basic")
    mapped = map_findings(normalized)

    assert all(finding.mapped_controls for finding in mapped)
