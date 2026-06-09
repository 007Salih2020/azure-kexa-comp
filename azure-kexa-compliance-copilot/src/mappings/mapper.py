from __future__ import annotations

from pathlib import Path

from src.mappings.control_catalog import load_catalog_rules
from src.parsers.models import MappedControl, MappedFinding, NormalizedFinding
from src.utils.paths import write_json


def map_findings(findings: list[NormalizedFinding]) -> list[MappedFinding]:
    catalog_rules = load_catalog_rules()
    mapped: list[MappedFinding] = []

    for finding in findings:
        controls: list[MappedControl] = []
        seen: set[tuple[str, str]] = set()
        for rule in catalog_rules:
            if not rule.matches(finding):
                continue
            key = (rule.framework, rule.control_id)
            if key in seen:
                continue
            seen.add(key)
            controls.append(
                MappedControl(
                    framework=rule.framework,
                    control_id=rule.control_id,
                    control_title=rule.control_title,
                    mapping_rationale=rule.render_rationale(finding),
                )
            )

        mapped.append(MappedFinding(**finding.to_dict(), mapped_controls=controls))

    return mapped


def save_mapped_findings(findings: list[MappedFinding], output_path: Path | str) -> Path:
    return write_json(output_path, [finding.to_dict() for finding in findings])
