from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.parsers.models import NormalizedFinding
from src.parsers.normalizer import make_normalized_finding
from src.utils.paths import write_json


def extract_json_document(raw_text: str) -> str:
    candidate = raw_text.strip()
    if not candidate:
        raise ValueError("Raw Kexa output is empty.")
    try:
        json.loads(candidate)
        return candidate
    except json.JSONDecodeError:
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise ValueError("Unable to locate a JSON object in raw Kexa output.") from None
        sliced = candidate[start : end + 1]
        json.loads(sliced)
        return sliced


def load_raw_payload(raw_input: str | Path | dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw_input, dict):
        return raw_input
    if isinstance(raw_input, Path):
        raw_input = raw_input.read_text(encoding="utf-8")
    document = extract_json_document(str(raw_input))
    return json.loads(document)


def parse_kexa_alerts(
    raw_input: str | Path | dict[str, Any],
    *,
    scan_profile: str,
    scan_timestamp: str | None = None,
) -> list[NormalizedFinding]:
    payload = load_raw_payload(raw_input)
    timestamp = scan_timestamp or str(payload.get("timestamp") or "")
    rules = payload.get("rules", [])
    findings: list[NormalizedFinding] = []

    for rule in rules:
        rule_name = str(rule.get("name") or "unnamed-rule")
        rule_description = str(rule.get("description") or "")
        provider = str(rule.get("cloudProvider") or "unknown")
        object_name = str(rule.get("objectName") or "unknown")
        rule_level = rule.get("level")
        resources = rule.get("resources") or [{}]

        for resource in resources:
            resource_dict = resource if isinstance(resource, dict) else {"value": resource}
            findings.append(
                make_normalized_finding(
                    rule_name=rule_name,
                    rule_description=rule_description,
                    rule_level=rule_level,
                    provider=provider,
                    object_name=object_name,
                    resource=resource_dict,
                    scan_profile=scan_profile,
                    scan_timestamp=timestamp,
                )
            )

    return findings


def save_normalized_findings(findings: list[NormalizedFinding], output_path: Path | str) -> Path:
    return write_json(output_path, [finding.to_dict() for finding in findings])
