from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

from src.parsers.models import NormalizedFinding

SEVERITY_ORDER = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


def slugify(value: str) -> str:
    collapsed = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower())
    return collapsed.strip("-") or "unknown"


def normalize_severity(value: Any) -> str:
    numeric_map = {
        0: "low",
        1: "medium",
        2: "high",
        3: "critical",
    }
    if isinstance(value, int):
        return numeric_map.get(value, "medium")

    text = str(value or "").strip().lower()
    text_map = {
        "info": "low",
        "informational": "low",
        "warning": "medium",
        "warn": "medium",
        "error": "high",
        "fatal": "critical",
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
    }
    return text_map.get(text, "medium")


def severity_rank(value: str) -> int:
    return SEVERITY_ORDER.get(normalize_severity(value), 1)


def to_jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): to_jsonable(inner) for key, inner in value.items()}
    if isinstance(value, list):
        return [to_jsonable(item) for item in value]
    if isinstance(value, tuple):
        return [to_jsonable(item) for item in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if hasattr(value, "__dict__"):
        return to_jsonable(vars(value))
    return value


def _canonical_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def first_present(resource: dict[str, Any], keys: list[str]) -> str:
    if not isinstance(resource, dict):
        return ""
    canonical = {_canonical_key(key): value for key, value in resource.items()}
    for name in keys:
        key = _canonical_key(name)
        value = canonical.get(key)
        if value is None:
            continue
        if isinstance(value, (dict, list)):
            continue
        text = str(value).strip()
        if text:
            return text
    return ""


def derive_resource_id(resource: dict[str, Any], fallback: str) -> str:
    return first_present(
        resource,
        [
            "resource_id",
            "resourceId",
            "id",
            "armId",
            "uri",
            "url",
            "name",
        ],
    ) or fallback


def derive_resource_name(resource: dict[str, Any], fallback: str) -> str:
    return first_present(
        resource,
        [
            "resource_name",
            "resourceName",
            "name",
            "displayName",
            "hostname",
            "vmName",
        ],
    ) or fallback


def derive_resource_type(resource: dict[str, Any], fallback: str) -> str:
    return first_present(
        resource,
        [
            "resource_type",
            "resourceType",
            "type",
            "kind",
        ],
    ) or fallback


def derive_region(resource: dict[str, Any]) -> str:
    return first_present(resource, ["region", "location", "zone", "geography"])


def derive_subscription_id(resource: dict[str, Any]) -> str:
    return first_present(resource, ["subscription_id", "subscriptionId", "subscription"])


def stable_hash(*parts: str) -> str:
    joined = "::".join(part.strip() for part in parts if part)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def infer_compliance_candidates(rule_name: str, description: str, resource_type: str) -> list[str]:
    corpus = " ".join([rule_name.lower(), description.lower(), resource_type.lower()])
    candidates: list[str] = []
    if any(keyword in corpus for keyword in ["azure", "microsoft.", "storage", "nsg", "vm"]):
        candidates.extend(
            [
                "CIS Azure Foundations Benchmark",
                "Azure Security Benchmark",
                "ISO 27001",
            ]
        )
    if any(keyword in corpus for keyword in ["encrypt", "https", "tls"]):
        candidates.append("Cryptography")
    if any(keyword in corpus for keyword in ["nsg", "public ip", "network"]):
        candidates.append("Network Security")
    if "orphaned" in corpus or "unused" in corpus:
        candidates.append("Asset Inventory")
    seen: set[str] = set()
    ordered: list[str] = []
    for candidate in candidates:
        if candidate not in seen:
            seen.add(candidate)
            ordered.append(candidate)
    return ordered


def make_normalized_finding(
    *,
    rule_name: str,
    rule_description: str,
    rule_level: Any,
    provider: str,
    object_name: str,
    resource: dict[str, Any],
    scan_profile: str,
    scan_timestamp: str,
    source_tool: str = "kexa",
) -> NormalizedFinding:
    resource_id = derive_resource_id(resource, fallback=object_name)
    resource_name = derive_resource_name(resource, fallback=resource_id.split("/")[-1])
    resource_type = derive_resource_type(resource, fallback=object_name)
    severity = normalize_severity(rule_level)
    rule_id = slugify(rule_name)
    finding_id = stable_hash(scan_profile, scan_timestamp, rule_id, resource_id)
    remediation = first_present(resource, ["remediation", "recommendation", "guidance"])

    return NormalizedFinding(
        finding_id=finding_id,
        title=rule_name,
        severity=severity,
        provider=str(provider or "unknown"),
        subscription_id=derive_subscription_id(resource),
        resource_id=resource_id,
        resource_name=resource_name,
        resource_type=resource_type,
        region=derive_region(resource),
        rule_id=rule_id,
        rule_name=rule_name,
        description=rule_description,
        remediation=remediation,
        evidence={
            "rule": {
                "name": rule_name,
                "description": rule_description,
                "object_name": object_name,
                "level": rule_level,
            },
            "resource_snapshot": to_jsonable(resource),
        },
        source_tool=source_tool,
        scan_profile=scan_profile,
        scan_timestamp=scan_timestamp,
        compliance_candidates=infer_compliance_candidates(rule_name, rule_description, resource_type),
    )


def serialize_findings(findings: list[NormalizedFinding]) -> list[dict[str, Any]]:
    return [finding.to_dict() for finding in findings]


def findings_to_json(findings: list[NormalizedFinding]) -> str:
    return json.dumps(serialize_findings(findings), indent=2)
