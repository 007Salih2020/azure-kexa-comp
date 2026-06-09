from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.parsers.models import NormalizedFinding
from src.utils.config import load_structured_file, mapping_catalog_paths


def _contains_any(value: str, expected: list[str]) -> bool:
    if not expected:
        return True
    lowered = value.lower()
    return any(item.lower() in lowered for item in expected)


def _equals_any(value: str, expected: list[str]) -> bool:
    if not expected:
        return True
    lowered = value.lower()
    return lowered in {item.lower() for item in expected}


@dataclass(frozen=True)
class MatchCriteria:
    providers: list[str] = field(default_factory=list)
    rule_names: list[str] = field(default_factory=list)
    rule_name_contains: list[str] = field(default_factory=list)
    resource_types: list[str] = field(default_factory=list)
    resource_type_contains: list[str] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "MatchCriteria":
        return cls(
            providers=list(payload.get("providers", [])),
            rule_names=list(payload.get("rule_names", [])),
            rule_name_contains=list(payload.get("rule_name_contains", [])),
            resource_types=list(payload.get("resource_types", [])),
            resource_type_contains=list(payload.get("resource_type_contains", [])),
            severities=list(payload.get("severities", [])),
        )

    def matches(self, finding: NormalizedFinding) -> bool:
        if self.providers and not _equals_any(finding.provider, self.providers):
            return False
        if self.severities and not _equals_any(finding.severity, self.severities):
            return False
        if self.rule_names and not _equals_any(finding.rule_name, self.rule_names):
            return False
        if self.rule_name_contains and not _contains_any(finding.rule_name, self.rule_name_contains):
            return False
        if self.resource_types and not _equals_any(finding.resource_type, self.resource_types):
            return False
        if self.resource_type_contains and not _contains_any(
            finding.resource_type, self.resource_type_contains
        ):
            return False
        return True


@dataclass(frozen=True)
class CatalogRule:
    framework: str
    version: str
    control_id: str
    control_title: str
    mapping_rationale: str
    match: MatchCriteria

    def matches(self, finding: NormalizedFinding) -> bool:
        return self.match.matches(finding)

    def render_rationale(self, finding: NormalizedFinding) -> str:
        return self.mapping_rationale.format(
            framework=self.framework,
            control_id=self.control_id,
            control_title=self.control_title,
            rule_name=finding.rule_name,
            resource_type=finding.resource_type,
            severity=finding.severity,
        )


def load_catalog_rules(paths: list[Path] | None = None) -> list[CatalogRule]:
    paths = paths or mapping_catalog_paths()
    rules: list[CatalogRule] = []
    for path in paths:
        payload = load_structured_file(path)
        framework = str(payload["framework"])
        version = str(payload.get("version", ""))
        for entry in payload.get("mappings", []):
            rules.append(
                CatalogRule(
                    framework=framework,
                    version=version,
                    control_id=str(entry["control_id"]),
                    control_title=str(entry["control_title"]),
                    mapping_rationale=str(entry["mapping_rationale"]),
                    match=MatchCriteria.from_dict(dict(entry.get("match", {}))),
                )
            )
    return rules
