from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class MappedControl:
    framework: str
    control_id: str
    control_title: str
    mapping_rationale: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "MappedControl":
        return cls(
            framework=str(payload.get("framework", "")),
            control_id=str(payload.get("control_id", "")),
            control_title=str(payload.get("control_title", "")),
            mapping_rationale=str(payload.get("mapping_rationale", "")),
        )


@dataclass
class NormalizedFinding:
    finding_id: str
    title: str
    severity: str
    provider: str
    subscription_id: str
    resource_id: str
    resource_name: str
    resource_type: str
    region: str
    rule_id: str
    rule_name: str
    description: str
    remediation: str
    evidence: dict[str, Any]
    source_tool: str
    scan_profile: str
    scan_timestamp: str
    compliance_candidates: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "NormalizedFinding":
        return cls(
            finding_id=str(payload.get("finding_id", "")),
            title=str(payload.get("title", "")),
            severity=str(payload.get("severity", "")),
            provider=str(payload.get("provider", "")),
            subscription_id=str(payload.get("subscription_id", "")),
            resource_id=str(payload.get("resource_id", "")),
            resource_name=str(payload.get("resource_name", "")),
            resource_type=str(payload.get("resource_type", "")),
            region=str(payload.get("region", "")),
            rule_id=str(payload.get("rule_id", "")),
            rule_name=str(payload.get("rule_name", "")),
            description=str(payload.get("description", "")),
            remediation=str(payload.get("remediation", "")),
            evidence=dict(payload.get("evidence", {})),
            source_tool=str(payload.get("source_tool", "")),
            scan_profile=str(payload.get("scan_profile", "")),
            scan_timestamp=str(payload.get("scan_timestamp", "")),
            compliance_candidates=list(payload.get("compliance_candidates", [])),
        )


@dataclass
class MappedFinding(NormalizedFinding):
    mapped_controls: list[MappedControl] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = super().to_dict()
        payload["mapped_controls"] = [control.to_dict() for control in self.mapped_controls]
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "MappedFinding":
        finding = NormalizedFinding.from_dict(payload)
        return cls(
            **finding.to_dict(),
            mapped_controls=[
                MappedControl.from_dict(control)
                for control in payload.get("mapped_controls", [])
            ],
        )
