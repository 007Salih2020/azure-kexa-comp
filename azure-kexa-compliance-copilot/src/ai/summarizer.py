from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from src.ai.azure_openai_client import AzureOpenAIClient
from src.ai.remediation_writer import build_remediation_plan, enhance_remediation_plan
from src.parsers.models import MappedFinding
from src.parsers.normalizer import severity_rank
from src.utils.paths import write_json


def build_summary_facts(
    findings: Sequence[MappedFinding],
    scan_metadata: dict[str, Any],
) -> dict[str, Any]:
    severity_counts = Counter(finding.severity for finding in findings)
    resource_type_counts = Counter(finding.resource_type for finding in findings)
    control_counts = Counter(
        f"{control.framework}::{control.control_id}"
        for finding in findings
        for control in finding.mapped_controls
    )

    top_findings = sorted(
        findings,
        key=lambda finding: (-severity_rank(finding.severity), finding.rule_name, finding.resource_name),
    )[:5]

    return {
        "scan_metadata": scan_metadata,
        "finding_count": len(findings),
        "severity_counts": dict(severity_counts),
        "resource_type_counts": dict(resource_type_counts),
        "mapped_control_count": len(control_counts),
        "top_findings": [
            {
                "finding_id": finding.finding_id,
                "severity": finding.severity,
                "rule_name": finding.rule_name,
                "resource_name": finding.resource_name,
                "resource_type": finding.resource_type,
            }
            for finding in top_findings
        ],
    }


def _local_summary(
    facts: dict[str, Any],
    remediation_priorities: list[dict[str, Any]],
) -> dict[str, Any]:
    severity = facts["severity_counts"]
    critical = severity.get("critical", 0)
    high = severity.get("high", 0)
    medium = severity.get("medium", 0)
    top_resource_type = next(iter(facts["resource_type_counts"]), "resource")

    executive_summary = (
        f"The run produced {facts['finding_count']} normalized findings. "
        f"Critical: {critical}, high: {high}, medium: {medium}. "
        f"The dominant resource category is {top_resource_type}."
    )
    risk_summary = (
        "The highest-risk exposure is driven by the most severe mapped findings in this run. "
        "Prioritize internet-facing access paths, transport security gaps, and encryption weaknesses first."
    )
    auditor_narrative = (
        "This report is grounded in the supplied Kexa alert export. "
        "Normalized findings were deterministically mapped to control catalogs before summary generation. "
        "No unsupported resources, counts, or control statements were introduced."
    )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_with": "deterministic-local",
        "facts": facts,
        "executive_summary": executive_summary,
        "risk_summary": risk_summary,
        "remediation_priorities": remediation_priorities,
        "auditor_narrative": auditor_narrative,
        "coverage_notes": "Azure OpenAI was not configured or was unavailable, so a deterministic local summary was used.",
    }


def _ai_summary(
    client: AzureOpenAIClient,
    facts: dict[str, Any],
    remediation_priorities: list[dict[str, Any]],
) -> dict[str, Any]:
    system_prompt = (
        "You produce concise compliance narratives for cloud audit reporting. "
        "Use only the supplied findings, counts, controls, and remediation priorities. "
        "Do not invent any resources, counts, or control mappings. "
        "If a fact is absent, say it is unavailable. Return JSON only."
    )
    user_prompt = (
        "Return a JSON object with keys: executive_summary, risk_summary, "
        "remediation_priorities, auditor_narrative, coverage_notes.\n"
        f"Facts:\n{json.dumps(facts, indent=2)}\n"
        f"Remediation draft:\n{json.dumps(remediation_priorities, indent=2)}"
    )
    response = client.complete_json(system_prompt=system_prompt, user_prompt=user_prompt)
    response["generated_at"] = datetime.now(timezone.utc).isoformat()
    response["generated_with"] = "azure-openai"
    response["facts"] = facts
    return response


def render_summary_markdown(summary: dict[str, Any]) -> str:
    lines = [
        "# Compliance Narrative Summary",
        "",
        "## Executive Summary",
        "",
        summary.get("executive_summary", ""),
        "",
        "## Risk Summary",
        "",
        summary.get("risk_summary", ""),
        "",
        "## Remediation Priorities",
        "",
    ]

    for item in summary.get("remediation_priorities", []):
        lines.extend(
            [
                f"### {item.get('priority', '')} - {item.get('title', '')}",
                f"- Severity: {item.get('severity', '')}",
                f"- Focus area: {item.get('focus_area', '')}",
                f"- Affected resources: {item.get('affected_resources', 0)}",
            ]
        )
        for action in item.get("recommended_actions", []):
            lines.append(f"- Action: {action}")
        lines.append("")

    lines.extend(
        [
            "## Auditor Narrative",
            "",
            summary.get("auditor_narrative", ""),
            "",
            "## Coverage Notes",
            "",
            summary.get("coverage_notes", ""),
            "",
        ]
    )
    return "\n".join(lines)


def generate_summary(
    findings: list[MappedFinding],
    scan_metadata: dict[str, Any],
    *,
    client: AzureOpenAIClient | None = None,
) -> dict[str, Any]:
    facts = build_summary_facts(findings, scan_metadata)
    remediation_priorities = build_remediation_plan(findings)
    remediation_priorities = enhance_remediation_plan(client, remediation_priorities)
    if client is None:
        return _local_summary(facts, remediation_priorities)
    try:
        return _ai_summary(client, facts, remediation_priorities)
    except Exception:
        return _local_summary(facts, remediation_priorities)


def save_summary_artifacts(
    summary: dict[str, Any],
    *,
    output_json_path: Path | str,
    output_markdown_path: Path | str,
) -> tuple[Path, Path]:
    json_path = write_json(output_json_path, summary)
    markdown_path = Path(output_markdown_path)
    markdown_path.write_text(render_summary_markdown(summary), encoding="utf-8")
    return json_path, markdown_path
