from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Sequence

from src.ai.azure_openai_client import AzureOpenAIClient
from src.parsers.models import MappedFinding
from src.parsers.normalizer import severity_rank


def _humanize_rule_name(rule_name: str) -> str:
    cleaned = rule_name.replace("-", " ").replace("_", " ").strip()
    return cleaned[:1].upper() + cleaned[1:] if cleaned else "Remediation action"


def build_remediation_plan(findings: Sequence[MappedFinding], limit: int = 5) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str, str], list[MappedFinding]] = defaultdict(list)
    for finding in findings:
        grouped[(finding.severity, finding.rule_name, finding.resource_type)].append(finding)

    ordered = sorted(
        grouped.items(),
        key=lambda item: (
            -severity_rank(item[0][0]),
            -len(item[1]),
            item[0][1],
        ),
    )

    plan: list[dict[str, Any]] = []
    for index, ((severity, rule_name, resource_type), grouped_findings) in enumerate(ordered[:limit], start=1):
        mapped_controls = sorted(
            {
                f"{control.framework} {control.control_id}"
                for finding in grouped_findings
                for control in finding.mapped_controls
            }
        )
        plan.append(
            {
                "priority": f"P{index}",
                "severity": severity,
                "title": _humanize_rule_name(rule_name),
                "focus_area": resource_type,
                "affected_resources": len(grouped_findings),
                "recommended_actions": [
                    f"Review all affected {resource_type} resources against the failing rule condition.",
                    "Implement the corrective change in Azure Policy or infrastructure-as-code where possible.",
                    "Re-run the same Kexa profile and attach the refreshed evidence bundle to the remediation record.",
                ],
                "mapped_controls": mapped_controls,
                "supporting_findings": [finding.finding_id for finding in grouped_findings],
            }
        )
    return plan


def enhance_remediation_plan(
    client: AzureOpenAIClient | None,
    plan: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if client is None or not plan:
        return plan

    system_prompt = (
        "You rewrite remediation plans for enterprise cloud compliance. "
        "Do not invent counts, resources, controls, actions, or priorities. "
        "Keep the output grounded in the supplied JSON and return JSON only."
    )
    user_prompt = (
        "Rewrite the titles and recommended_actions for clarity while preserving all facts.\n"
        "Return a JSON object with one key named remediation_priorities.\n"
        f"Input JSON:\n{json.dumps(plan, indent=2)}"
    )

    try:
        response = client.complete_json(system_prompt=system_prompt, user_prompt=user_prompt)
        enhanced = response.get("remediation_priorities", [])
        if not isinstance(enhanced, list):
            return plan
        return [
            {
                **original,
                "title": str(updated.get("title", original["title"])),
                "recommended_actions": list(updated.get("recommended_actions", original["recommended_actions"])),
            }
            for original, updated in zip(plan, enhanced, strict=False)
        ] + plan[len(enhanced) :]
    except Exception:
        return plan
