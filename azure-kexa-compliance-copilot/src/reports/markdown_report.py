from __future__ import annotations

from collections import Counter
from typing import Any, Sequence

from src.parsers.models import MappedFinding
from src.parsers.normalizer import severity_rank


def collect_report_metrics(findings: Sequence[MappedFinding]) -> dict[str, Any]:
    severity_counts = Counter(finding.severity for finding in findings)
    resource_type_counts = Counter(finding.resource_type for finding in findings)
    control_counts = Counter(
        f"{control.framework}::{control.control_id}"
        for finding in findings
        for control in finding.mapped_controls
    )
    unique_controls = sorted(
        {
            (control.framework, control.control_id, control.control_title)
            for finding in findings
            for control in finding.mapped_controls
        }
    )
    ordered_findings = sorted(
        findings,
        key=lambda finding: (-severity_rank(finding.severity), finding.rule_name, finding.resource_name),
    )
    return {
        "severity_counts": dict(severity_counts),
        "resource_type_counts": dict(resource_type_counts),
        "control_counts": dict(control_counts),
        "unique_controls": unique_controls,
        "ordered_findings": ordered_findings,
    }


def generate_markdown_report(
    scan_metadata: dict[str, Any],
    findings: list[MappedFinding],
    ai_summary: dict[str, Any],
) -> str:
    metrics = collect_report_metrics(findings)
    lines = [
        "# Azure Kexa Compliance Report",
        "",
        "## Scan Metadata",
        "",
        f"- Profile: {scan_metadata.get('profile', '')}",
        f"- Timestamp: {scan_metadata.get('timestamp', '')}",
        f"- Status: {scan_metadata.get('status', '')}",
        f"- Duration Seconds: {scan_metadata.get('duration_seconds', '')}",
        f"- Raw Output: {scan_metadata.get('output_path', '')}",
        "",
        "## Executive Summary",
        "",
        ai_summary.get("executive_summary", ""),
        "",
        "## Risk Summary",
        "",
        ai_summary.get("risk_summary", ""),
        "",
        "## Findings By Severity",
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    for severity in ["critical", "high", "medium", "low"]:
        lines.append(f"| {severity} | {metrics['severity_counts'].get(severity, 0)} |")

    lines.extend(
        [
            "",
            "## Findings By Resource Type",
            "",
            "| Resource Type | Count |",
            "| --- | --- |",
        ]
    )
    for resource_type, count in sorted(metrics["resource_type_counts"].items()):
        lines.append(f"| {resource_type} | {count} |")

    lines.extend(
        [
            "",
            "## Remediation Priorities",
            "",
        ]
    )
    for item in ai_summary.get("remediation_priorities", []):
        lines.extend(
            [
                f"### {item.get('priority', '')} - {item.get('title', '')}",
                f"- Severity: {item.get('severity', '')}",
                f"- Focus Area: {item.get('focus_area', '')}",
                f"- Affected Resources: {item.get('affected_resources', 0)}",
            ]
        )
        for action in item.get("recommended_actions", []):
            lines.append(f"- Action: {action}")
        lines.append("")

    lines.extend(
        [
            "## Mapped Controls",
            "",
            "| Framework | Control ID | Title |",
            "| --- | --- | --- |",
        ]
    )
    for framework, control_id, title in metrics["unique_controls"]:
        lines.append(f"| {framework} | {control_id} | {title} |")

    lines.extend(
        [
            "",
            "## Detailed Findings",
            "",
            "| Severity | Rule | Resource | Type | Controls |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for finding in metrics["ordered_findings"]:
        controls = ", ".join(
            f"{control.framework} {control.control_id}" for control in finding.mapped_controls
        ) or "None"
        lines.append(
            f"| {finding.severity} | {finding.rule_name} | {finding.resource_name} | "
            f"{finding.resource_type} | {controls} |"
        )

    lines.extend(
        [
            "",
            "## Auditor Narrative",
            "",
            ai_summary.get("auditor_narrative", ""),
            "",
            "## Appendix",
            "",
            f"- Raw evidence path: {scan_metadata.get('output_path', '')}",
            f"- Stderr path: {scan_metadata.get('stderr_path', '') or 'N/A'}",
            f"- Run directory: {scan_metadata.get('run_dir', '')}",
            "",
        ]
    )
    return "\n".join(lines)
