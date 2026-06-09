from __future__ import annotations

import html
from typing import Any

from src.parsers.models import MappedFinding
from src.reports.markdown_report import collect_report_metrics


def generate_html_report(
    scan_metadata: dict[str, Any],
    findings: list[MappedFinding],
    ai_summary: dict[str, Any],
) -> str:
    metrics = collect_report_metrics(findings)

    def badge(label: str, value: int) -> str:
        return (
            "<div class='metric'>"
            f"<span class='metric-label'>{html.escape(label)}</span>"
            f"<span class='metric-value'>{value}</span>"
            "</div>"
        )

    findings_rows = "\n".join(
        [
            "<tr>"
            f"<td>{html.escape(finding.severity)}</td>"
            f"<td>{html.escape(finding.rule_name)}</td>"
            f"<td>{html.escape(finding.resource_name)}</td>"
            f"<td>{html.escape(finding.resource_type)}</td>"
            f"<td>{html.escape(', '.join(f'{c.framework} {c.control_id}' for c in finding.mapped_controls) or 'None')}</td>"
            "</tr>"
            for finding in metrics["ordered_findings"]
        ]
    )

    control_rows = "\n".join(
        [
            "<tr>"
            f"<td>{html.escape(framework)}</td>"
            f"<td>{html.escape(control_id)}</td>"
            f"<td>{html.escape(title)}</td>"
            "</tr>"
            for framework, control_id, title in metrics["unique_controls"]
        ]
    )

    remediation_blocks = "\n".join(
        [
            "<section class='priority'>"
            f"<h3>{html.escape(item.get('priority', ''))} - {html.escape(item.get('title', ''))}</h3>"
            f"<p><strong>Severity:</strong> {html.escape(item.get('severity', ''))}</p>"
            f"<p><strong>Focus Area:</strong> {html.escape(item.get('focus_area', ''))}</p>"
            "<ul>"
            + "".join(
                f"<li>{html.escape(action)}</li>"
                for action in item.get("recommended_actions", [])
            )
            + "</ul>"
            "</section>"
            for item in ai_summary.get("remediation_priorities", [])
        ]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Azure Kexa Compliance Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; background: #f5f7f9; color: #12212c; margin: 0; }}
    main {{ max-width: 1180px; margin: 0 auto; padding: 32px; }}
    h1, h2, h3 {{ color: #0f3d3e; }}
    .hero {{ background: linear-gradient(135deg, #0f766e, #164e63); color: white; padding: 24px; border-radius: 18px; }}
    .metrics {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 24px 0; }}
    .metric {{ background: white; border-radius: 16px; padding: 18px; box-shadow: 0 8px 24px rgba(0,0,0,0.08); }}
    .metric-label {{ display: block; font-size: 0.9rem; color: #52606d; }}
    .metric-value {{ font-size: 2rem; font-weight: 700; }}
    section {{ background: white; margin: 18px 0; padding: 20px; border-radius: 18px; box-shadow: 0 8px 24px rgba(0,0,0,0.06); }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ border-bottom: 1px solid #d8e1e8; text-align: left; padding: 10px; vertical-align: top; }}
    th {{ background: #edf6f5; }}
    .priority {{ border: 1px solid #d8e1e8; }}
  </style>
</head>
<body>
  <main>
    <div class="hero">
      <h1>Azure Kexa Compliance Report</h1>
      <p>Profile: {html.escape(str(scan_metadata.get("profile", "")))}</p>
      <p>Timestamp: {html.escape(str(scan_metadata.get("timestamp", "")))}</p>
      <p>Status: {html.escape(str(scan_metadata.get("status", "")))}</p>
    </div>
    <div class="metrics">
      {badge("Critical", metrics["severity_counts"].get("critical", 0))}
      {badge("High", metrics["severity_counts"].get("high", 0))}
      {badge("Medium", metrics["severity_counts"].get("medium", 0))}
      {badge("Mapped Controls", len(metrics["unique_controls"]))}
    </div>
    <section>
      <h2>Executive Summary</h2>
      <p>{html.escape(ai_summary.get("executive_summary", ""))}</p>
      <h2>Risk Summary</h2>
      <p>{html.escape(ai_summary.get("risk_summary", ""))}</p>
    </section>
    <section>
      <h2>Remediation Priorities</h2>
      {remediation_blocks}
    </section>
    <section>
      <h2>Mapped Controls</h2>
      <table>
        <thead>
          <tr><th>Framework</th><th>Control ID</th><th>Title</th></tr>
        </thead>
        <tbody>
          {control_rows}
        </tbody>
      </table>
    </section>
    <section>
      <h2>Detailed Findings</h2>
      <table>
        <thead>
          <tr><th>Severity</th><th>Rule</th><th>Resource</th><th>Type</th><th>Controls</th></tr>
        </thead>
        <tbody>
          {findings_rows}
        </tbody>
      </table>
    </section>
    <section>
      <h2>Auditor Narrative</h2>
      <p>{html.escape(ai_summary.get("auditor_narrative", ""))}</p>
      <p><strong>Raw Output:</strong> {html.escape(str(scan_metadata.get("output_path", "")))}</p>
      <p><strong>Run Directory:</strong> {html.escape(str(scan_metadata.get("run_dir", "")))}</p>
    </section>
  </main>
</body>
</html>"""
