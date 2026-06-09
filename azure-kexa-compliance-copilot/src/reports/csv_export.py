from __future__ import annotations

import csv
from pathlib import Path

from src.parsers.models import MappedFinding


def export_csv_summary(findings: list[MappedFinding], output_path: Path | str) -> Path:
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "finding_id",
                "severity",
                "provider",
                "rule_name",
                "resource_name",
                "resource_type",
                "subscription_id",
                "region",
                "mapped_controls",
            ],
        )
        writer.writeheader()
        for finding in findings:
            writer.writerow(
                {
                    "finding_id": finding.finding_id,
                    "severity": finding.severity,
                    "provider": finding.provider,
                    "rule_name": finding.rule_name,
                    "resource_name": finding.resource_name,
                    "resource_type": finding.resource_type,
                    "subscription_id": finding.subscription_id,
                    "region": finding.region,
                    "mapped_controls": "; ".join(
                        f"{control.framework} {control.control_id}" for control in finding.mapped_controls
                    ),
                }
            )
    return target
