from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections import Counter
from typing import Any, Sequence

from src.parsers.models import MappedFinding


def severity_counts(findings: Sequence[MappedFinding]) -> dict[str, int]:
    counts = Counter(finding.severity for finding in findings)
    return {
        "critical": counts.get("critical", 0),
        "high": counts.get("high", 0),
        "medium": counts.get("medium", 0),
        "low": counts.get("low", 0),
    }


def build_teams_payload(
    scan_metadata: dict[str, Any],
    findings: Sequence[MappedFinding],
    *,
    report_path: str,
    evidence_bundle_path: str,
) -> dict[str, Any]:
    counts = severity_counts(findings)
    return {
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "summary": f"Kexa compliance run {scan_metadata.get('profile', 'unknown')}",
        "themeColor": "B22222" if counts["critical"] else "2F855A",
        "title": f"Azure Kexa Compliance Copilot - {scan_metadata.get('profile', 'unknown')}",
        "sections": [
            {
                "facts": [
                    {"name": "Profile", "value": str(scan_metadata.get("profile", ""))},
                    {"name": "Timestamp", "value": str(scan_metadata.get("timestamp", ""))},
                    {"name": "Critical", "value": str(counts["critical"])},
                    {"name": "High", "value": str(counts["high"])},
                    {"name": "Medium", "value": str(counts["medium"])},
                    {"name": "Report", "value": report_path},
                    {"name": "Evidence Bundle", "value": evidence_bundle_path},
                ],
                "text": "Compliance artifacts are ready for engineering and audit review.",
            }
        ],
    }


def send_teams_notification(webhook_url: str, payload: dict[str, Any], timeout_seconds: int = 10) -> dict[str, Any]:
    if not webhook_url:
        return {"status": "skipped", "reason": "TEAMS_WEBHOOK_URL is not configured."}

    request = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            status_code = response.getcode()
        return {"status": "sent", "status_code": status_code}
    except urllib.error.URLError as exc:
        return {"status": "failed", "reason": str(exc)}
