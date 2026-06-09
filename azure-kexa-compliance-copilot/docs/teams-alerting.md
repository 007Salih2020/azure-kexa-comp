# Teams Alerting

## Purpose

Send a concise compliance signal to engineering or governance channels after a run completes.

## Payload Contents

- scan profile
- run timestamp
- critical, high, and medium counts
- local report path
- local evidence bundle path

## Delivery Model

- The notification module posts a MessageCard-compatible JSON payload to `TEAMS_WEBHOOK_URL`.
- Missing webhook configuration is treated as a non-fatal condition.
- HTTP failures are surfaced in logs and the CLI return path.

## Operational Recommendation

- Use Teams notifications for summary routing only.
- Treat the generated report and evidence bundle as the authoritative artifacts.
- Keep long-form analysis in the report, not in the webhook payload.
