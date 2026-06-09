# Threat Model

## Secrets Handling

- Azure, Azure OpenAI, and Teams secrets are read only from environment variables.
- The runner never stores secret values in command strings or metadata.
- `scan_metadata.json` captures file paths and execution mode, not secret payloads.

## Supply Chain Considerations

- Kexa remains an external dependency and can be sourced from the local repository or a container image.
- CI installs Python dependencies from `requirements.txt`; production environments should pin and review versions.
- The Dockerfile is minimal and uses the official Python base image.

## Command Execution Risks

- The runner supports only two execution paths: local Kexa via `bun` or Docker.
- Timeouts are enforced during scan execution.
- Failures are raised as controlled exceptions with stderr persisted for review.

## Output Integrity

- Raw output is preserved unchanged in the run folder.
- Mapped and summarized artifacts are generated as additional files, never as in-place rewrites of raw evidence.
- Evidence bundles include SHA256 hashes to make tampering evident.

## Webhook Risks

- Teams notifications are opt-in and gracefully skipped if the webhook is absent.
- Webhook payloads contain summary metadata and local artifact paths, not credentials.

## Logging And Privacy

- Logging is intentionally concise.
- Resource identifiers and titles may appear in logs because they are evidence.
- Secrets are not logged.
- Sensitive environments should treat the generated run folders as controlled audit records.
