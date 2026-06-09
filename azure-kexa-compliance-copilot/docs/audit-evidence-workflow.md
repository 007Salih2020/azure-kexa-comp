# Audit Evidence Workflow

## Objective

Preserve a traceable chain from raw Kexa output to auditor-facing artifacts.

## Workflow

1. Execute a scan profile or seed a run with a known raw alert payload.
2. Persist raw output and scan metadata under a time-stamped run folder.
3. Normalize findings into a one-resource-per-finding schema.
4. Apply deterministic control mappings from the local catalogs.
5. Generate narrative summaries and reports without altering the underlying evidence.
6. Copy the canonical artifacts into `evidence_bundle/`.
7. Generate `manifest.json` with SHA256 hashes for every included file.

## Evidence Contents

- `raw_output.txt`
- `scan_metadata.json`
- `normalized_findings.json`
- `mapped_findings.json`
- `ai_summary.json`
- `summary.md`
- `report.md`
- `report.html`
- `report.csv`
- `manifest.json`

## Integrity Model

- SHA256 is calculated per file.
- The manifest stores relative paths, hashes, and file sizes.
- Report files reference the run timestamp and scan profile to preserve traceability.
- Re-running the same raw sample through normalization and mapping produces stable identifiers and deterministic control attachments.
