# Pipeline Design

## Goals

- validate the Python codebase quickly
- prove that example report generation works without live Azure access
- publish sample artifacts for reviewer inspection

## Stages

### Lint

- compile Python sources with `python -m compileall`
- validate the startup script with `bash -n start.sh`

### Unit Test

- run pytest across parser, mapper, report, and evidence components

### Package Validation

- execute the CLI against `examples/sample_findings.json`
- generate normalized, mapped, summary, report, and evidence-bundle artifacts

### Artifact Publishing

- upload the example run directory so reviewers can inspect the manifest and reports

## Why This Design Works

Live Azure scans require credentials, Kexa availability, and external network access. The pipeline therefore validates the deterministic parts of the platform with a bundled sample payload while keeping the production execution path unchanged.
