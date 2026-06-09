# Azure Kexa Compliance Copilot

Azure Kexa Compliance Copilot is an Azure-first compliance orchestration layer that wraps Kexa instead of replacing it. Kexa remains the scanning engine. This project handles profile-driven execution, deterministic normalization, control mapping, grounded narrative generation, evidence packaging, reporting, Teams notifications, and a Streamlit-based web interface for compliance consumers.

## Why This Project Exists

Kexa is strong at scanning and rule evaluation. Enterprise compliance programs still need a surrounding platform that can:

- standardize Kexa output into an auditable internal schema
- map technical findings to control catalogs
- generate audit-ready evidence packages
- present concise executive and auditor narratives
- integrate cleanly with pipelines and stakeholder notification paths

This repository fills that gap without cloning or reimplementing Kexa.

## How It Differs From Kexa

- Kexa collects resources and evaluates rules.
- This project orchestrates Kexa, normalizes findings, maps controls, generates reports, and packages evidence.
- Azure OpenAI is used only for grounded narrative wording and remediation prioritization when configured.
- The web UI presents completed run artifacts and can generate demo runs from sample Kexa output.

## Architecture Summary

1. A CLI or Streamlit action selects a scan profile.
2. The runner executes Kexa locally or in Docker using a generated `SPECIALCONFIG` file.
3. Raw Kexa alert JSON is persisted under `runs/<timestamp>/<profile>/`.
4. Findings are normalized into a deterministic schema.
5. Rule-based mappings enrich findings with CIS, Azure Security Benchmark, and ISO 27001 controls.
6. Azure OpenAI optionally produces grounded narrative text from the normalized evidence.
7. Markdown, HTML, CSV, and evidence-bundle artifacts are generated.
8. Teams notifications can be sent with run summary metadata.

## Repository Layout

- `configs/kexa/`: profile definitions that point to local Kexa sample rule sets
- `configs/mappings/`: deterministic framework mappings
- `src/`: orchestration, parsing, AI, reports, evidence, notification, and CLI code
- `examples/`: sample raw Kexa output and sample artifacts
- `runs/`: generated runtime artifacts
- `ui.py`: Streamlit UI
- `start.sh`: one-click local startup and cache cleanup

## Prerequisites

- Python 3.11+
- Streamlit installed locally or via `requirements.txt`
- Either:
  - local Kexa source at `../Kexa` with `bun` installed, or
  - Docker with a reachable Kexa image
- Azure credentials for live scans
- Optional Azure OpenAI deployment for narrative generation
- Optional Teams webhook for notifications

## Environment Variables

Required for live Azure scans:

- `AZURE_TENANT_ID`
- `AZURE_CLIENT_ID`
- `AZURE_CLIENT_SECRET`
- `AZURE_SUBSCRIPTION_ID`

Optional for grounded narrative generation:

- `AZURE_OPENAI_ENDPOINT`
- `AZURE_OPENAI_API_KEY`
- `AZURE_OPENAI_DEPLOYMENT`
- `AZURE_OPENAI_API_VERSION`

Optional for notification:

- `TEAMS_WEBHOOK_URL`

Kexa execution settings:

- `KEXA_IMAGE`
- `KEXA_WORKDIR`
- `KEXA_DEFAULT_TIMEOUT_SECONDS`

The runner maps Azure credentials to Kexa-compatible environment variables at execution time:

- `KEXAIO_AZURETENANTID`
- `KEXAIO_AZURECLIENTID`
- `KEXAIO_AZURECLIENTSECRET`
- `KEXAIO_SUBSCRIPTIONID`

Recommended Docker image:

- `KEXA_IMAGE=kexa/kexa:latest`

If you use `ghcr.io/kexa-io/kexa:latest`, Docker may require registry access that is not available in all environments.

## Local CLI Usage

Create a virtual environment and install dependencies:

```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

Run a live scan:

```bash
python -m src.main full-run --profile basic
python -m src.main full-run --profile cis
python -m src.main full-run --profile orphaned
```

Run an artifact-only example flow from the bundled sample payload:

```bash
python -m src.main full-run \
  --profile basic \
  --raw-file examples/sample_findings.json \
  --run-dir runs/demo/basic \
  --skip-notify
```

Run individual stages:

```bash
python -m src.main normalize --profile basic --raw-file examples/sample_findings.json --run-dir runs/demo/basic
python -m src.main map-controls --profile basic --run-dir runs/demo/basic
python -m src.main report --profile basic --run-dir runs/demo/basic
python -m src.main bundle-evidence --profile basic --run-dir runs/demo/basic
```

## Web UI

Start the Streamlit application with one click:

```bash
chmod +x start.sh
./start.sh
./start.sh 8601
```

The startup script:

- removes Python and Streamlit cache folders
- terminates any process currently bound to the requested port
- launches `ui.py` on the given port

## Docker Usage

The included Dockerfile packages the Streamlit interface and CLI:

```bash
docker compose up --build
```

For Azure App Service or Azure Container Apps, the Docker image can be pushed directly and configured with the same environment variables.

## Evidence Bundle

Each run produces an `evidence_bundle/` directory containing:

- raw Kexa alert output
- scan metadata
- normalized findings
- mapped findings
- AI summary and markdown summary
- markdown, HTML, and CSV reports
- `manifest.json` with SHA256 hashes

This makes the output traceable and reviewable by audit, governance, and engineering teams.

## CI/CD Overview

Both GitHub Actions and Azure Pipelines include:

- lint-style validation through Python compilation and shell syntax checks
- pytest execution
- example artifact generation from the bundled sample input
- artifact publishing for downstream review

## Streamlit vs LangChain

Streamlit is a good fit for this project today because the core problem is artifact presentation, operator controls, and deterministic report browsing. LangChain is not required for the current architecture. Add it only if you later need multi-step retrieval, tool-routing across multiple data sources, or a conversational remediation workspace. For this repo, the simpler design keeps control mapping and evidence generation easier to audit.


# # # # #

- 25.3.2026 - calisiyor

# # #
What To Improve

Add authentication and RBAC with Microsoft Entra ID so only approved users can run scans and view reports.
Move secrets out of .env into Azure Key Vault.
Store runs in a database plus Blob Storage instead of only local files under runs/, so you get history, trend analysis, and retention.
Add scheduled scans across multiple subscriptions, management groups, and tenants.
Introduce exception handling: approved risk acceptance, expiry dates, owners, compensating controls.
Add remediation workflows: create ServiceNow/Jira tickets automatically from findings, assign owners, track closure.
Add audit-grade evidence controls: immutable report versioning, hash/signature of evidence bundles, scan provenance, policy version used.
Add policy governance: versioned control mappings, custom bank policies, approval workflow before policy changes go live.
Add asset inventory enrichment so findings include business owner, app name, criticality, environment, and data classification.
Add trend dashboards: open findings over time, SLA breaches, repeat offenders, control pass rate by business unit.
For Banks
This is useful as a cloud control-monitoring and audit-evidence platform, especially for:

Azure baseline and CIS posture reviews
Quarterly control attestation
Internal audit evidence collection
Regulatory readiness support
Continuous monitoring of high-risk cloud resources
Exception and remediation tracking
For a bank, the high-value features are:

strict access control
evidence retention
approval workflows
integration with GRC and ITSM tools
human-reviewable narratives, not just raw findings
support for multiple frameworks like ISO 27001, NIST, CIS, Azure Security Benchmark, and internal control libraries
Architecture Direction

Keep Streamlit for the internal MVP and analyst workflow.
For production, move toward FastAPI + background workers + database + Blob Storage, with a separate frontend if needed.
Deploy on Azure Container Apps or AKS, use Key Vault, Entra ID, Log Analytics, and App Insights.
LangChain is not necessary yet. It becomes useful only if you want multi-step agent workflows like “read finding -> search prior exceptions -> pull owner -> draft remediation plan -> open ticket”.
If you want, I can turn this into a concrete phase-by-phase roadmap:

MVP hardening
enterprise rollout
bank-grade production architecture