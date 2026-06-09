# Architecture

## Component Diagram

```text
Engineer / CI / Streamlit UI
          |
          v
      src.main / ui.py
          |
          v
  runner.kexa_runner ----------> External Kexa Engine
          |                          |
          |                          v
          |                    Kexa alert JSON
          v
  parsers.findings_parser
          |
          v
  mappings.mapper + control catalogs
          |
          +------------> ai.summarizer / remediation_writer
          |
          +------------> reports.markdown_report / html_report / csv_export
          |
          +------------> evidence.bundle / manifest / hashing
          |
          +------------> notifications.teams
```

## Data Flow

1. A profile definition under `configs/kexa/<profile>/config.yaml` selects the Kexa sample rules directory and generated `SPECIALCONFIG`.
2. `kexa_runner.py` launches Kexa either from the local source tree or through Docker.
3. Raw alert JSON is written to `runs/<timestamp>/<profile>/raw_output.txt`.
4. The parser converts Kexa rule-grouped alerts into one normalized finding per failing resource.
5. The mapping engine applies deterministic control matches from `configs/mappings/`.
6. The summarizer builds grounded narrative content only from the normalized and mapped findings.
7. Reports, CSV exports, and the evidence bundle are generated from the same run directory.
8. Teams notifications point recipients to the report and evidence bundle paths.

## Trust Boundaries

- Boundary 1: Operator or pipeline input into the CLI and Streamlit UI
- Boundary 2: External Kexa execution environment
- Boundary 3: Optional Azure OpenAI service for narrative text only
- Boundary 4: External Teams webhook receiver
- Boundary 5: Persisted evidence in the local `runs/` directory

Every cross-boundary call is constrained to structured inputs and explicit environment variables.

## Kexa Interaction Model

- Kexa is not embedded or reimplemented.
- The wrapper generates a minimal Kexa config file per run and injects it through `SPECIALCONFIG`.
- Kexa rules are sourced from the locally available `kexa-samples` Azure directories.
- The wrapper captures stdout, stderr, duration, command metadata, and file locations.
- The parser assumes `-a -s --to stdout`, which is a documented Kexa alert-export mode.

## AI Grounding Principles

- Azure OpenAI receives only normalized findings, mapped controls, summary facts, and remediation groupings.
- Prompts explicitly forbid inventing counts, resources, controls, or evidence.
- If Azure OpenAI is not configured or fails, the system falls back to deterministic local summaries.
- Evidence references remain file-based and deterministic regardless of AI availability.
