from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path
from typing import Any

import streamlit as st
import streamlit.components.v1 as components

from src.main import full_run_pipeline
from src.runner.profiles import profile_names
from src.utils.config import load_app_config
from src.utils.paths import list_run_directories, read_json

ROOT_DIR = Path(__file__).resolve().parent

st.set_page_config(
    page_title="Azure Kexa Compliance Copilot",
    layout="wide",
)


def run_demo(profile: str, live: bool) -> Path:
    run_dir = ROOT_DIR / "runs" / ("live-ui" if live else "demo-ui") / profile
    args = argparse.Namespace(
        profile=profile,
        run_dir=str(run_dir),
        raw_file=None if live else str(ROOT_DIR / "examples" / "sample_findings.json"),
        execution_mode="auto",
        timeout_seconds=None,
        skip_notify=not live,
    )
    return full_run_pipeline(args)


def load_artifact(path: Path) -> Any:
    if not path.exists():
        return None
    if path.suffix == ".json":
        return read_json(path)
    return path.read_text(encoding="utf-8")


def environment_status() -> dict[str, str]:
    config = load_app_config()
    kexa_path_exists = bool(config.kexa_workdir and Path(config.kexa_workdir).exists())
    bun_ready = shutil.which("bun") is not None
    return {
        "Local Kexa": "ready" if kexa_path_exists and bun_ready else "missing bun" if kexa_path_exists else "missing",
        "Docker": "ready" if shutil.which("docker") else "missing",
        "Kexa Image": config.kexa_image,
        "Azure Scan Env": "configured" if config.azure_scan_is_configured() else "missing credentials",
        "Azure OpenAI": "configured" if config.openai_is_configured() else "not configured",
        "Teams": "configured" if config.teams_webhook_url else "not configured",
    }


def run_status(run_dir: Path) -> str:
    metadata_path = run_dir / "scan_metadata.json"
    if not metadata_path.exists():
        return "unknown"
    try:
        return str(read_json(metadata_path).get("status", "unknown"))
    except Exception:
        return "unknown"


def preferred_run_index(runs: list[Path]) -> int:
    preferred_status_order = {"completed": 0, "sample_input": 1, "failed": 2, "timed_out": 3}
    ranked = sorted(
        enumerate(runs),
        key=lambda item: preferred_status_order.get(run_status(item[1]), 99),
    )
    return ranked[0][0] if ranked else 0


def read_stderr(run_dir: Path) -> str:
    stderr_path = run_dir / "stderr.txt"
    if not stderr_path.exists():
        return ""
    return stderr_path.read_text(encoding="utf-8").strip()


def run_label(run_dir: Path) -> str:
    status = run_status(run_dir).upper()
    return f"[{status}] {run_dir.relative_to(ROOT_DIR)}"


st.title("Azure Kexa Compliance Copilot")
st.caption("Enterprise wrapper around Kexa for control mapping, audit evidence, and web-based reporting.")

with st.sidebar:
    st.header("Run Controls")
    selected_profile = st.selectbox("Profile", profile_names())
    status = environment_status()
    for name, value in status.items():
        st.write(f"**{name}:** {value}")

    if st.button("Generate Demo Run", use_container_width=True):
        with st.spinner("Generating demo artifacts from the bundled sample payload..."):
            generated = run_demo(selected_profile, live=False)
            st.session_state["selected_run"] = str(generated)
            st.session_state.pop("last_live_scan_error", None)

    live_scan_disabled = not load_app_config().azure_scan_is_configured()
    if live_scan_disabled:
        st.caption("Fill AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, and AZURE_SUBSCRIPTION_ID in .env before running a live scan.")

    if st.button("Run Live Scan", use_container_width=True, disabled=live_scan_disabled):
        with st.spinner("Running a live scan through Kexa..."):
            try:
                generated = run_demo(selected_profile, live=True)
                st.session_state["selected_run"] = str(generated)
                st.session_state.pop("last_live_scan_error", None)
            except Exception as exc:
                st.session_state["last_live_scan_error"] = str(exc)
                st.error(str(exc))

available_runs = list_run_directories(selected_profile)
run_labels = [run_label(path) for path in available_runs]
label_to_run = {run_label(path): path for path in available_runs}

if not available_runs:
    st.info("No run artifacts were found yet. Use 'Generate Demo Run' from the sidebar to seed the UI.")
    st.stop()

selected_label = st.selectbox(
    "Available Runs",
    options=run_labels,
    index=preferred_run_index(available_runs) if "selected_run" not in st.session_state else max(
        0,
        next(
            (
                index
                for index, value in enumerate(run_labels)
                if label_to_run[value] == Path(st.session_state["selected_run"])
            ),
            0,
        ),
    ),
)
run_dir = label_to_run[selected_label]

metadata = load_artifact(run_dir / "scan_metadata.json") or {}
summary = load_artifact(run_dir / "ai_summary.json") or {}
mapped_findings = load_artifact(run_dir / "mapped_findings.json") or []
report_md = load_artifact(run_dir / "report.md") or ""
report_html = load_artifact(run_dir / "report.html") or ""
manifest = load_artifact(run_dir / "evidence_bundle" / "manifest.json") or {}
stderr_text = read_stderr(run_dir)

if metadata.get("status") in {"completed", "sample_input"}:
    st.session_state.pop("last_live_scan_error", None)

if "last_live_scan_error" in st.session_state:
    st.warning(st.session_state["last_live_scan_error"])

if metadata.get("status") in {"failed", "timed_out"}:
    st.error(
        f"Selected run status is '{metadata.get('status')}'. "
        "This run did not complete successfully."
    )
    if stderr_text:
        with st.expander("Failure Details", expanded=False):
            st.code(stderr_text)

severity_counts = summary.get("facts", {}).get("severity_counts", {})
critical = severity_counts.get("critical", 0)
high = severity_counts.get("high", 0)
medium = severity_counts.get("medium", 0)
control_count = summary.get("facts", {}).get("mapped_control_count", 0)

col1, col2, col3, col4 = st.columns(4)
col1.metric("Critical", critical)
col2.metric("High", high)
col3.metric("Medium", medium)
col4.metric("Mapped Controls", control_count)

overview_tab, findings_tab, reports_tab, evidence_tab = st.tabs(
    ["Overview", "Findings", "Reports", "Evidence"]
)

with overview_tab:
    st.subheader("Scan Metadata")
    st.json(metadata)
    st.subheader("Executive Summary")
    st.write(summary.get("executive_summary", "Summary not generated yet."))
    st.subheader("Risk Summary")
    st.write(summary.get("risk_summary", ""))
    st.subheader("Auditor Narrative")
    st.write(summary.get("auditor_narrative", ""))
    st.subheader("Remediation Priorities")
    for item in summary.get("remediation_priorities", []):
        with st.expander(f"{item.get('priority', '')} - {item.get('title', '')}", expanded=False):
            st.write(f"Severity: {item.get('severity', '')}")
            st.write(f"Focus area: {item.get('focus_area', '')}")
            st.write(f"Affected resources: {item.get('affected_resources', 0)}")
            for action in item.get("recommended_actions", []):
                st.write(f"- {action}")

with findings_tab:
    if not mapped_findings:
        st.info("Mapped findings are not available yet.")
    for finding in mapped_findings:
        title = (
            f"[{finding.get('severity', '').upper()}] "
            f"{finding.get('rule_name', '')} -> {finding.get('resource_name', '')}"
        )
        with st.expander(title, expanded=False):
            st.write(f"Resource type: {finding.get('resource_type', '')}")
            st.write(f"Subscription: {finding.get('subscription_id', '')}")
            controls = finding.get("mapped_controls", [])
            if controls:
                st.write("Mapped controls:")
                for control in controls:
                    st.write(
                        f"- {control.get('framework', '')} "
                        f"{control.get('control_id', '')}: {control.get('control_title', '')}"
                    )
            st.json(finding.get("evidence", {}))

with reports_tab:
    if report_md:
        st.subheader("Markdown Report")
        st.markdown(report_md)
        st.download_button(
            "Download Markdown Report",
            data=report_md.encode("utf-8"),
            file_name="report.md",
            mime="text/markdown",
        )
    if report_html:
        st.subheader("HTML Report")
        components.html(report_html, height=900, scrolling=True)
        st.download_button(
            "Download HTML Report",
            data=report_html.encode("utf-8"),
            file_name="report.html",
            mime="text/html",
        )
    csv_path = run_dir / "report.csv"
    if csv_path.exists():
        st.download_button(
            "Download CSV Summary",
            data=csv_path.read_bytes(),
            file_name="report.csv",
            mime="text/csv",
        )

with evidence_tab:
    st.subheader("Evidence Bundle Manifest")
    st.json(manifest)
    manifest_path = run_dir / "evidence_bundle" / "manifest.json"
    if manifest_path.exists():
        st.download_button(
            "Download Manifest",
            data=json.dumps(manifest, indent=2).encode("utf-8"),
            file_name="manifest.json",
            mime="application/json",
        )
