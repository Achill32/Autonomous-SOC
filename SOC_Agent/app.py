"""
app.py
------
Autonomous Dual-Agent Tier-1 SOC Observability & Audit Console (Project ID: 955).
Supports:
- Autonomous Closed-Loop Mode (zero-click triage + PolicyAuditor + WinRM containment)
- Supervised HITL Mode (demo toggle comparing automated vs human sign-off)
- 4 Late-2026 Scenarios: (1) ARTEX Recon & Spray, (2) LiteLLM Malware & C2, (3) LotL PowerShell Hunter, (4) NTLM Leak & Shadow Admin
- Empirical live MTTD & MTTR evaluation metrics and ReportLab PDF export
"""

import os
import sys
import time
import subprocess
from datetime import datetime, timezone
import pandas as pd
import streamlit as st

from report_generator import generate_incident_report
from wazuh_reader import fetch_recent_alerts, normalize_incidents
from agent_core import (
    run_triage,
    execute_approved_actions,
    load_triage_state,
    save_triage_state,
)
from tools import reset_all_containment, get_victim_ip, get_live_os_proof

APP_DIR = os.path.dirname(os.path.abspath(__file__))
PROTOTYPE_DIR = os.path.dirname(APP_DIR)
REPORTS_DIR = os.path.join(APP_DIR, "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

st.set_page_config(
    page_title="Autonomous AI SOC | Project ID 955",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
    <style>
        .main { background-color: #0e1117; }
        .stMetric {
            background-color: #161b22;
            padding: 15px;
            border-radius: 6px;
            border: 1px solid #30363d;
        }
        [data-testid="stMetricValue"] {
            font-size: 1.45rem !important;
        }
    </style>
""", unsafe_allow_html=True)

# ------------------------------------------------------------------
# 1. Persistent Triage State Initialization
# ------------------------------------------------------------------
triage_state = load_triage_state()
processed_ids = set(triage_state.get("processed_ids", []))
history = triage_state.get("history", [])

st.session_state.setdefault("last_result", None)
st.session_state.setdefault("last_report_path", None)

# ------------------------------------------------------------------
# 2. Sidebar Operations & Scenario Control
# ------------------------------------------------------------------
with st.sidebar:
    st.title("⚙️ Operations Center")
    autonomous_mode = st.toggle(
        "🤖 Autonomous Closed-Loop Mode",
        value=True,
        help="ON: AI investigates, audits, and enforces WinRM containment automatically without waiting for a human. OFF: Supervised HITL approval mode.",
    )
    auto_refresh = st.checkbox("🔄 Live Telemetry Auto-Stream (2s)", value=True)

    st.markdown("---")
    st.subheader("⚡ 2026 Attack Simulators")
    current_target_ip = get_victim_ip()
    st.caption(f"Target Asset: `win-victim-01` ({current_target_ip})")

    if st.button("🎯 Scenario 1: ARTEX / FortiBleed Spray", use_container_width=True, type="secondary"):
        try:
            script = os.path.join(PROTOTYPE_DIR, "simulate_attack.py")
            subprocess.Popen([sys.executable, script, current_target_ip])
            st.toast(f"🔥 Scenario 1 launched against {current_target_ip}!", icon="🎯")
        except Exception as exc:
            st.error(f"Scenario 1 launch error: {exc}")

    if st.button("🦠 Scenario 2: LiteLLM Malware & C2", use_container_width=True, type="secondary"):
        try:
            script = os.path.join(PROTOTYPE_DIR, "simulate_malware.py")
            subprocess.Popen([sys.executable, script, current_target_ip])
            st.toast(f"☣️ Scenario 2 (LiteLLM Trojan + C2) launched on {current_target_ip}!", icon="🦠")
        except Exception as exc:
            st.error(f"Scenario 2 launch error: {exc}")

    if st.button("🔑 Scenario 3: LotL PowerShell Hunter", use_container_width=True, type="secondary"):
        try:
            script = os.path.join(PROTOTYPE_DIR, "simulate_lotl.py")
            subprocess.Popen([sys.executable, script, current_target_ip])
            st.toast(f"🔑 Scenario 3 (Stolen-Token LotL PowerShell) launched on {current_target_ip}!", icon="🔑")
        except Exception as exc:
            st.error(f"Scenario 3 launch error: {exc}")

    if st.button("👤 Scenario 4: NTLM Leak & Shadow Admin", use_container_width=True, type="secondary"):
        try:
            script = os.path.join(PROTOTYPE_DIR, "simulate_ntlm_admin.py")
            subprocess.Popen([sys.executable, script, current_target_ip])
            st.toast(f"👤 Scenario 4 (Outlook NTLM Leak + Shadow Admin) launched on {current_target_ip}!", icon="👤")
        except Exception as exc:
            st.error(f"Scenario 4 launch error: {exc}")

    if st.button("🔄 Reset Lab & Re-Arm", use_container_width=True, type="primary", help="Flushes WinRM firewall rules, unlocks svc_demo & ops_dev, removes svc_backup_26, cleans staging, and resets telemetry watermark"):
        try:
            reset_all_containment.invoke({"target_ip": current_target_ip, "username": "svc_demo", "target_host": "win-victim-01"})
            st.session_state.last_result = None
            st.session_state.last_report_path = None
            st.toast("🛡️ Lab re-armed & telemetry clean!", icon="✅")
            time.sleep(0.3)
            st.rerun()
        except Exception as exc:
            st.error(f"Reset failed: {exc}")

    st.markdown("---")
    st.subheader("🧩 Console Panels")
    show_telemetry = st.checkbox("📡 Live SIEM Telemetry", value=True)
    show_reasoning = st.checkbox("🧠 Dual-Agent Reasoning", value=True)
    show_metrics = st.checkbox("⚡ Autonomous Enforcement", value=True)

    st.markdown("---")
    st.caption("Project ID: 955 | FYP2 (Adam Imtiyaz)")
    st.caption("Supervisor: Madam Qistina Najwa")

# ------------------------------------------------------------------
# 3. Real SIEM Ingestion & Autonomous Trigger Loop
# ------------------------------------------------------------------
raw_alerts = fetch_recent_alerts(limit=120)
incidents = normalize_incidents(raw_alerts)
has_real_incidents = bool(incidents)

# Automatically trigger closed-loop triage for fresh high-priority alerts (Risk >= 70)
newly_processed = False
if has_real_incidents:
    for inc in incidents:
        inc_id = inc["Incident ID"]
        if inc["Risk"] >= 70 and inc_id not in processed_ids:
            with st.spinner(f"🤖 Autonomous Loop analyzing & containing {inc_id} ({inc['Tactic']})..."):
                res = run_triage(inc, autonomous=autonomous_mode)
            processed_ids.add(inc_id)
            triage_state["processed_ids"] = list(processed_ids)

            history_entry = {
                "Incident ID": inc_id,
                "Tactic": inc["Tactic"],
                "Target": inc["Target"],
                "Attacker IP": inc["Attacker IP"],
                "Verdict": res["verdict"],
                "Status": res["containment"]["status"] if res.get("containment") else ("AWAITING APPROVAL" if res.get("pending_actions") else res["audit_status"]),
                "MTTD (s)": res["mttd_sec"],
                "MTTR (s)": res["mttr_sec"],
                "Timestamp": datetime.utcnow().strftime("%H:%M:%S UTC"),
            }
            history.insert(0, history_entry)
            triage_state["history"] = history[:20]

            # Persist JSON-safe record per incident
            serializable_tl = [
                {"phase": s["phase"], "text": s["text"], "timestamp": s["timestamp"].strftime("%Y-%m-%d %H:%M:%S")}
                for s in res["timeline"]
            ]
            triage_state.setdefault("records", {})[inc_id] = {
                "verdict": res["verdict"],
                "audit_status": res["audit_status"],
                "containment_executed": res["containment_executed"],
                "pending_actions": res["pending_actions"],
                "mttd_sec": res["mttd_sec"],
                "mttr_sec": res["mttr_sec"],
                "timeline": serializable_tl,
                "containment_cmd": res["containment"]["command"] if res.get("containment") else "",
                "containment_status": res["containment"]["status"] if res.get("containment") else "",
            }
            save_triage_state(triage_state)
            st.session_state.last_result = res
            newly_processed = True
            if res.get("containment_executed"):
                st.toast(f"⚡ Contained {inc_id} autonomously in {res['mttr_sec']}s!", icon="🛡️")
            break  # Process newest critical incident per refresh cycle smoothly

# ------------------------------------------------------------------
# 4. Header & Live Empirical KPI Banner (Objective 3: MTTD / MTTR)
# ------------------------------------------------------------------
st.title("🛡️ Autonomous Tier-1 SOC Agent & Containment Console")
mode_badge = "🟢 AUTO" if autonomous_mode else "🟡 HITL"
st.caption("Agent 1 (`TriageSentinel` ReAct + VT) ➔ Agent 2 (`PolicyAuditor` Scope Guardrail) ➔ Real WinRM Containment (`win-victim-01`)")

if history:
    latest_mttd = f"{history[0]['MTTD (s)']}s"
    latest_mttr = f"{history[0]['MTTR (s)']}s"
    avg_mttr = round(sum(h["MTTR (s)"] for h in history) / len(history), 2)
    mttr_delta = f"Avg {avg_mttr}s (vs ~30m)"
    mttd_delta = "vs ~15m Manual"
else:
    latest_mttd = "Idle"
    latest_mttr = "Idle"
    mttr_delta = "Waiting telemetry"
    mttd_delta = "Waiting telemetry"

contained_total = sum(1 for h in history if "CONTAINED" in str(h.get("Status", "")))

k1, k2, k3, k4 = st.columns(4)
k1.metric("Operating Mode", mode_badge, delta="Zero Human Clicks" if autonomous_mode else "Human Sign-Off", delta_color="off")
k2.metric("Triaged / Contained", f"{len(incidents)} / {contained_total}", delta=f"{len([i for i in incidents if i['Risk'] >= 70])} Critical" if has_real_incidents else "Clean Telemetry", delta_color="inverse" if has_real_incidents else "off")
k3.metric("Measured MTTD (AI)", latest_mttd, delta=mttd_delta, delta_color="normal")
k4.metric("Measured MTTR (AI)", latest_mttr, delta=mttr_delta, delta_color="normal")

st.markdown("---")


def render_step(phase: str, text: str):
    if phase == "SYSTEM":
        st.caption(f"🔧 `[{phase}]` {text}")
    elif "AGENT 1: THOUGHT" in phase:
        st.markdown(f"💭 **Agent 1 (TriageSentinel):** {text}")
    elif "AGENT 1: ACTION" in phase:
        st.info(f"🛠️ **Agent 1 Threat Intel Call:** {text}")
    elif "AGENT 1: OBSERVE" in phase:
        st.code(text, language="text")
    elif "AGENT 1: PROPOSED VERDICT" in phase:
        st.markdown(f"⚖️ **Agent 1 Finding:** `{text}`")
    elif "AGENT 2: AUDIT REVIEW" in phase:
        st.markdown(f"🛡️ **Agent 2 (PolicyAuditor):** {text}")
    elif "AGENT 2: AUDIT DECISION" in phase:
        st.warning(f"📋 **Agent 2 Safety Sign-Off:**\n\n```text\n{text}\n```")
    elif "AUTONOMOUS ENFORCEMENT" in phase:
        st.success(f"⚡ **{phase}:**\n\n```text\n{text}\n```")
    elif phase == "VERDICT":
        if "TRUE POSITIVE" in text:
            st.error(f"🚨 **{text}**")
        elif "FALSE POSITIVE" in text:
            st.success(f"🟢 **{text}**")
        else:
            st.warning(f"🟡 **{text}**")
    else:
        st.write(f"[{phase}] {text}")


active_panels = sum([show_telemetry, show_reasoning, show_metrics])
cols = st.columns([1.25, 1.25, 1.1], gap="large") if active_panels == 3 else (st.columns(active_panels, gap="large") if active_panels > 0 else [])
col_idx = 0
selected_incident = None

# ------------------------------------------------------------------
# PANEL 1: Live SIEM Telemetry
# ------------------------------------------------------------------
if show_telemetry and active_panels > 0:
    with cols[col_idx]:
        st.subheader("📡 Live Telemetry (Wazuh)")
        if has_real_incidents:
            df = pd.DataFrame(incidents)[["Risk", "Incident ID", "Target", "Attacker IP", "Tactic"]]
            st.dataframe(
                df,
                column_config={
                    "Risk": st.column_config.ProgressColumn("Risk Score", format="%d", min_value=0, max_value=100),
                },
                hide_index=True,
                use_container_width=True,
            )
            labels = [f"[{i['Risk']}] {i['Incident ID']} — {i['Tactic']}" for i in incidents]
            sel_idx = st.selectbox("Inspect Incident", range(len(labels)), format_func=lambda idx: labels[idx], label_visibility="collapsed")
            selected_incident = incidents[sel_idx]

            with st.expander(f"🔍 Extracted IOCs & Raw Alert ({selected_incident['Incident ID']})", expanded=True):
                st.json({
                    "timestamp": selected_incident["Timestamp"],
                    "rule": {"id": selected_incident["Rule ID"], "level": selected_incident["Rule Level"], "description": selected_incident["Description"]},
                    "asset": {"name": selected_incident["Target"], "target_user": selected_incident["Target User"]},
                    "iocs": {
                        "attacker_or_c2_ip": selected_incident["Attacker IP"],
                        "c2_port": selected_incident["C2 Port"],
                        "process_name": selected_incident["Process Name"],
                        "process_pid": selected_incident["Process PID"],
                        "command_line": selected_incident.get("Command Line", "N/A"),
                        "sha256_hash": selected_incident["File Hash"],
                    },
                })
        else:
            st.info("🟢 Telemetry clean (0 unread high-risk alerts after reset watermark).\n\nTrigger any **Scenario 1–4** in the sidebar to observe autonomous end-to-end containment.")
    col_idx += 1

# ------------------------------------------------------------------
# PANEL 2: Autonomous Dual-Agent Reasoning Trace
# ------------------------------------------------------------------
if show_reasoning and active_panels > 0:
    with cols[col_idx]:
        st.subheader("🧠 Dual-Agent Engine")
        st.caption("TriageSentinel (ReAct + VirusTotal) ➔ PolicyAuditor (Maker-Checker)")

        rec = triage_state.get("records", {}).get(selected_incident["Incident ID"]) if selected_incident else None
        if selected_incident and not rec:
            if st.button(f"▶ Manually Re-Run Triage ({selected_incident['Incident ID']})", use_container_width=True):
                with st.spinner("Running Dual-Agent Loop..."):
                    res = run_triage(selected_incident, autonomous=autonomous_mode)
                processed_ids.add(selected_incident["Incident ID"])
                triage_state["processed_ids"] = list(processed_ids)
                triage_state.setdefault("records", {})[selected_incident["Incident ID"]] = {
                    "verdict": res["verdict"],
                    "audit_status": res["audit_status"],
                    "containment_executed": res["containment_executed"],
                    "pending_actions": res["pending_actions"],
                    "mttd_sec": res["mttd_sec"],
                    "mttr_sec": res["mttr_sec"],
                    "timeline": [{"phase": s["phase"], "text": s["text"], "timestamp": s["timestamp"].strftime("%Y-%m-%d %H:%M:%S")} for s in res["timeline"]],
                    "containment_cmd": res["containment"]["command"] if res.get("containment") else "",
                    "containment_status": res["containment"]["status"] if res.get("containment") else "",
                }
                save_triage_state(triage_state)
                st.rerun()

        with st.container(border=True):
            if rec and rec.get("timeline"):
                st.caption(f"Live Trace for `{selected_incident['Incident ID']}` | MTTD: `{rec['mttd_sec']}s` | MTTR: `{rec['mttr_sec']}s`")
                for step in rec["timeline"]:
                    render_step(step["phase"], step["text"])
            elif st.session_state.last_result:
                res = st.session_state.last_result
                for step in res["timeline"]:
                    render_step(step["phase"], step["text"])
            else:
                st.caption("Awaiting live SIEM alert ingestion. As soon as an attack fires, both agents will collaborate automatically here.")
    col_idx += 1

# ------------------------------------------------------------------
# PANEL 3: Autonomous Enforcement Audit Log & PDF Reporting
# ------------------------------------------------------------------
if show_metrics and active_panels > 0:
    with cols[col_idx]:
        st.subheader("⚡ Autonomous Enforcement")
        st.caption("Strict 3-Scope Actions Executed via WinRM (`win-victim-01`)")

        rec = triage_state.get("records", {}).get(selected_incident["Incident ID"]) if selected_incident else None
        if rec:
            if rec.get("containment_executed"):
                st.success(f"🛡️ **Autonomously Contained ({len(rec['containment_executed'])} WinRM Actions)**")
                for act_label in rec["containment_executed"]:
                    st.code(f"✔ {act_label}", language="text")
            elif rec.get("pending_actions"):
                st.warning("🟡 Supervised Mode: PolicyAuditor approved actions — awaiting human click.")
                if st.button("✅ Approve & Enforce WinRM Containment", type="primary", use_container_width=True):
                    labels, exec_steps = execute_approved_actions(rec["pending_actions"])
                    rec["containment_executed"] = labels
                    rec["pending_actions"] = []
                    rec["containment_status"] = "SUPERVISED ENFORCED"
                    rec["containment_cmd"] = " | ".join(labels)
                    for es in exec_steps:
                        rec["timeline"].append({"phase": es["phase"], "text": es["text"], "timestamp": es["timestamp"].strftime("%Y-%m-%d %H:%M:%S")})
                    save_triage_state(triage_state)
                    st.rerun()
            else:
                st.info(f"Audit Result: `{rec.get('audit_status')}` — No destructive actions executed.")
        else:
            st.info("No enforcement executed in current clean window yet.")

        if history:
            st.markdown("**📊 Live Evaluation Log (MTTD / MTTR)**")
            st.dataframe(pd.DataFrame(history)[["Incident ID", "Tactic", "Status", "MTTD (s)", "MTTR (s)"]], hide_index=True, use_container_width=True)

        with st.expander("🔬 Live Windows OS Proof (Supervisor Verification)"):
            if st.button("🔎 Query Win-Victim OS State Now", use_container_width=True):
                st.session_state["live_os_proof"] = get_live_os_proof()
            if st.session_state.get("live_os_proof"):
                st.code(st.session_state["live_os_proof"], language="text")

        st.markdown("---")
        st.markdown("**📄 Incident Response Dossier (PDF)**")
        if selected_incident and rec and st.button("📝 Generate Incident Report (PDF)", type="primary", use_container_width=True):
            pdf_timeline = [
                {"phase": s["phase"], "text": s["text"], "timestamp": datetime.strptime(s["timestamp"], "%Y-%m-%d %H:%M:%S")}
                for s in rec["timeline"]
            ]
            pdf_containment = {
                "status": rec.get("containment_status") or "CONTAINED",
                "command": rec.get("containment_cmd") or ", ".join(rec.get("containment_executed", [])),
                "timestamp": datetime.utcnow(),
                "authorized_by": "Dual-Agent Autonomous Consensus (WinRM)" if autonomous_mode else "Supervised Human Sign-Off",
            } if rec.get("containment_executed") else None

            pdf_bytes = generate_incident_report(
                incident=selected_incident,
                timeline=pdf_timeline,
                containment=pdf_containment,
                verdict_text=rec.get("verdict"),
            )
            fname = f"{selected_incident['Incident ID']}_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
            fpath = os.path.join(REPORTS_DIR, fname)
            with open(fpath, "wb") as f:
                f.write(pdf_bytes)
            st.session_state.last_report_path = fpath
            st.success(f"✅ Saved PDF to `{fname}`")
            st.download_button("⬇️ Download PDF", data=pdf_bytes, file_name=fname, mime="application/pdf", use_container_width=True)

        if st.session_state.last_report_path:
            st.caption(f"📁 Latest report: `{st.session_state.last_report_path}`")
    col_idx += 1

if auto_refresh:
    time.sleep(2)
    st.rerun()
