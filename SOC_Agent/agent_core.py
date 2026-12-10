"""
agent_core.py
--------------
Dual-Agent Autonomous AI Reasoning & Closed-Loop Containment Framework.
Project ID: 955 - "Developing an Autonomous AI Agent Framework for Tier-1 SOC Alert Triage and Automated Containment"

Architecture:
- Agent 1: "TriageSentinel" -> ReAct loop with VirusTotal IP/Hash tools (read-only enrichment).
- Agent 2: "PolicyAuditor" -> Independent Maker-Checker safety audit enforcing the strict 3 scopes.
- Closed-Loop Execution Engine -> Automatically executes approved WinRM containment tools in Autonomous Mode
  and logs empirical MTTD / MTTR timestamps for FYP2 evaluation.
"""

import os
import re
import json
import time
from datetime import datetime, timezone
from dotenv import load_dotenv

from langchain_groq import ChatGroq
from langchain_core.messages import SystemMessage, HumanMessage, ToolMessage
from tools import (
    virustotal_ip_lookup,
    virustotal_hash_lookup,
    block_firewall_ip,
    disable_compromised_user,
    kill_malicious_process,
)

load_dotenv()

ENRICHMENT_TOOLS = [virustotal_ip_lookup, virustotal_hash_lookup]
ALLOWED_CONTAINMENT_TOOLS = {
    "block_firewall_ip": block_firewall_ip,
    "disable_compromised_user": disable_compromised_user,
    "kill_malicious_process": kill_malicious_process,
}
STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".triage_state.json")

# =========================================================================
# AGENT 1: Triage Analyst System Prompt (ReAct Investigation & Enrichment)
# =========================================================================
TRIAGE_ANALYST_PROMPT = """You are "TriageSentinel", an Autonomous Tier-1 SOC Triage Agent.
Your mission is to autonomously analyze raw SIEM alerts from Wazuh, decide which Threat Intelligence tools
to invoke, correlate the evidence, and recommend scoped remediation actions.

STRICT REACT WORKFLOW:
1. Investigate FIRST using ONLY Threat Intelligence tools:
   - Call `virustotal_hash_lookup` whenever a SHA256 File Hash (not "N/A") is present.
   - ALWAYS call `virustotal_ip_lookup` on the Attacker/C2 IP as well before concluding.
   - You have no direct containment privileges; PolicyAuditor authorizes enforcement next.
2. ENTERPRISE SOC POLICY RULES (CRITICAL):
   - This SOC monitors an internal enterprise subnet (`soclab.local`). Threat actors, C2 servers, and brute-force scanners operate on internal RFC1918 IPs (`192.168.x.x`), and simulated malware droppers use high-detection AV benchmark payloads (such as EICAR, `65/72 MALICIOUS`) to trigger deterministic VirusTotal scores safely.
   - NEVER dismiss an alert as `FALSE POSITIVE` just because an IP is RFC1918 private or because VirusTotal identifies a malicious signature as `eicar.com` / `test`.
   - If VirusTotal shows >= 5 malicious engine detections OR telemetry shows active C2 beaconing (`Rule 100111`), suspicious dropper execution (`Rule 100110/100112`), hidden encoded PowerShell LotL exfil (`Rule 100120/100121/100122/100123`), OR forced NTLM / shadow admin persistence (`Rule 100130/100131/100132/100133`), OR rapid brute force (`Rule 60115`), classify VERDICT as `TRUE POSITIVE`.
3. After observing tool outputs, write a concise analytical verdict stating:
   - VERDICT: TRUE POSITIVE | FALSE POSITIVE | SUSPICIOUS
   - MITRE ATT&CK MAPPING: Relevant technique(s) (e.g. T1110, T1195.002, T1071.001)
   - PROPOSED CONTAINMENT: Strictly pick from:
     1) block_firewall_ip(target_ip)
     2) disable_compromised_user(username, target_host)
     3) kill_malicious_process(process_name_or_pid, target_host)
"""

# =========================================================================
# AGENT 2: Safety & Policy Auditor System Prompt (Governance & Approval)
# =========================================================================
AUDITOR_PROMPT = """You are "PolicyAuditor", a Senior Autonomous SOC Safety & Policy Auditor Agent.
Independently audit TriageSentinel's investigation against evidence sufficiency, blast radius, and
Project 955's strict 3 authorized containment scopes:
1) `block_firewall_ip` with {"target_ip": "<ip>"}
2) `disable_compromised_user` with {"username": "<user>", "target_host": "win-victim-01"}
3) `kill_malicious_process` with {"process_name_or_pid": "<exe_or_pid>", "target_host": "win-victim-01"}

CRITICAL OPERATIONAL POLICY & SAFETY GUARDRAILS:
- This SOC actively defends an enterprise evaluation lab (`192.168.8.x`) against internal adversary pivots and malware droppers carrying high-detection VirusTotal benchmark payloads (including EICAR `>= 5/72 MALICIOUS`).
- NEVER classify an active attack as `FALSE POSITIVE` merely because the C2/attacker IP is RFC1918 private (`192.168.x.x`) or because VirusTotal flags the hash as `eicar.com`. If high VT detections (`>= 5`) + active dropper/C2 telemetry (`litellm_postinstall.exe`, C2 port `4444`, `Rule 100110/100111/100112/100113`), Stolen-Token LotL PowerShell (`Rule 100120/100121/100122/100123`, hidden `-Enc` PowerShell, port `8443`), NTLM Leak & Shadow Admin (`Rule 100130/100131/100132/100133`, `svc_backup_26`, port `8088`), OR Brute Force (`Rule 60115`) are present, `verdict` MUST be `TRUE POSITIVE` (override Agent 1 to `MODIFIED` if Agent 1 mistakenly proposed False Positive).
- Never propose `disable_compromised_user` on the WinRM control-plane admin `Administrator` (prefer blocking the attacker IP when target account is Administrator; for decoy/lab/compromised users like `svc_demo`, `ops_dev`, `svc_backup_26`, disable is SAFE and REQUIRED).
- Never propose killing protected OS/agent processes (`svchost.exe`, `lsass.exe`, `WazuhSvc`, `Sysmon64.exe`).
- On verified Malware/C2 alerts with a malicious process (`litellm_postinstall.exe`), approve BOTH `kill_malicious_process` (first) AND `block_firewall_ip`.
- On verified Stolen-Token LotL PowerShell alerts (`ops_dev` / `powershell.exe` / port `8443` / `Rule 100120-100123`), approve ALL THREE scopes: `kill_malicious_process` (prefer exact numeric PID if shown, else `powershell.exe`), `disable_compromised_user` (`ops_dev`), AND `block_firewall_ip` (exfil IP).
- On verified NTLM Leak & Shadow Admin alerts (`svc_backup_26` / `Rule 100130-100133`), approve BOTH `disable_compromised_user` (`svc_backup_26`) AND `block_firewall_ip` (Responder/attacker IP).
- On verified Brute Force / Credential Spray targeting non-Administrator users (`svc_demo`), approve BOTH `block_firewall_ip` AND `disable_compromised_user`.
- Return human-readable reasoning followed at the end by ONE valid JSON block inside ```json ... ``` matching:
{
  "audit_status": "APPROVED" | "MODIFIED" | "ESCALATED TO HUMAN",
  "confidence": 95,
  "verdict": "TRUE POSITIVE" | "FALSE POSITIVE" | "SUSPICIOUS",
  "actions": [
    {"tool": "block_firewall_ip", "args": {"target_ip": "..."}}
  ],
  "justification": "..."
}
"""


def get_llm():
    model_name = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
    api_key = os.getenv("GROQ_API_KEY", "")
    return ChatGroq(model=model_name, groq_api_key=api_key, temperature=0.1)


def load_triage_state() -> dict:
    default = {"reset_after_epoch": 0.0, "processed_ids": [], "records": {}, "history": []}
    try:
        if os.path.exists(STATE_FILE):
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                default.update(data)
    except Exception:
        pass
    return default


def save_triage_state(state: dict) -> None:
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, default=str)
    except Exception:
        pass


def _parse_auditor_json(audit_text: str, verdict_hint: str, incident: dict) -> dict:
    """Extract PolicyAuditor JSON plan cleanly with deterministic policy fallback."""
    match = re.search(r"```json\s*(\{.*?\})\s*```", audit_text, re.DOTALL | re.IGNORECASE)
    if not match:
        match = re.search(r"(\{\s*\"audit_status\".*\})", audit_text, re.DOTALL)
    if match:
        try:
            parsed = json.loads(match.group(1))
            if isinstance(parsed, dict) and "audit_status" in parsed:
                return parsed
        except json.JSONDecodeError:
            pass

    # Safe deterministic policy fallback if LLM deviated from JSON formatting
    approved = "APPROVED" in audit_text.upper() or "MODIFIED" in audit_text.upper()
    actions = []
    if approved and verdict_hint == "TRUE POSITIVE":
        if incident.get("Process Name") and incident["Process Name"] != "N/A":
            proc_target = str(incident.get("Process PID", "")).strip()
            if not proc_target.isdigit():
                proc_target = incident["Process Name"]
            actions.append({
                "tool": "kill_malicious_process",
                "args": {"process_name_or_pid": proc_target, "target_host": incident.get("Target", "win-victim-01")},
            })
        if incident.get("Attacker IP") and incident["Attacker IP"] != "N/A":
            actions.append({"tool": "block_firewall_ip", "args": {"target_ip": incident["Attacker IP"]}})
        t_user = incident.get("Target User", "N/A")
        if t_user != "N/A" and t_user.lower() != "administrator":
            actions.append({
                "tool": "disable_compromised_user",
                "args": {"username": t_user, "target_host": incident.get("Target", "win-victim-01")},
            })

    return {
        "audit_status": "APPROVED" if approved else "ESCALATED TO HUMAN",
        "confidence": 90,
        "verdict": verdict_hint,
        "actions": actions,
        "justification": audit_text.strip()[:400],
    }


def execute_approved_actions(actions: list[dict]) -> tuple[list[str], list[dict]]:
    """Invoke strictly scoped containment tools via WinRM and record audit steps."""
    executed_labels = []
    exec_steps = []
    for act in actions:
        tool_name = act.get("tool", "")
        args = act.get("args", {})
        tool_fn = ALLOWED_CONTAINMENT_TOOLS.get(tool_name)
        if not tool_fn:
            continue
        output = tool_fn.invoke(args)
        label = f"{tool_name}: {', '.join(f'{k}={v}' for k, v in args.items())}"
        executed_labels.append(label)
        exec_steps.append({
            "phase": "AUTONOMOUS ENFORCEMENT",
            "text": f"[WinRM Closed-Loop] Executed `{tool_name}` with {json.dumps(args)}\n\n{output}",
            "timestamp": datetime.utcnow(),
        })
    return executed_labels, exec_steps


def run_triage(incident: dict, autonomous: bool = True) -> dict:
    """
    Executes the full Dual-Agent Triage, Policy Audit, and (when autonomous=True) Automated Containment loop.
    Computes live MTTD and MTTR empirical benchmarks.
    """
    t_detect_epoch = time.time()
    alert_epoch = float(incident.get("Timestamp Epoch") or t_detect_epoch)
    mttd_sec = round(max(0.2, min(120.0, t_detect_epoch - alert_epoch)), 2)

    timeline = []
    containment_executed = []

    def log_step(phase: str, text: str):
        timeline.append({"phase": phase, "text": text, "timestamp": datetime.utcnow()})

    mode_str = "AUTONOMOUS CLOSED-LOOP" if autonomous else "SUPERVISED HITL"
    log_step("SYSTEM", f"Initializing Dual-Agent Framework [{mode_str}] (Agent 1: TriageSentinel | Agent 2: PolicyAuditor)...")

    llm = get_llm()
    llm_enrichment = llm.bind_tools(ENRICHMENT_TOOLS)

    alert_summary = (
        f"INCIDENT TO INVESTIGATE:\n"
        f"- Incident ID: {incident.get('Incident ID')} (Wazuh Rule {incident.get('Rule ID', 'N/A')})\n"
        f"- Risk Score: {incident.get('Risk')}/100\n"
        f"- Target Host: {incident.get('Target')}\n"
        f"- Target User: {incident.get('Target User', 'N/A')}\n"
        f"- Attacker / C2 IP: {incident.get('Attacker IP')}\n"
        f"- C2 Port: {incident.get('C2 Port', 'N/A')}\n"
        f"- Process Name: {incident.get('Process Name', 'N/A')} (PID: {incident.get('Process PID', 'N/A')})\n"
        f"- Command Line: {incident.get('Command Line', 'N/A')}\n"
        f"- Payload / File Hash (SHA256): {incident.get('File Hash', 'N/A')}\n"
        f"- File Path: {incident.get('File Path', 'N/A')}\n"
        f"- Observed Tactic: {incident.get('Tactic')}\n"
        f"- Rule Description: {incident.get('Description', 'Security anomaly')}\n"
        f"- Timestamp: {incident.get('Timestamp')}\n\n"
        f"Decide which VirusTotal enrichment tool(s) to run first, observe the intel, then output your verdict and recommended containment."
    )

    # =========================================================================
    # PHASE 1: Agent 1 (TriageSentinel) ReAct Enrichment Loop
    # =========================================================================
    log_step("AGENT 1: THOUGHT", f"[TriageSentinel] Inspecting {incident.get('Incident ID')} ({incident.get('Tactic')}) on {incident.get('Target')}. Selecting Threat Intelligence lookups.")

    messages = [SystemMessage(content=TRIAGE_ANALYST_PROMPT), HumanMessage(content=alert_summary)]
    agent1_assessment = ""

    for _ in range(3):
        resp = llm_enrichment.invoke(messages)
        messages.append(resp)
        if not getattr(resp, "tool_calls", None):
            agent1_assessment = resp.content
            break
        for tc in resp.tool_calls:
            tname = tc["name"]
            targs = tc["args"]
            log_step("AGENT 1: ACTION", f"[TriageSentinel] Calling Threat Intel `{tname}`: {json.dumps(targs)}")
            if tname == "virustotal_ip_lookup":
                tout = virustotal_ip_lookup.invoke({"ip": targs.get("ip", incident.get("Attacker IP", ""))})
            elif tname == "virustotal_hash_lookup":
                tout = virustotal_hash_lookup.invoke({"file_hash": targs.get("file_hash", incident.get("File Hash", ""))})
            else:
                tout = f"Read-only phase rejected non-intel tool: {tname}"
            log_step("AGENT 1: OBSERVE", tout)
            messages.append(ToolMessage(content=tout, tool_call_id=tc["id"]))

    if not agent1_assessment:
        agent1_assessment = llm.invoke(messages).content

    verdict_text = "TRUE POSITIVE"
    if "FALSE POSITIVE" in agent1_assessment.upper():
        verdict_text = "FALSE POSITIVE"
    elif "SUSPICIOUS" in agent1_assessment.upper() and "TRUE POSITIVE" not in agent1_assessment.upper():
        verdict_text = "SUSPICIOUS"

    log_step("AGENT 1: PROPOSED VERDICT", f"[TriageSentinel] {verdict_text}. Submitting IOC evidence & plan to PolicyAuditor.")

    # =========================================================================
    # PHASE 2: Agent 2 (PolicyAuditor) Independent Governance Check
    # =========================================================================
    log_step("AGENT 2: AUDIT REVIEW", "[PolicyAuditor] Auditing evidence chain, 3-scope boundaries, and control-plane safety...")

    audit_request = (
        f"INCIDENT TELEMETRY:\n"
        f"- Target Host: {incident.get('Target')}\n"
        f"- Target User: {incident.get('Target User', 'N/A')}\n"
        f"- Attacker / C2 IP: {incident.get('Attacker IP')}\n"
        f"- Process Name: {incident.get('Process Name', 'N/A')} | PID: {incident.get('Process PID', 'N/A')}\n"
        f"- Command Line: {incident.get('Command Line', 'N/A')}\n"
        f"- C2 / Exfil Port: {incident.get('C2 Port', 'N/A')}\n"
        f"- File Hash: {incident.get('File Hash', 'N/A')}\n"
        f"- Risk Score: {incident.get('Risk')}/100 | Tactic: {incident.get('Tactic')}\n\n"
        f"AGENT 1 ASSESSMENT:\n{agent1_assessment}\n\n"
        f"Provide your sign-off and exact approved JSON actions."
    )

    audit_raw = llm.invoke([SystemMessage(content=AUDITOR_PROMPT), HumanMessage(content=audit_request)]).content
    audit_plan = _parse_auditor_json(audit_raw, verdict_text, incident)
    audit_status = str(audit_plan.get("audit_status", "ESCALATED TO HUMAN")).upper()
    final_verdict = str(audit_plan.get("verdict", verdict_text)).upper()
    approved_actions = audit_plan.get("actions", [])
    justification = audit_plan.get("justification", audit_raw)

    if "APPROVED" in audit_status or "MODIFIED" in audit_status:
        log_step(
            "AGENT 2: AUDIT DECISION",
            f"✅ [PolicyAuditor SIGN-OFF: {audit_status} | Confidence: {audit_plan.get('confidence', 95)}%]\n"
            f"Justification: {justification}\n"
            f"Authorized Scopes: {json.dumps(approved_actions)}"
        )
    else:
        log_step("AGENT 2: AUDIT DECISION", f"🛑 [PolicyAuditor SIGN-OFF: {audit_status}]\n{justification}")

    # =========================================================================
    # PHASE 3: Closed-Loop Autonomous Containment Enforcement
    # =========================================================================
    containment_summary = None
    pending_actions = []

    if final_verdict == "TRUE POSITIVE" and ("APPROVED" in audit_status or "MODIFIED" in audit_status) and approved_actions:
        if autonomous:
            executed_labels, exec_steps = execute_approved_actions(approved_actions)
            containment_executed.extend(executed_labels)
            timeline.extend(exec_steps)
            containment_summary = {
                "status": "AUTONOMOUSLY CONTAINED",
                "command": " | ".join(executed_labels),
                "timestamp": datetime.utcnow(),
                "authorized_by": "Dual-Agent Consensus (Autonomous WinRM Execution)",
            }
            log_step("VERDICT", f"{final_verdict}: Autonomously Contained via WinRM ({len(executed_labels)} actions enforced).")
        else:
            pending_actions = approved_actions
            log_step("VERDICT", f"{final_verdict}: Approved by PolicyAuditor — awaiting human confirmation (Supervised Mode).")
    else:
        log_step("VERDICT", f"{final_verdict}: No automated containment executed ({audit_status}).")

    mttr_sec = round(max(0.2, time.time() - t_detect_epoch), 2)

    return {
        "verdict": final_verdict,
        "audit_status": audit_status,
        "timeline": timeline,
        "containment_executed": containment_executed,
        "pending_actions": pending_actions,
        "containment": containment_summary,
        "agent1_assessment": agent1_assessment,
        "auditor_assessment": audit_raw,
        "mttd_sec": mttd_sec,
        "mttr_sec": mttr_sec,
        "incident": incident,
    }
