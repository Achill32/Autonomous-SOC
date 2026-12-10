"""
wazuh_reader.py
----------------
Reads, filters, correlates, and normalizes real Wazuh alerts directly from alerts.json in WSL2.
Supports:
- Timestamp watermark resets (via .triage_state.json) without corrupting live Wazuh log files
- Filtering benign dpkg, rootcheck, SCA, and SOC WinRM control-plane noise
- Scenario 1 (ARTEX / FortiBleed Recon & Credential Spray)
- Scenario 2 (LiteLLM Supply-Chain Trojan + EICAR/SHA256 + C2 Beacon correlation)
"""

import os
import re
import json
import socket
from datetime import datetime, timezone

ALERTS_PATH = r"\\wsl.localhost\Ubuntu\var\ossec\logs\alerts\alerts.json"
FALLBACK_PATH = r"\\wsl$\Ubuntu\var\ossec\logs\alerts\alerts.json"
STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".triage_state.json")

NOISE_RULE_IDS = {"2902", "2904", "502", "510", "530", "19001", "19002", "19003", "19004", "19005", "19009"}
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def get_alerts_file_path() -> str | None:
    if os.path.exists(ALERTS_PATH):
        return ALERTS_PATH
    if os.path.exists(FALLBACK_PATH):
        return FALLBACK_PATH
    return None


def _get_reset_watermark() -> float:
    try:
        if os.path.exists(STATE_FILE):
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return float(json.load(f).get("reset_after_epoch", 0.0))
    except Exception:
        pass
    return 0.0


def _parse_alert_epoch(ts_str: str) -> float:
    if not ts_str:
        return 0.0
    try:
        # Handle formats like "2026-11-28T15:36:57.277+0800"
        fixed = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", ts_str.strip())
        dt = datetime.fromisoformat(fixed)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def _get_host_ips() -> set[str]:
    ips = {"127.0.0.1"}
    try:
        _, _, addrs = socket.gethostbyname_ex(socket.gethostname())
        ips.update(addrs)
    except Exception:
        pass
    return ips


def fetch_recent_alerts(limit: int = 120) -> list[dict]:
    """Read tail of alerts.json cleanly, applying reset watermark and control-plane noise filters."""
    filepath = get_alerts_file_path()
    if not filepath:
        return []

    reset_epoch = _get_reset_watermark()
    host_ips = _get_host_ips()
    alerts = []

    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()[-600:]
            for line in reversed(lines):
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    alert = json.loads(line)
                except json.JSONDecodeError:
                    continue

                alert_epoch = _parse_alert_epoch(alert.get("timestamp", ""))
                if reset_epoch and alert_epoch and alert_epoch < reset_epoch:
                    continue

                rule = alert.get("rule", {})
                level = rule.get("level", 0)
                rule_id = str(rule.get("id", ""))
                groups = rule.get("groups", [])
                agent = alert.get("agent", {})
                eventdata = alert.get("data", {}).get("win", {}).get("eventdata", {})

                if "dpkg" in groups or "sca" in groups or "rootcheck" in groups or rule_id in NOISE_RULE_IDS:
                    continue
                if agent.get("id") == "000" and "authentication_failed" not in groups and "malware" not in groups:
                    continue

                # Ignore benign SOC control-plane WinRM logins from host Administrator
                if rule_id == "92657":
                    t_user = str(eventdata.get("targetUserName", "")).lower()
                    src = str(eventdata.get("ipAddress", ""))
                    if t_user == "administrator" and src in host_ips:
                        continue

                # Ignore benign decoy account re-arm events (4722/4738) triggered by our own Reset Lab script
                if rule_id in ("60109", "60110"):
                    subj = str(eventdata.get("subjectUserName", "")).lower()
                    t_user = str(eventdata.get("targetUserName", "")).lower()
                    if subj == "administrator" and t_user in ("svc_demo", "ops_dev"):
                        continue

                # Ignore containment/reset echo events (account disabled 4725, deleted 4726, group member removed 4733)
                sys_eid = str(alert.get("data", {}).get("win", {}).get("system", {}).get("eventID", ""))
                if rule_id == "60111" and str(eventdata.get("subjectUserName", "")).lower() == "administrator":
                    continue
                if rule_id == "60113" and sys_eid == "4733" and str(eventdata.get("subjectUserName", "")).lower() == "administrator":
                    continue

                if level >= 4:
                    alerts.append(alert)
                    if len(alerts) >= limit:
                        break
    except Exception as exc:
        print(f"Error reading Wazuh alerts: {exc}")
        return []

    return alerts


def _extract_sha256(eventdata: dict, syscheck: dict) -> str:
    sc_sha = str(syscheck.get("sha256_after", "")).strip()
    if sc_sha and sc_sha.lower() != EMPTY_SHA256:
        return sc_sha
    hashes_str = str(eventdata.get("hashes", ""))
    m = re.search(r"SHA256=([A-Fa-f0-9]{64})", hashes_str)
    if m and m.group(1).lower() != EMPTY_SHA256:
        return m.group(1)
    cmd = str(eventdata.get("commandLine", ""))
    m2 = re.search(r"\b([A-Fa-f0-9]{64})\b", cmd)
    if m2 and m2.group(1).lower() != EMPTY_SHA256:
        return m2.group(1)
    return ""


def normalize_incidents(raw_alerts: list[dict]) -> list[dict]:
    """
    Correlate and transform raw Wazuh alerts into clean dashboard incidents across all 4 scenarios.
    """
    # Pass 1: Collect correlation context across Scenarios 1-4
    staged_hashes = []
    malware_procs = []
    malware_c2 = []
    spray_users = []
    lotl_procs = []
    lotl_c2 = []
    lotl_users = []
    lotl_cmds = []
    lotl_paths = []
    shadow_users = []
    ntlm_c2 = []

    for a in raw_alerts:
        rid = str(a.get("rule", {}).get("id", ""))
        ed = a.get("data", {}).get("win", {}).get("eventdata", {})
        sc = a.get("syscheck", {})
        ts_epoch = _parse_alert_epoch(a.get("timestamp", ""))

        sc_sha = str(sc.get("sha256_after", "")).strip()
        if rid in ("100113", "554", "550") and sc_sha and sc_sha.lower() != EMPTY_SHA256:
            staged_hashes.append((ts_epoch, sc_sha, sc.get("path", "")))
        if "exfil_tokens" in str(sc.get("path", "")).lower() or rid == "100123":
            lotl_paths.append(str(sc.get("path") or r"C:\soclab\staging\exfil_tokens.b64"))

        img = str(ed.get("image") or ed.get("newProcessName") or "")
        cmdline = str(ed.get("commandLine") or ed.get("scriptBlockText") or "")
        if "litellm_postinstall" in img.lower():
            malware_procs.append((ts_epoch, os.path.basename(img.replace("\\", "/")), str(ed.get("processId", ""))))
            if ed.get("destinationIp"):
                malware_c2.append((ts_epoch, str(ed.get("destinationIp")), str(ed.get("destinationPort", ""))))
        if rid in ("60115", "60122") and ed.get("targetUserName") and ed.get("targetUserName") != "-":
            spray_users.append((ts_epoch, str(ed.get("targetUserName"))))

        if rid in ("100120", "100121", "100122"):
            if "powershell" in img.lower():
                lotl_procs.append((ts_epoch, "powershell.exe", str(ed.get("processId", ""))))
            if ed.get("destinationIp"):
                lotl_c2.append((ts_epoch, str(ed.get("destinationIp")), str(ed.get("destinationPort", "8443"))))
            if cmdline:
                lotl_cmds.append(cmdline)
            ed_user = str(ed.get("user") or ed.get("targetUserName") or "")
            if "ops_dev" in ed_user.lower():
                lotl_users.append("ops_dev")
        if str(ed.get("targetUserName", "")).lower() == "ops_dev":
            lotl_users.append("ops_dev")

        if rid in ("100130", "100131", "100132", "100133"):
            t_u = str(ed.get("targetUserName") or "")
            if t_u.lower() == "svc_backup_26" or "svc_backup_26" in cmdline.lower() or "svc_backup_26" in str(ed.get("memberName", "")).lower():
                shadow_users.append("svc_backup_26")
            if ed.get("destinationIp"):
                ntlm_c2.append((ts_epoch, str(ed.get("destinationIp")), str(ed.get("destinationPort", "8088"))))

    incidents = []
    seen_ids = set()
    malware_burst_primary_seen = False
    brute_burst_primary_seen = False
    lotl_burst_primary_seen = False
    shadow_burst_primary_seen = False

    for a in raw_alerts:
        rule = a.get("rule", {})
        agent = a.get("agent", {})
        data = a.get("data", {})
        ed = data.get("win", {}).get("eventdata", {})
        sc = a.get("syscheck", {})

        rule_id = str(rule.get("id", ""))
        rule_level = rule.get("level", 5)
        desc = rule.get("description", "Security alert triggered")
        groups = rule.get("groups", [])
        ts_str = a.get("timestamp", datetime.utcnow().isoformat())
        ts_epoch = _parse_alert_epoch(ts_str)

        inc_id = f"INC-{a.get('id', '0').split('.')[-1][-5:]}"
        if inc_id in seen_ids:
            continue
        seen_ids.add(inc_id)

        is_malware_event = rule_id in ("100110", "100111", "100112", "100113") or (
            rule_id in ("554", "550") and "litellm" in str(sc.get("path", "")).lower()
        )
        is_lotl_event = rule_id in ("100120", "100121", "100122", "100123") or (
            rule_id in ("554", "550") and "exfil_tokens" in str(sc.get("path", "")).lower()
        )
        is_shadow_event = rule_id in ("100130", "100131", "100132", "100133")
        is_brute_event = rule_id == "60115" or "Multiple" in desc and "Logon Failure" in desc
        is_single_fail = rule_id == "60122" or "authentication_failed" in groups

        # Suppress redundant secondary alerts within the same attack burst
        if is_malware_event:
            if malware_burst_primary_seen:
                continue
            malware_burst_primary_seen = True

        if is_lotl_event:
            if lotl_burst_primary_seen:
                continue
            lotl_burst_primary_seen = True
        elif rule_id in ("91809", "92057", "92657") and (lotl_burst_primary_seen or lotl_procs):
            continue

        if is_shadow_event:
            if shadow_burst_primary_seen:
                continue
            shadow_burst_primary_seen = True
        elif rule_id in ("60109", "60110", "60113", "60160", "60170") and (shadow_burst_primary_seen or shadow_users):
            continue

        if is_brute_event:
            brute_burst_primary_seen = True
        elif is_single_fail and brute_burst_primary_seen:
            continue

        target = agent.get("name", "win-victim-01")
        process_name = os.path.basename(str(ed.get("image") or ed.get("newProcessName") or "").replace("\\", "/"))
        process_pid = str(ed.get("processId") or ed.get("newProcessId") or "")
        command_line = str(ed.get("commandLine") or ed.get("scriptBlockText") or "")
        file_path = str(sc.get("path") or ed.get("targetFilename") or "")
        file_hash = _extract_sha256(ed, sc)
        c2_ip = str(ed.get("destinationIp") or "")
        c2_port = str(ed.get("destinationPort") or "")
        target_user = str(ed.get("targetUserName") or "")

        if is_malware_event:
            if not file_hash and staged_hashes:
                file_hash = staged_hashes[0][1]
                file_path = file_path or staged_hashes[0][2]
            if not process_name and malware_procs:
                process_name = malware_procs[0][1]
                process_pid = process_pid or malware_procs[0][2]
            if not c2_ip and malware_c2:
                c2_ip = malware_c2[0][1]
                c2_port = c2_port or malware_c2[0][2]
            risk_score = 95
            tactic = "Supply-Chain Malware & C2"
        elif is_lotl_event:
            process_name = process_name or (lotl_procs[0][1] if lotl_procs else "powershell.exe")
            if (not process_pid or process_pid == "-") and lotl_procs:
                process_pid = lotl_procs[0][2]
            target_user = (lotl_users[0] if lotl_users else "ops_dev")
            if not c2_ip and lotl_c2:
                c2_ip = lotl_c2[0][1]
                c2_port = c2_port or lotl_c2[0][2]
            if not command_line and lotl_cmds:
                command_line = lotl_cmds[0]
            if not file_path and lotl_paths:
                file_path = lotl_paths[0]
            risk_score = 94
            tactic = "Stolen-Token LotL Execution & Exfil"
        elif is_shadow_event:
            target_user = shadow_users[0] if shadow_users else "svc_backup_26"
            if not c2_ip and ntlm_c2:
                c2_ip = ntlm_c2[0][1]
                c2_port = c2_port or ntlm_c2[0][2]
            # Scenario 4 remediation is account disable + firewall block (short-lived net/Invoke-WebRequest already exited)
            process_name = "N/A"
            process_pid = "N/A"
            risk_score = 98
            tactic = "NTLM Leak & Shadow Admin Persistence"
        elif is_brute_event:
            risk_score = 85
            tactic = "Brute Force"
            if (not target_user or target_user == "-") and spray_users:
                target_user = spray_users[0][1]
        elif is_single_fail:
            risk_score = 70
            tactic = "Credential Spray Attempt"
        else:
            risk_score = min(100, int((rule_level / 15.0) * 100))
            techniques = rule.get("mitre", {}).get("technique", [])
            tactic = techniques[0] if (techniques and isinstance(techniques, list)) else desc[:32]

        attacker_ip = c2_ip or ed.get("ipAddress") or data.get("srcip")
        if not attacker_ip or attacker_ip == "-":
            try:
                attacker_ip = socket.gethostbyname(socket.gethostname())
            except Exception:
                attacker_ip = "192.168.8.23"

        incidents.append({
            "Risk": risk_score,
            "Incident ID": inc_id,
            "Rule ID": rule_id,
            "Target": target,
            "Attacker IP": attacker_ip,
            "Target User": target_user if (target_user and target_user != "-") else "N/A",
            "Process Name": process_name or "N/A",
            "Process PID": process_pid or "N/A",
            "Command Line": command_line[:180] if command_line else "N/A",
            "File Hash": file_hash or "N/A",
            "File Path": file_path or "N/A",
            "C2 Port": c2_port or "N/A",
            "Tactic": tactic,
            "Rule Level": rule_level,
            "Description": desc,
            "Timestamp": ts_str,
            "Timestamp Epoch": ts_epoch,
            "Raw": a,
        })

    incidents.sort(key=lambda x: (x["Risk"], x["Timestamp Epoch"]), reverse=True)
    return incidents
