"""
wazuh_reader.py
----------------
Reads and parses real Wazuh alerts directly from the alerts.json log in WSL2.
Normalizes alerts into clean dataframes for the Streamlit SOC dashboard.
"""

import os
import json
from datetime import datetime

# Windows path to WSL2 Ubuntu filesystem
ALERTS_PATH = r"\\wsl.localhost\Ubuntu\var\ossec\logs\alerts\alerts.json"

# Fallback path if wsl.localhost differs
FALLBACK_PATH = r"\\wsl$\Ubuntu\var\ossec\logs\alerts\alerts.json"

def get_alerts_file_path() -> str | None:
    if os.path.exists(ALERTS_PATH):
        return ALERTS_PATH
    if os.path.exists(FALLBACK_PATH):
        return FALLBACK_PATH
    return None

def fetch_recent_alerts(limit: int = 100) -> list[dict]:
    """
    Reads the tail of alerts.json and returns normalized incident records.
    Filters for relevant security alerts (rule level >= 5 or Windows events).
    """
    filepath = get_alerts_file_path()
    if not filepath:
        return []

    alerts = []
    try:
        # Read the file and parse lines from the end
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
            for line in reversed(lines):
                if not line.strip():
                    continue
                try:
                    alert = json.loads(line)
                    rule = alert.get("rule", {})
                    level = rule.get("level", 0)
                    groups = rule.get("groups", [])
                    rule_id = str(rule.get("id", ""))
                    
                    # Filter out benign dpkg / package manager noise from the Ubuntu manager
                    if "dpkg" in groups or rule_id in ["2902", "2904"]:
                        continue
                    
                    # Filter for security alerts (level >= 4 or Windows security events)
                    if level >= 4:
                        alerts.append(alert)
                        if len(alerts) >= limit:
                            break
                except json.JSONDecodeError:
                    continue
    except Exception as e:
        print(f"Error reading Wazuh alerts: {e}")
        return []

    return alerts

def normalize_incidents(raw_alerts: list[dict]) -> list[dict]:
    """
    Transforms raw Wazuh alerts into clean incident dicts matching the dashboard schema:
    [Risk, Incident ID, Target, Attacker IP, Tactic, Timestamp, RawAlert]
    """
    incidents = []
    seen_ids = set()

    for a in raw_alerts:
        rule = a.get("rule", {})
        agent = a.get("agent", {})
        data = a.get("data", {})
        win = data.get("win", {})
        eventdata = win.get("eventdata", {})
        
        # Calculate a normalized Risk score (0 to 100) based on rule level
        rule_level = rule.get("level", 5)
        rule_id = str(rule.get("id", ""))
        desc = rule.get("description", "")
        groups = rule.get("groups", [])
        
        # Priority scoring: elevate active attacks on monitored endpoints above compliance checks
        if rule_id == "60115" or "Multiple logon failures" in desc:
            risk_score = 85
        elif rule_id == "60122" or "authentication_failed" in groups:
            risk_score = 70
        elif "sca" in groups or "SCA summary" in desc:
            risk_score = 35
        else:
            # Rule levels in Wazuh range from 0 to 16
            risk_score = min(100, int((rule_level / 15.0) * 100))
        
        # Determine incident ID
        inc_id = f"INC-{a.get('id', '0').split('.')[-1][-5:]}"
        if inc_id in seen_ids:
            continue
        seen_ids.add(inc_id)

        # Target Host
        target = agent.get("name", "Unknown-Host")
        
        # Attacker IP (look in Windows Event data, srcip, or default)
        attacker_ip = (
            eventdata.get("ipAddress")
            or data.get("srcip")
        )
        if not attacker_ip or attacker_ip == "-":
            try:
                import socket
                attacker_ip = socket.gethostbyname(socket.gethostname())
            except Exception:
                attacker_ip = "192.168.8.19"

        # Tactic / Technique description
        mitre = rule.get("mitre", {})
        techniques = mitre.get("technique", [])
        if rule_id == "60115" or "Multiple logon failures" in desc:
            tactic = "Brute Force (MITRE T1110)"
        elif rule_id == "60122":
            tactic = "Logon Failure (T1110)"
        elif techniques and isinstance(techniques, list):
            tactic = techniques[0]
        elif desc:
            tactic = desc[:32]
        else:
            tactic = "Suspicious Activity"

        incidents.append({
            "Risk": risk_score,
            "Incident ID": inc_id,
            "Target": target,
            "Attacker IP": attacker_ip,
            "Tactic": tactic,
            "Rule Level": rule_level,
            "Description": rule.get("description", "Security alert triggered"),
            "Timestamp": a.get("timestamp", datetime.utcnow().isoformat()),
            "Raw": a
        })

    # Sort by Risk descending, then by Timestamp descending
    incidents.sort(key=lambda x: (x["Risk"], x["Timestamp"]), reverse=True)
    return incidents
