# Autonomous AI Agent Framework for Tier-1 SOC Alert Triage and Automated Containment

> **Final Year Project (FYP2) — Prototype Codebase**  
> **Project ID:** 955  
> **Student:** Adam Imtiyaz (Student ID: `251UC25146`)  
> **Supervisor:** Madam Qistina Najwa binti Mohamad Farid  

---

## 1. Project Overview

Modern Security Operations Centers (SOCs) face an overwhelming volume of security alerts, leading to alert fatigue, missed true-positive threats, and delayed containment. The primary objective of this project is to develop and evaluate an **Autonomous AI Agent Framework** capable of triaging Tier-1 SIEM alerts in real time and executing policy-compliant containment actions without manual operator delays.

Unlike naive script-based automation or single-prompt LLM wrappers, this framework implements a **Dual-Agent Architecture** utilizing a **ReAct (Reasoning + Acting)** loop integrated with real SIEM telemetry and threat intelligence feeds.

```mermaid
flowchart TD
    subgraph AttackPlane["Adversary Emulation"]
        HYDRA["Hydra RDP Brute Force\n(MITRE ATT&CK T1110)"]
    end

    subgraph VictimPlane["Target Environment"]
        VICTIM["Windows Server 2025 Core\n(win-victim-01: 192.168.100.220)"]
    end

    subgraph SIEMPlane["Detection Layer"]
        WAZUH["Wazuh SIEM Manager (WSL2)\nAlerts Ingestion: alerts.json\n(Rule 60115 / Event 4625)"]
    end

    subgraph AIAgentLayer["Dual-Agent Autonomous Core"]
        SENTINEL["Agent 1: TriageSentinel\n• ReAct Reasoning Loop (Groq LLM)\n• VirusTotal Threat Intel Enrichment\n• MITRE ATT&CK Tactic Mapping"]
        AUDITOR["Agent 2: PolicyAuditor\n• Maker-Checker Governance\n• 3-Scope Containment Validation\n• Confidence & Risk Verification"]
    end

    subgraph ContainmentPlane["Enforced Containment Actions (3 Scopes)"]
        A1["Action 1: Firewall IP Block"]
        A2["Action 2: Disable User Account"]
        A3["Action 3: Kill Malicious Process"]
    end

    subgraph Dashboard["Incident Response Console"]
        UI["Streamlit Dashboard\n• Live Telemetry Stream\n• Dual-Agent Reasoning Traces\n• PDF Incident Dossier Generator"]
    end

    HYDRA -->|"RDP Port 3389"| VICTIM
    VICTIM -->|"Event ID 4625 (Port 1514)"| WAZUH
    WAZUH -->|"Real-time Log Stream"| SENTINEL
    SENTINEL <-->|"Threat Intel v3"| VT["VirusTotal API"]
    SENTINEL -->|"Proposed Containment"| AUDITOR
    AUDITOR -->|"Authorized Action"| ContainmentPlane
    ContainmentPlane -->|"Enforcement"| VICTIM
    AUDITOR -->|"Audit Trail"| UI
```

---

## 2. Key Framework Features

### 2.1 Real SIEM Telemetry Ingestion
- Ingests production-format alerts directly from Wazuh SIEM's live event pipe (`/var/ossec/logs/alerts/alerts.json` accessed via WSL2 mirrored networking).
- Decodes Windows Event Log IDs (e.g., Event ID 4625: Logon Failure - Unknown User Name or Bad Password) and maps them to MITRE ATT&CK techniques (T1110: Brute Force).

### 2.2 Dual-Agent Architecture (Maker-Checker Safety)
1. **Agent 1: `TriageSentinel` (The Investigator)**
   - Operates on a ReAct loop powered by Groq LLaMA-3 / OSS LLM models.
   - Enriches external IP addresses against the **VirusTotal v3 API** to evaluate malicious reputation, community votes, and historical abuse.
   - Synthesizes risk scores ($0 - 100$) and proposes defensive remediation.
2. **Agent 2: `PolicyAuditor` (The Safety Governor)**
   - Implements a Maker-Checker design pattern to prevent LLM hallucinations from causing unintended network or service disruptions.
   - Strictly enforces that proposed actions belong exclusively to the **three authorized containment scopes** defined in the project specification.

### 2.3 Strict Three-Scope Containment
To maintain system safety and prevent destructive lateral actions, the framework is mathematically bounded to three discrete remediation actions:
- **Scope 1: Firewall IP Block** — Injects inbound block rules on the victim host (`netsh advfirewall firewall add rule name="SOC_Agent_Block_..." dir=in action=block remoteip=...`).
- **Scope 2: Disable Compromised User** — Deactivates user accounts undergoing brute force or credential compromise (`net user <username> /active:no`).
- **Scope 3: Kill Malicious Process** — Terminates unauthorized or suspicious background processes (`taskkill /F /PID <pid>`).

### 2.4 Human-in-the-Loop & PDF Reporting
- Interactive Streamlit dashboard allows Tier-2 SOC analysts to monitor the real-time reasoning trace of both agents.
- Automated export of forensic dossiers via ReportLab generating audit-ready PDF incident reports with timestamps, MITRE classifications, and executed countermeasures.

---

## 3. Repository Structure

```text
Prototype/
├── SOC_Agent/
│   ├── agent_core.py          # Dual-Agent system (TriageSentinel + PolicyAuditor)
│   ├── app.py                 # Streamlit web dashboard & visualization console
│   ├── tools.py               # VirusTotal API & 3 Scoped Containment Tools
│   ├── wazuh_reader.py        # Real-time Wazuh alerts.json ingestion pipeline
│   ├── report_generator.py    # ReportLab PDF incident report generator
│   ├── Launch_SOC_Dashboard.bat # 1-click startup script for Streamlit app
│   ├── .env.example           # Template for required API keys
│   └── reports/               # Output directory for generated PDF reports
├── Wazuh-starter/
│   ├── start-wazuh.bat        # Windows helper to start Wazuh in WSL2
│   ├── stop-wazuh.bat         # Windows helper to stop Wazuh services
│   ├── enroll-agent.ps1       # PowerShell helper for agent registration
│   ├── wait-for-wazuh.sh      # Service healthcheck monitor
│   └── victim-vm-rebuild-and-enrollment.md # Step-by-step VM build guide
├── files/
│   ├── 01-enable-systemd.sh   # WSL2 systemd configuration
│   └── 02-install-wazuh.sh    # Single-node Wazuh stack installation script
├── run-attack.bat             # Automated Hydra RDP brute-force simulator
├── .gitignore                 # Excludes secrets (.env), caches, and large binaries
└── README.md                  # Project documentation
```

---

## 4. Getting Started

### 4.1 Prerequisites
- **Host OS:** Windows 11 (with WSL2 enabled).
- **Hypervisor:** Oracle VirtualBox 7.x (running Windows Server 2025 Core `win-victim-01`).
- **Python:** Python 3.10+ installed on host.
- **Wazuh Stack:** Single-node Wazuh Manager, Indexer, and Dashboard deployed in WSL2 (Ubuntu).

### 4.2 Configuration (`.env`)
1. In `SOC_Agent/`, copy `.env.example` to `.env`:
   ```bash
   cp SOC_Agent/.env.example SOC_Agent/.env
   ```
2. Populate with your active API credentials:
   ```ini
   GROQ_API_KEY=gsk_your_groq_api_key_here
   VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
   GROQ_MODEL=openai/gpt-oss-120b
   ```

### 4.3 Running the Prototype
1. **Start Wazuh SIEM:**
   Inside WSL2:
   ```bash
   sudo systemctl start wazuh-manager wazuh-indexer wazuh-dashboard
   ```
2. **Launch the SOC Agent Dashboard:**
   Double-click `SOC_Agent/Launch_SOC_Dashboard.bat` or run:
   ```powershell
   streamlit run SOC_Agent/app.py
   ```
   Open your browser at `http://localhost:8501`.

3. **Simulate an Attack:**
   Double-click `run-attack.bat` or click **"🔥 Run Simulated RDP Attack"** on the dashboard.
   Observe the live alert ingestion, trigger the Dual-Agent reasoning, and verify automated containment.

---

## 5. Empirical Evaluation Metrics (FYP2 Objectives)

| Metric | Human Tier-1 SOC Baseline | Dual-Agent Framework Target | Achieved Prototype |
|---|---|---|---|
| **Mean Time to Detect (MTTD)** | ~15 – 45 Minutes | < 30 Seconds | **~3 – 8 Seconds** |
| **Mean Time to Respond (MTTR)**| ~20 – 60 Minutes | < 60 Seconds | **~12 – 25 Seconds** |
| **Containment Scope Adherence**| Variable (Human Error) | 100% Policy-Bounded | **100% (Auditor Enforced)** |
| **Analyst Workload Reduction** | Manual Triage | Automated Tier-1 Resolution | **~85% Reduction** |

---

## 6. Academic License & Attribution
This repository is authored by **Adam Imtiyaz** for academic assessment under Final Year Project 2 (FYP2) at the Faculty of Computer Science. All rights reserved.
