# Windows Server Core Victim VM Rebuild & Wazuh Enrollment Guide
> **Updated for FYP2 Prep Phase** | **Target Host IP:** `192.168.100.113` | **RAM Budget:** 1.5 GB

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Host["Windows 11 Host (16GB RAM)"]
        subgraph WSL2["WSL2 Ubuntu (3GB Cap)"]
            WM["Wazuh Manager\n(Ports: 1514, 1515, 55000)"]
            WI["Wazuh Indexer (512MB Heap)"]
            WD["Wazuh Dashboard (:443)"]
        end
        subgraph VBox["VirtualBox Hypervisor"]
            VM["Win-Victim (Server Core)\n1.5 GB RAM | 2 vCPUs\nBridged to Wi-Fi 3"]
        end
    end
    VM -->|"Enrollment: TCP 1515"| WM
    VM -->|"Events: TCP 1514"| WM
```

---

## Current Status Checklist

| Step | Requirement | Status | Details |
|---|---|---|---|
| **0.1** | WSL2 Mirrored Networking | ✅ **DONE** | Host and WSL both share `192.168.100.113` |
| **0.2** | Host Firewall Rules | ✅ **DONE** | Ports 1514, 1515, 55000 allowed inbound |
| **0.3** | Wazuh Services | ✅ **DONE** | Manager, Indexer, Dashboard active on `3GB` footprint |
| **1.0** | Download Windows Server ISO | ⏳ **PENDING** | Microsoft Eval Center (Server 2025) |
| **2.0** | Create VirtualBox VM | ⏳ **PENDING** | 1.5 GB RAM, Bridged Adapter |
| **3.0** | Install Windows Server Core | ⏳ **PENDING** | Standard Eval (No Desktop Experience) |
| **4.0** | Network & Port Verification | ⏳ **PENDING** | `Test-NetConnection` to `192.168.100.113:1515` |
| **5.0** | Agent Installation & Enrollment | ⏳ **PENDING** | Run silent MSI install |
| **6.0** | Dashboard Verification | ⏳ **PENDING** | `win-victim-01` reports **Active** |

---

## Step 1: Download the Windows Server ISO

1. Navigate to: [Microsoft Evaluation Center — Windows Server 2025](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025)
2. Under **Windows Server 2025**, select **Download the 64-bit edition ISO**.
3. Fill in the evaluation registration (free, 180-day trial).
4. Save the ISO file to your `Downloads` directory (approx. 5 GB).

---

## Step 2: Create & Configure the VirtualBox VM

Open **Oracle VirtualBox** and click **New**:

### 1. Name and Operating System
* **Name**: `Win-Victim`
* **Folder**: Default VirtualBox VMs folder
* **ISO Image**: Browse and select the downloaded Windows Server 2025 ISO
* **Type**: `Microsoft Windows`
* **Version**: `Windows 2022 (64-bit)` or `Windows 2025 (64-bit)`
* Check the box: **"Skip Unattended Installation"** *(Crucial so you can select Server Core manually)*

### 2. Hardware Allocation (Tuned for 16GB Host)
* **Base Memory (RAM)**: **`1536 MB`** (or `2048 MB` maximum).
  > **Why 1.5 GB?** Server Core runs comfortably without desktop graphics. Keeping it at 1.5 GB prevents Windows from exceeding 75% total memory usage.
* **Processors**: **`2 CPUs`**

### 3. Hard Disk
* **Create a Virtual Hard Disk Now**: `40.00 GB`
* **Disk file type**: `VDI (VirtualBox Disk Image)`
* **Storage on physical hard disk**: `Dynamically allocated`

### 4. Network Configuration (Critical)
Before powering on:
1. Select `Win-Victim` → Click **Settings (⚙️)**.
2. Go to **Network** → **Adapter 1**:
   * **Attached to**: `Bridged Adapter`
   * **Name**: Select **`Wireless LAN adapter Wi-Fi 3`** (or whatever Wi-Fi device currently connects to your home/campus router).
   * **Advanced** → **Promiscuous Mode**: `Deny` (default is fine).
3. Click **OK**.

---

## Step 3: Install Windows Server Core

1. Start the `Win-Victim` VM.
2. When prompted *"Press any key to boot from CD or DVD..."*, press **Space** or **Enter**.
3. **Language & Regional Settings**: Click **Next** → Click **Install Now**.
4. **Select Operating System**:
   * Choose: **`Windows Server 2025 Standard Evaluation`** (the first option **WITHOUT** *"Desktop Experience"*).
   * Click **Next**.
5. Accept license terms → Select **Custom: Install Microsoft Server Operating System only (advanced)**.
6. Select **Drive 0 Unallocated Space (40.0 GB)** → Click **Next**.
7. Setup will copy files and reboot automatically.
8. Upon reboot, Windows will display: *"The user's password must be changed before signing in."*
   * Press **Enter** on `<OK>`.
   * Set your local Administrator password (e.g. `P@ssw0rd2026!` or your preferred lab password).
9. You will be greeted by the black Command Prompt window (`cmd.exe`) and blue `sconfig` menu.

---

## Step 4: Verify Network Connectivity to Host

In the VM's command prompt:
1. Type `powershell` and press **Enter** to open PowerShell.
2. Check that the VM received a valid IP address from your Wi-Fi router:
   ```powershell
   ipconfig
   ```
   *(It should have an IPv4 address like `192.168.100.x` on the same subnet as your host).*

3. Test connectivity to your host and the Wazuh registration port:
   ```powershell
   ping 192.168.100.113
   Test-NetConnection -ComputerName 192.168.100.113 -Port 1515
   ```
   > **Verification**: `TcpTestSucceeded : True` MUST appear.  
   > If it says `False`, stop and verify that the VM adapter is Bridged to your active Wi-Fi connection.

---

## Step 5: Install & Enroll the Wazuh Agent

Inside the VM's PowerShell window, copy-paste this block:

```powershell
# 1. Download the matching 4.14 agent installer
$msiUrl = "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.7-1.msi"
$msiPath = "$env:TEMP\wazuh-agent.msi"
Write-Host "Downloading Wazuh agent..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $msiUrl -OutFile $msiPath

# 2. Silently install and register with Wazuh Manager
Write-Host "Enrolling agent with Wazuh Manager at 192.168.100.113..." -ForegroundColor Cyan
$installArgs = @(
    "/i", "`"$msiPath`"",
    "/q",
    "WAZUH_MANAGER=`"192.168.100.113`"",
    "WAZUH_REGISTRATION_SERVER=`"192.168.100.113`"",
    "WAZUH_AGENT_NAME=`"win-victim-01`""
)
Start-Process msiexec.exe -ArgumentList $installArgs -Wait

# 3. Start the Wazuh agent service
Write-Host "Starting WazuhSvc service..." -ForegroundColor Green
NET START WazuhSvc

# 4. Tail the log to verify active connection
Write-Host "Monitoring ossec.log (Look for 'Connected to the server')..." -ForegroundColor Yellow
Start-Sleep -Seconds 3
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 30 -Wait
```

Once you see:
```text
2026/... wazuh-agent: INFO: Connected to the server (192.168.100.113:1514)
```
Press **Ctrl + C** to exit the log tail. Enrollment is complete!

---

## Step 6: Verify in Wazuh Dashboard

1. On your Windows host, open Google Chrome and navigate to:
   **`https://localhost`**
2. Log in with your admin credentials.
3. In the left navigation menu, go to **Endpoints Summary** (or **Agents**).
4. You should see:
   * **Name**: `win-victim-01`
   * **IP**: `192.168.100.x`
   * **Status**: 🟢 **Active**
   * **OS**: `Microsoft Windows Server 2025 Standard Evaluation`
