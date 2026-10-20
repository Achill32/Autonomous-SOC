# Run this INSIDE the Windows Server Core victim VM, in an elevated PowerShell prompt,
# AFTER Part 3 of victim-vm-rebuild-and-enrollment.md has confirmed the port test succeeds.
#
# Edit the two variables below first.

$ManagerIP        = "192.168.100.113"    # Verified mirrored IP on active Wi-Fi 3 adapter
$AgentName        = "win-victim-01"       # shows up under this name in the Wazuh dashboard
$AgentMsiUrl      = "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.7-1.msi"
# If your manager isn't exactly 4.14.x, adjust the version in the URL above to match
# (agent major.minor should match the manager's).

# Optional: only needed if your dashboard's agent-enrollment page shows a password requirement.
$RegistrationPassword = ""

$ErrorActionPreference = "Stop"
$msiPath = Join-Path $env:TEMP "wazuh-agent.msi"

Write-Host "Testing connectivity to $ManagerIP:1515 before doing anything..."
$test = Test-NetConnection -ComputerName $ManagerIP -Port 1515
if (-not $test.TcpTestSucceeded) {
    Write-Host "STOP: port 1515 is not reachable from this VM. Fix networking (see Part 3 of the guide) before continuing." -ForegroundColor Red
    exit 1
}
Write-Host "Port reachable. Continuing." -ForegroundColor Green

Write-Host "Downloading Wazuh agent MSI..."
Invoke-WebRequest -Uri $AgentMsiUrl -OutFile $msiPath

Write-Host "Installing and enrolling..."
$msiArgs = @(
    "/i", "`"$msiPath`"",
    "/q",
    "WAZUH_MANAGER=`"$ManagerIP`"",
    "WAZUH_REGISTRATION_SERVER=`"$ManagerIP`"",
    "WAZUH_AGENT_NAME=`"$AgentName`""
)
if ($RegistrationPassword -ne "") {
    $msiArgs += "WAZUH_REGISTRATION_PASSWORD=`"$RegistrationPassword`""
}
Start-Process msiexec.exe -ArgumentList $msiArgs -Wait

Write-Host "Starting the Wazuh agent service..."
NET START WazuhSvc

Write-Host ""
Write-Host "Tailing ossec.log — look for 'Connected to the server'. Ctrl+C to stop watching once you see it."
Start-Sleep -Seconds 3
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 30 -Wait
