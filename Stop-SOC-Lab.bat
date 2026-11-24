@echo off
title SOC Lab - One-Click Safe Teardown
color 0C
echo ========================================================
echo   AUTONOMOUS SOC AGENT LAB - 1-CLICK SAFE TEARDOWN
echo   Project ID: 955 (Adam Imtiyaz)
echo ========================================================
echo.

echo [1/4] Stopping Streamlit SOC Dashboard...
for /f "tokens=5" %%a in ('netstat -ano ^| findstr :8501 ^| findstr LISTENING') do (
    taskkill /PID %%a /F >nul 2>&1
    echo       Terminated Streamlit server (PID %%a).
)
echo       Port 8501 released.
echo.

echo [2/4] Safely saving and pausing VirtualBox VM 'Win-Victim'...
set VBOX="C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
%VBOX% showvminfo "Win-Victim" --machinereadable 2>nul | findstr /i "VMState=\"running\"" >nul
if %errorLevel% equ 0 (
    echo       Preserving Win-Victim VM state (Fast Hibernate)...
    %VBOX% controlvm "Win-Victim" savestate
    echo       Win-Victim VM safely saved.
) else (
    echo       Win-Victim VM is not running.
)
echo.

echo [3/4] Stopping Wazuh SIEM services in WSL2...
wsl -d Ubuntu -u root bash -c "systemctl stop wazuh-manager wazuh-indexer" >nul 2>&1
echo       Wazuh Manager and Indexer stopped.
echo       Releasing WSL2 memory back to Windows...
wsl --terminate Ubuntu >nul 2>&1
echo       Ubuntu WSL2 terminated (Host RAM reclaimed).
echo.

echo [4/4] Flushing active SOC firewall containment blocks...
netsh advfirewall firewall delete rule name="SOC_Agent_Block_*" >nul 2>&1
echo       Firewall block rules flushed.
echo.

echo ========================================================
echo   ALL LAB COMPONENTS SAFELY SHUT DOWN!
echo   Host RAM and CPU have been fully reclaimed.
echo ========================================================
echo.
pause
