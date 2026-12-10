@echo off
title SOC Lab - One-Click Master Startup
color 0B
set WSL_UTF8=1
echo ========================================================
echo   AUTONOMOUS SOC AGENT LAB - 1-CLICK STARTUP
echo   Project ID: 955 (Adam Imtiyaz)
echo ========================================================
echo.

echo [1/4] Starting Wazuh Manager ^& Indexer in WSL2...
wsl -d Ubuntu -u root bash -c "systemctl start wazuh-manager wazuh-indexer"
echo       Wazuh services started.
echo.

echo [2/4] Checking and starting VirtualBox VM 'Win-Victim'...
set "VBOX=C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
"%VBOX%" list runningvms 2>nul | findstr /i "Win-Victim" >nul
if %errorLevel% neq 0 (
    "%VBOX%" showvminfo "Win-Victim" --machinereadable 2>nul | findstr /i "VMState=\"saved\"" >nul
    if %errorLevel% equ 0 (
        echo       Resuming Win-Victim VM from saved state...
        "%VBOX%" startvm "Win-Victim" --type gui
        timeout /t 8 /nobreak >nul
    ) else (
        echo       Booting Win-Victim VM...
        "%VBOX%" startvm "Win-Victim" --type gui
        echo       Waiting 25 seconds for Windows Server to reach login screen...
        timeout /t 25 /nobreak >nul
        echo       Auto-unlocking VM ^(sending Ctrl+Alt+Del and credentials^)...
        "%VBOX%" controlvm "Win-Victim" keyboardputscancode 1d 38 e0 53 e0 d3 b8 9d
        timeout /t 3 /nobreak >nul
        "%VBOX%" controlvm "Win-Victim" keyboardputstring "Fyp123!"
        "%VBOX%" controlvm "Win-Victim" keyboardputscancode 1c 9c
    )
) else (
    echo       Win-Victim is already running.
)
echo.

echo [3/4] Verifying Wazuh Agent connection...
timeout /t 5 /nobreak >nul
wsl -d Ubuntu -u root /var/ossec/bin/agent_control -l
echo.

echo [4/4] Launching SOC Agent Streamlit Dashboard...
netstat -ano | findstr :8501 | findstr LISTENING >nul
if %errorLevel% neq 0 (
    start "SOC Agent Dashboard" /min cmd /c "cd /d C:\Users\ASUS\Documents\Important\FYP2026\Prototype\SOC_Agent && .venv\Scripts\python.exe -m streamlit run app.py --server.headless true --server.port 8501"
    timeout /t 4 /nobreak >nul
)

echo.
echo ========================================================
echo   ALL LAB COMPONENTS ONLINE!
echo   Opening Dashboard: http://localhost:8501
echo ========================================================
start http://localhost:8501
echo.
if /i "%~1" NEQ "--nopause" pause
