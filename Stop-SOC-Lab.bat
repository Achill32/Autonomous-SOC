@echo off
title SOC Lab - One-Click Safe Teardown
color 0C
set WSL_UTF8=1
echo ========================================================
echo   AUTONOMOUS SOC AGENT LAB - 1-CLICK SAFE TEARDOWN
echo   Project ID: 955 (Adam Imtiyaz)
echo ========================================================
echo.

echo [1/4] Stopping Streamlit SOC Dashboard ^& Attack Simulators...
for /f "tokens=5" %%a in ('netstat -ano ^| findstr :8501 ^| findstr LISTENING') do (
    taskkill /PID %%a /T /F >nul 2>&1
    echo       Terminated Streamlit server tree ^(PID %%a^).
)
taskkill /FI "WINDOWTITLE eq SOC Agent Dashboard*" /T /F >nul 2>&1
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name LIKE '%%python%%'\" | Where-Object { $_.CommandLine -match 'streamlit|simulate_attack|simulate_malware|simulate_lotl|simulate_ntlm_admin' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1
echo       Port 8501 released and simulator workers stopped.
echo.

echo [2/4] Stopping VirtualBox VM 'Win-Victim'...
set "VBOX=C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
"%VBOX%" list runningvms 2>nul | findstr /i "Win-Victim" >nul
if %errorLevel% equ 0 (
    echo       Saving Win-Victim VM state ^(Fast Hibernate^)...
    "%VBOX%" controlvm "Win-Victim" savestate
    if errorlevel 1 (
        echo       Savestate returned error; forcing poweroff...
        "%VBOX%" controlvm "Win-Victim" poweroff
    )
    echo       Win-Victim VM stopped cleanly.
) else (
    echo       Win-Victim VM is not running.
)
echo.

echo [3/4] Gracefully stopping Wazuh SIEM services in WSL2...
wsl -l --running 2>nul | findstr /i "Ubuntu" >nul
if %errorLevel% equ 0 (
    echo       Stopping wazuh-manager ^& wazuh-indexer cleanly...
    wsl -d Ubuntu -u root bash -c "systemctl stop wazuh-dashboard wazuh-manager wazuh-indexer" >nul 2>&1
    ping -n 3 127.0.0.1 >nul
    wsl --terminate Ubuntu >nul 2>&1
    wsl --shutdown >nul 2>&1
    echo       WSL2 terminated ^(Host RAM reclaimed^).
) else (
    echo       Ubuntu WSL2 is not running.
)
echo.

echo [4/4] Verifying clean teardown state...
set "STILL_UP=0"
netstat -ano | findstr :8501 | findstr LISTENING >nul 2>&1
if %errorLevel% equ 0 (
    echo       [WARN] Port 8501 is still listening.
    set "STILL_UP=1"
) else (
    echo       Port 8501: FREE
)
"%VBOX%" list runningvms 2>nul | findstr /i "Win-Victim" >nul
if %errorLevel% equ 0 (
    echo       [WARN] Win-Victim VM is still running.
    set "STILL_UP=1"
) else (
    echo       Win-Victim VM: STOPPED
)
wsl -l --running 2>nul | findstr /i "Ubuntu" >nul
if %errorLevel% equ 0 (
    echo       [WARN] Ubuntu WSL2 is still running.
    set "STILL_UP=1"
) else (
    echo       Ubuntu WSL2: STOPPED
)
echo.

echo ========================================================
if "%STILL_UP%"=="0" (
    echo   ALL LAB COMPONENTS SAFELY SHUT DOWN!
) else (
    echo   TEARDOWN COMPLETED WITH WARNINGS ^(SEE ABOVE^).
)
echo ========================================================
echo.
if /i "%~1" NEQ "--nopause" pause
