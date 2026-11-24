@echo off
title SOC Lab Environment Reset & Re-Arm
color 0A
echo ========================================================
echo   SOC LAB RESET ^& RE-ARM UTILITY
echo   Project ID: 955 (Autonomous SOC Agent Framework)
echo ========================================================
echo.

echo [1/3] Flushing active firewall blocks...
netsh advfirewall firewall delete rule name="SOC_Agent_Block_*" >nul 2>&1

echo [2/3] Checking Win-Victim status in VirtualBox...
set VBOX="C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
%VBOX% showvminfo "Win-Victim" --machinereadable 2>nul | findstr /i "VMState=\"running\"" >nul
if %errorLevel% equ 0 (
    echo [2/3] Re-enabling Administrator account on Win-Victim...
    %VBOX% controlvm "Win-Victim" keyboardputstring "net user administrator /active:yes"
    %VBOX% controlvm "Win-Victim" keyboardputscancode 1c 9c
    %VBOX% controlvm "Win-Victim" keyboardputstring "netsh advfirewall firewall delete rule name=all dir=in remoteip=all"
    %VBOX% controlvm "Win-Victim" keyboardputscancode 1c 9c
    echo [2/3] Win-Victim endpoint controls flushed!
) else (
    echo [2/3] Win-Victim VM is not running - skipping in-guest unlock.
)

echo [3/4] Flushing Wazuh telemetry log (alerts.json)...
wsl -d Ubuntu -u root bash -c "cat /dev/null > /var/ossec/logs/alerts/alerts.json" >nul 2>&1

echo.
echo [4/4] Containment state rolled back!
echo ========================================================
echo   SUCCESS: Lab is re-armed and ready for the next attack!
echo ========================================================
echo.
pause
