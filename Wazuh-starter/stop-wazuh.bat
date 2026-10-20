@echo off
echo Stopping Wazuh services gracefully (this matters -- do not skip)...
echo You may be asked for your Linux password.
wsl -d Ubuntu -e sudo systemctl stop wazuh-dashboard wazuh-manager wazuh-indexer
echo.
echo Waiting a few seconds for a clean stop...
timeout /t 8 /nobreak >nul
echo Shutting down WSL...
wsl --shutdown
echo Done. Safe to close your laptop now.
pause