@echo off
title Scenario 4: NTLM Capture & Shadow Admin Persistence
color 0C
echo Launching Scenario 4 (Outlook CVE-2026-124194 NTLM Leak + Shadow Admin)...
"C:\Users\ASUS\Documents\Important\FYP2026\Prototype\SOC_Agent\.venv\Scripts\python.exe" -u "C:\Users\ASUS\Documents\Important\FYP2026\Prototype\simulate_ntlm_admin.py"
pause