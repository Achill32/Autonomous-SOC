@echo off
title SOC Lab Environment Reset & Re-Arm
color 0A
echo ========================================================
echo   SOC LAB RESET ^& RE-ARM UTILITY
echo   Project ID: 955 (Autonomous SOC Agent Framework)
echo ========================================================
echo.
echo Flushing Win-Victim containment rules, unlocking decoy accounts,
echo cleaning malware staging files, and resetting Wazuh telemetry...
echo.
"C:\Users\ASUS\Documents\Important\FYP2026\Prototype\SOC_Agent\.venv\Scripts\python.exe" -c "import sys; sys.path.insert(0, r'C:\Users\ASUS\Documents\Important\FYP2026\Prototype\SOC_Agent'); import tools; print(tools.reset_all_containment.invoke({}))"
echo.
pause
