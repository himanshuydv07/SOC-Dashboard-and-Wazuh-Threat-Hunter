@echo off
REM Starts n8n (SOAR workflow engine) in Docker -> http://localhost:5678
cd /d "%~dp0n8n"
docker compose up -d
echo.
echo n8n is starting. Open http://localhost:5678 (first time: create the owner account).
echo Then follow SETUP_GUIDE_PHASE2.md, Step 4 (import workflow, add SMTP credential, activate).
pause
