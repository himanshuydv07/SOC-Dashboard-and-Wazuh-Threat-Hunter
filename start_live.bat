@echo off
REM ===== Wazuh Threat Hunter - LIVE start (Phase 2 / Review 1) =====
cd /d "%~dp0"
if not exist .env (copy .env.example .env >nul & echo Created .env from .env.example - EDIT it now ^(passwords, ADMIN_EMAIL^) then run again & notepad .env & pause & exit /b 1)
python -m venv .venv 2>nul
call .venv\Scripts\activate
pip install -q -r requirements.txt
echo.
echo --- 1/2 Wazuh pre-flight ---
python check_wazuh.py
if errorlevel 1 (
  echo Fix the [FAIL] lines above, then run start_live.bat again.
  pause
  exit /b 1
)
echo.
echo --- 2/2 SOAR pre-flight ---
python check_soar.py
echo.
echo Dashboard: http://127.0.0.1:8080   (badge must say LIVE; login at /login to approve)
python app.py
