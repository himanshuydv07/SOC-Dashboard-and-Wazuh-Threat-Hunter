@echo off
REM One-click Phase 1 demo (Windows). Works with NO Docker / NO Wazuh.
python -m venv .venv 2>nul
call .venv\Scripts\activate
pip install -q -r requirements.txt
set ALERT_SOURCE=demo
echo Open http://127.0.0.1:8080 in your browser
python app.py
