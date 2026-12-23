#!/usr/bin/env bash
set -e; cd "$(dirname "$0")"
[ -f .env ] || { cp .env.example .env; echo "Created .env - edit it, then run again"; exit 1; }
python3 -m venv .venv 2>/dev/null || true; . .venv/bin/activate
pip install -q -r requirements.txt
echo "--- 1/2 Wazuh pre-flight ---"; python check_wazuh.py || { echo "Fix the [FAIL] lines, then re-run."; exit 1; }
echo "--- 2/2 SOAR pre-flight ---"; python check_soar.py || true
echo "Dashboard: http://127.0.0.1:8080"; python app.py
