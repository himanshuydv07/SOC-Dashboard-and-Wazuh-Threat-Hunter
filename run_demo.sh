#!/usr/bin/env bash
# One-click Phase 1 demo (Linux/macOS). Works with NO Docker / NO Wazuh.
set -e
python3 -m venv .venv 2>/dev/null || true
source .venv/bin/activate
pip install -q -r requirements.txt
export ALERT_SOURCE=demo
echo "Open http://127.0.0.1:8080 in your browser"
python app.py
