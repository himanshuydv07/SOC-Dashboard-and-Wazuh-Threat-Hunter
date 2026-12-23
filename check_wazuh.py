#!/usr/bin/env python3
"""Pre-flight check for the LIVE demo.  Run before app.py:   python check_wazuh.py
Tests the real Wazuh Manager API (:55000), the Wazuh Indexer (:9200), agents and alert count."""
import sys, json
import wazuh_threat_hunter as core

def line(ok, msg): print(("[ OK ] " if ok else "[FAIL] ") + msg)

r = core.get_wazuh_status()
m, i = r["manager_api"], r["indexer"]
line(m["ok"], f"Manager API  {m['url']}  (user '{core.WAZUH_USER}')" + ("" if m["ok"] else "  -> check WAZUH_HOST / WAZUH_USER / WAZUH_PASS, container 'wazuh.manager' running?"))
if m["ok"]:
    line(m.get("agents_active", 0) > 0, f"Agents: {m['agents_total']} registered (incl. manager), {m['agents_active']} active"
         + ("" if m.get("agents_active", 0) > 0 else "  -> start the Wazuh agent service on the endpoint"))
line(i["ok"], f"Indexer      {i['url']}  (user '{core.INDEXER_USER}')" + ("" if i["ok"] else "  -> check INDEXER_URL / INDEXER_USER / INDEXER_PASS, container 'wazuh.indexer' running?"))
if i["ok"]:
    n = i.get("alerts_in_window", 0)
    line(n > 0, f"Alerts in last {i.get('window_hours')} h: {n}" + ("" if n else "  -> no alerts yet; run trigger_test_events.ps1 or widen ALERT_LOOKBACK_HOURS"))
print("\nREADY for live demo" if r["ready"] else "\nNOT READY - fix the [FAIL] lines above")
sys.exit(0 if r["ready"] else 1)
