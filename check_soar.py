#!/usr/bin/env python3
"""Pre-flight for the Phase 2 (SOAR) layer.   python check_soar.py [--send-test]
Checks: admin password, database, firewall mode/privileges, n8n webhook, SMTP.
--send-test sends ONE real test e-mail through the configured channel."""
import os, sys, smtplib, ssl
from dotenv import load_dotenv
load_dotenv()
import requests, firewall, notifier
from soar_store import SoarStore

bad = 0
def line(level, msg):
    global bad
    tag = {"ok": "[ OK ]", "warn": "[WARN]", "fail": "[FAIL]"}[level]
    if level == "fail": bad += 1
    print(f"{tag} {msg}")

pw = os.getenv("ADMIN_PASSWORD", "")
line("ok" if len(pw) >= 8 else ("warn" if pw else "fail"), "ADMIN_PASSWORD " + ("set" if len(pw) >= 8 else ("is short (use 8+ characters)" if pw else "is NOT set - approvals are disabled")))
try:
    os.makedirs(os.path.dirname(os.getenv("SOAR_DB", "data/soar.db")) or ".", exist_ok=True)
    SoarStore(os.getenv("SOAR_DB", "data/soar.db")); line("ok", f"SQLite database writable ({os.getenv('SOAR_DB', 'data/soar.db')})")
except Exception as e:
    line("fail", f"database error: {e}")
m = firewall.mode()
if m == "real":
    line("ok" if firewall.is_admin() else "fail", "FIREWALL_MODE=real " + ("and running as Administrator/root" if firewall.is_admin() else "but this terminal is NOT Administrator/root - blocking will fail"))
else:
    line("warn", "FIREWALL_MODE=simulate - blocks are SIMULATED (set FIREWALL_MODE=real and run as Administrator for real firewall rules)")
nm = os.getenv("NOTIFY_MODE", "auto").lower(); line("ok", f"NOTIFY_MODE={nm}, ADMIN_EMAIL={os.getenv('ADMIN_EMAIL', '(not set)')}")
if nm in ("auto", "n8n"):
    url = os.getenv("N8N_WEBHOOK_URL", "http://localhost:5678/webhook/wazuh-alerts")
    try:
        r = requests.get(url, timeout=5)
        t = r.text.lower()
        if r.status_code == 404 and "not registered for get" in t:
            line("ok", f"n8n reachable and the webhook is ACTIVE ({url})")
        elif r.status_code == 404:
            line("warn", f"n8n reachable but webhook not active - open the workflow in n8n and switch it to ACTIVE ({url})")
        else:
            line("ok", f"n8n answered HTTP {r.status_code} ({url})")
    except Exception as e:
        line("warn" if notifier.smtp_configured() else "fail", f"n8n NOT reachable at {url} ({str(e)[:60]})" + (" - SMTP fallback is configured" if notifier.smtp_configured() else " - start n8n and import the workflow"))
if nm in ("auto", "smtp"):
    if notifier.smtp_configured():
        try:
            h, p = os.getenv("SMTP_HOST"), int(os.getenv("SMTP_PORT", "465"))
            if p == 465:
                s = smtplib.SMTP_SSL(h, p, context=ssl.create_default_context(), timeout=10)
            else:
                s = smtplib.SMTP(h, p, timeout=10); s.starttls(context=ssl.create_default_context())
            s.login(os.getenv("SMTP_USER"), os.getenv("SMTP_PASS")); s.quit(); line("ok", f"SMTP login works ({h}:{p})")
        except Exception as e:
            line("fail", f"SMTP login failed: {str(e)[:80]}")
    else:
        line("warn" if nm == "auto" else "fail", "SMTP not configured (optional fallback)")
if "--send-test" in sys.argv:
    subj, body = notifier.build_message({"severity": "TEST", "level": 12, "description": "check_soar.py test message", "rule_id": "TEST", "agent": "-", "agent_ip": "-",
        "srcip": "203.0.113.50", "mitre_id": "T1110", "mitre_name": "Brute Force", "mitre_tactic": "Credential Access", "nist_label": "Respond",
        "alert_time": "", "recommended_action": "none - test", "blockable": False, "block_reason": "test message", "is_test": True}, "", 60)
    res = notifier.notify({"to": os.getenv("ADMIN_EMAIL", ""), "subject": subj, "html": body, "action_id": "check", "is_test": True})
    line("ok" if res["ok"] else "fail", f"test e-mail via {res['channel']}: {res['detail']}")
print("\nSOAR layer READY" if not bad else "\nFix the [FAIL] lines above.")
sys.exit(1 if bad else 0)
