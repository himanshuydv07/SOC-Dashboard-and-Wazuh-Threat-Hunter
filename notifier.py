"""notifier.py - alert notification channels (Phase 2).
Channels: n8n webhook (primary SOAR path), direct SMTP (fallback), none.
NOTIFY_MODE = auto (n8n, then SMTP if n8n fails) | n8n | smtp | none"""
import html, os, smtplib, ssl, time
from email.message import EmailMessage
import requests


def _env(n, d=""):
    return os.getenv(n, d).strip()


def build_message(a, review_url, ttl_min):
    """Plain subject + HTML body. No secret except the one-time review link."""
    sev = a["severity"]
    subject = f"[{sev}] Wazuh alert L{a['level']}: {a['description'][:70]}" + (f" from {a['srcip']}" if a.get("blockable") else "")
    rows = [("Severity / level", f"{sev} (rule level {a['level']})"), ("Rule", f"{a.get('rule_id','')} - {a['description']}"),
            ("Agent", f"{a.get('agent','')} ({a.get('agent_ip','')})"), ("Source IP", a.get("srcip") or "n/a"),
            ("MITRE ATT&CK", f"{a.get('mitre_id','')} {a.get('mitre_name','')} / {a.get('mitre_tactic','')}"),
            ("NIST CSF function", a.get("nist_label", "")), ("Alert time (UTC)", a.get("alert_time", "")),
            ("Recommended action", a.get("recommended_action", ""))]
    tr = "".join(f"<tr><td style='padding:6px 10px;background:#f0f4ff;font-weight:bold'>{html.escape(k)}</td>"
                 f"<td style='padding:6px 10px'>{html.escape(str(v))}</td></tr>" for k, v in rows)
    if a.get("blockable"):
        cta = (f"<p><b>No action has been taken.</b> To block <code>{html.escape(a['srcip'])}</code> (or reject), open the review page "
               f"(valid {ttl_min} min):</p><p><a style='background:#0f3460;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none' "
               f"href='{html.escape(review_url)}'>Review and decide</a></p>")
    else:
        cta = f"<p><b>Notification only</b> - no blockable source address ({html.escape(a.get('block_reason',''))}). Investigate the endpoint.</p>"
    test = "<p style='color:#b45309'><b>TEST ALERT</b> - injected by the SOAR test button; not a real attack.</p>" if a.get("is_test") else ""
    body = (f"<div style='font-family:Segoe UI,Arial,sans-serif;max-width:640px'><h2 style='color:#0f3460'>Wazuh Threat Hunter - SOAR alert</h2>{test}"
            f"<table style='border-collapse:collapse;width:100%;border:1px solid #ccc'>{tr}</table>{cta}"
            "<p style='color:#666;font-size:12px'>Human-in-the-loop policy: the platform never blocks automatically.</p></div>")
    return subject, body


def send_n8n(payload):
    url = _env("N8N_WEBHOOK_URL", "http://localhost:5678/webhook/wazuh-alerts")
    headers = {"Content-Type": "application/json"}
    if _env("N8N_WEBHOOK_SECRET"):
        headers["X-SOAR-Secret"] = _env("N8N_WEBHOOK_SECRET")
    r = requests.post(url, json=payload, headers=headers, timeout=10)
    if r.status_code >= 300:
        raise RuntimeError(f"n8n HTTP {r.status_code}: {r.text[:80]}")
    return f"n8n accepted (HTTP {r.status_code})"


def smtp_configured():
    return bool(_env("SMTP_HOST") and _env("SMTP_USER") and _env("SMTP_PASS"))


def send_smtp(payload):
    host, port = _env("SMTP_HOST"), int(_env("SMTP_PORT", "465"))
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = payload["subject"], _env("SMTP_FROM") or _env("SMTP_USER"), payload["to"]
    msg.set_content("Open this message in an HTML-capable mail client.")
    msg.add_alternative(payload["html"], subtype="html")
    if port == 465:
        with smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=15) as s:
            s.login(_env("SMTP_USER"), _env("SMTP_PASS")); s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as s:
            s.starttls(context=ssl.create_default_context()); s.login(_env("SMTP_USER"), _env("SMTP_PASS")); s.send_message(msg)
    return f"SMTP sent via {host}:{port}"


def notify(payload):
    """Try channels per NOTIFY_MODE. Returns dict(ok, channel, ms, detail)."""
    mode = _env("NOTIFY_MODE", "auto").lower()
    t0, errors = time.time(), []
    order = {"auto": ["n8n", "smtp"], "n8n": ["n8n"], "smtp": ["smtp"], "none": []}.get(mode, ["n8n", "smtp"])
    if not order:
        return {"ok": False, "channel": "none", "ms": 0, "detail": "NOTIFY_MODE=none"}
    for ch in order:
        try:
            if ch == "smtp" and not smtp_configured():
                errors.append("smtp: not configured"); continue
            detail = send_n8n(payload) if ch == "n8n" else send_smtp(payload)
            return {"ok": True, "channel": ch, "ms": round((time.time() - t0) * 1000), "detail": detail + (f" (after: {'; '.join(errors)})" if errors else "")}
        except Exception as e:
            errors.append(f"{ch}: {str(e)[:90]}")
    return {"ok": False, "channel": order[-1], "ms": round((time.time() - t0) * 1000), "detail": "; ".join(errors)}
