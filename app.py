#!/usr/bin/env python3
"""
Wazuh Threat Hunter - Flask backend
  Phase 1 : SIEM core (alert ingestion, severity/MITRE/NIST enrichment, REST API, SOC dashboard)
  Phase 2 : (Review 1) SOAR - notification via n8n/SMTP, administrator-APPROVED IP block/unblock,
            audit log and response timing.   (Review 2 will add PDF, ML scoring, SCA/CVE view)
Use create_app(phase, review) so tests can build either edition.
"""
import html, os, secrets, threading, time, uuid
from collections import Counter
from datetime import datetime, timezone

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request, session, url_for, Response

load_dotenv()
import wazuh_threat_hunter as core
from wazuh_threat_hunter import process_alerts, get_dashboard_state, alerts_store, metrics_store, get_nist_score, mitre_seen, init_source

POLL_INTERVAL = int(os.getenv("POLL_INTERVAL", "30"))
FLASK_HOST = os.getenv("FLASK_HOST", "127.0.0.1")
FLASK_PORT = int(os.getenv("FLASK_PORT", "8080"))
START_TIME = time.time()
_login_fail = {}      # ip -> [count, first_ts]


def _page(title, msg, ok=True):
    """Plain, light page used for login, e-mail review and result messages."""
    c = "#2e7d32" if ok else "#a61b1b"
    return Response(f"""<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'><meta name='viewport' content='width=device-width, initial-scale=1'>
<title>{html.escape(title)} | Wazuh Threat Hunter</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#f2f4f7;color:#1f2933;font-family:"Segoe UI",Arial,Helvetica,sans-serif;font-size:15px;line-height:1.5}}
header{{background:#fff;border-bottom:3px solid #1f4e79;padding:12px 20px;font-size:20px;font-weight:700;color:#1f4e79}}
.card{{max-width:620px;margin:32px auto;background:#fff;border:1px solid #cfd6dd;border-top:4px solid {c};padding:24px 28px}}
h1{{font-size:20px;margin:0 0 14px;color:{c}}}table{{border-collapse:collapse;width:100%;margin:10px 0 14px}}
td{{padding:6px 8px;border-bottom:1px solid #e4e7eb;font-size:14px;vertical-align:top}}td:first-child{{color:#52606d;width:36%}}
button,a.btn{{font:inherit;padding:8px 18px;border:1px solid #1f4e79;background:#1f4e79;color:#fff;cursor:pointer;border-radius:2px;text-decoration:none;display:inline-block;margin:6px 8px 0 0}}
button.danger{{background:#a61b1b;border-color:#a61b1b}}button.ok{{background:#2e7d32;border-color:#2e7d32}}
input{{font:inherit;padding:8px;border:1px solid #9aa5b1;width:100%;margin:6px 0 10px}}code{{font-family:Consolas,monospace;background:#eef1f5;padding:1px 5px}}
.foot{{max-width:620px;margin:0 auto;color:#52606d;font-size:12px;padding:0 4px}}
</style></head><body><header>Wazuh Threat Hunter</header>
<div class='card'><h1>{html.escape(title)}</h1>{msg}</div>
<div class='foot'>Security monitoring and response console. Decisions are recorded in the audit log.</div></body></html>""", mimetype="text/html")


def create_app(phase=None, review=None, engine=None):
    app = Flask(__name__)
    phase = int(phase if phase is not None else os.getenv("PROJECT_PHASE", "1"))
    review = int(review if review is not None else os.getenv("PHASE2_REVIEW", "1"))
    app.config.update(PHASE=phase, REVIEW=review)
    secret_file = os.path.join("data", "flask_secret.key")
    key = os.getenv("SOAR_SECRET", "")
    if not key:
        try:
            os.makedirs("data", exist_ok=True)
            key = open(secret_file).read().strip() if os.path.exists(secret_file) else ""
            if not key:
                key = secrets.token_hex(32); open(secret_file, "w").write(key)
        except OSError:
            key = secrets.token_hex(32)
    app.secret_key = key
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
    soar = None
    if phase >= 2:
        if engine is None:
            from soar_engine import SoarEngine
            os.makedirs("data", exist_ok=True)
            engine = SoarEngine(secret=key)
        soar = engine
        app.soar = soar

    def admin_pw(): return os.getenv("ADMIN_PASSWORD", "")
    def logged_in(): return bool(session.get("admin"))

    # ------------------------------------------------------------- core (Phase 1) routes
    @app.route("/")
    def index():
        return render_template("dashboard.html", phase=phase, review=review)

    @app.route("/api/health")
    def api_health():
        return jsonify({"service": "wazuh-threat-hunter", "phase": phase, "review": review if phase >= 2 else None, "mode": core.data_mode,
                        "source": core._active_source.name if core._active_source else None, "uptime_s": round(time.time() - START_TIME),
                        "alerts_in_memory": len(alerts_store), "timestamp": datetime.now(timezone.utc).isoformat()})

    @app.route("/api/wazuh/status")
    def api_wazuh_status():
        return jsonify(core.get_wazuh_status())

    @app.route("/api/state")
    def api_state():
        st = get_dashboard_state()
        if soar:
            s = soar.state()
            s["auth"] = {"logged_in": logged_in(), "admin_configured": bool(admin_pw()), "test_mode": os.getenv("SOAR_TEST_MODE", "true").lower() in ("1", "true", "yes")}
            st["soar"] = s
        return jsonify(st)

    @app.route("/api/alerts")
    def api_alerts():
        sev = request.args.get("severity", "").upper()
        try:
            limit = max(1, min(int(request.args.get("limit", 50)), 200))
        except ValueError:
            limit = 50
        return jsonify([a for a in alerts_store if not sev or a["severity"] == sev][:limit])

    @app.route("/api/metrics")
    def api_metrics():
        return jsonify({"metrics": metrics_store, "nist": get_nist_score(), "mitre_count": len(mitre_seen), "status": core.data_mode})

    @app.route("/api/mitre")
    def api_mitre():
        tech = Counter((a["mitre_id"], a["mitre_name"]) for a in alerts_store if a["mitre_id"] != "T0000")
        tact = Counter(a["mitre_tactic"] for a in alerts_store if a["mitre_tactic"] != "Unknown")
        return jsonify({"techniques": [{"id": k[0], "name": k[1], "count": v} for k, v in tech.most_common()],
                        "tactics": [{"tactic": k, "count": v} for k, v in tact.most_common()]})

    @app.route("/api/refresh")
    def api_refresh():
        new = process_alerts()
        return jsonify({"ok": True, "new": len(new), "timestamp": datetime.now(timezone.utc).isoformat()})

    if not soar:
        return app

    # ------------------------------------------------------------- Phase 2: SOAR routes
    def need_admin():
        if not admin_pw():
            return jsonify({"ok": False, "message": "ADMIN_PASSWORD is not set in .env - admin actions are disabled"}), 403
        if not logged_in():
            return jsonify({"ok": False, "message": "login required", "login_url": "/login"}), 401
        return None

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            ip = request.remote_addr or "?"
            rec = _login_fail.get(ip, [0, time.time()])
            if time.time() - rec[1] > 300: rec = [0, time.time()]
            if rec[0] >= 5:
                return _page("Too many attempts", "Try again in 5 minutes.", False), 429
            pw = admin_pw()
            if pw and secrets.compare_digest(request.form.get("password", ""), pw):
                session["admin"] = True; _login_fail.pop(ip, None)
                return redirect(url_for("index"))
            rec[0] += 1; _login_fail[ip] = rec
            return _page("Login failed", "<p>Wrong password.</p><a class='btn' href='/login'>Try again</a>", False), 401
        msg = "<p>Administrator login (approve, reject or unblock).</p>" + ("" if admin_pw() else "<p style='color:#a61b1b'><b>ADMIN_PASSWORD is not set in .env.</b></p>") + \
              "<form method='post'><input type='password' name='password' placeholder='Admin password' autofocus><button>Log in</button></form>"
        return _page("Admin login", msg)

    @app.route("/logout")
    def logout():
        session.clear(); return redirect(url_for("index"))

    @app.route("/soar/review/<aid>")
    def review_page(aid):
        a = soar.store.get_action(aid)
        token = request.args.get("t", "")
        if not a or not soar.verify_token(a, token):
            return _page("Invalid link", "<p>This review link is not valid.</p>", False), 403
        rows = "".join(f"<tr><td>{html.escape(k)}</td><td>{html.escape(str(v))}</td></tr>" for k, v in [
            ("Status", a["status"]), ("Severity / level", f"{a['severity']} / L{a['level']}"), ("Rule", a["description"]),
            ("Agent", f"{a['agent']} ({a['agent_ip']})"), ("Source IP", a["srcip"]), ("MITRE ATT&CK", f"{a['mitre_id']} {a['mitre_name']} / {a['mitre_tactic']}"),
            ("Expires (UTC)", a["expires_at"][:19])] + ([("Note", "TEST ALERT (injected)")] if a["is_test"] else []))
        if a["status"] != "PENDING":
            return _page("Review", f"<table>{rows}</table><p>This request is already <b>{html.escape(a['status'])}</b>.</p>")
        form = (f"<form method='post' action='/soar/decide/{html.escape(aid)}'><input type='hidden' name='t' value='{html.escape(token)}'>"
                f"<p>Block <code>{html.escape(a['srcip'])}</code>? (firewall mode: <b>{html.escape(os.getenv('FIREWALL_MODE', 'simulate'))}</b>)</p>"
                "<button class='danger' name='decision' value='approve'>Approve block</button>"
                "<button class='ok' name='decision' value='reject'>Reject</button></form>")
        return _page("Approval required", f"<table>{rows}</table>{form}")

    @app.route("/soar/decide/<aid>", methods=["POST"])
    def review_decide(aid):
        a = soar.store.get_action(aid)
        token = request.form.get("t", "")
        if not a or not soar.verify_token(a, token):
            return _page("Invalid request", "<p>Token invalid.</p>", False), 403
        d = request.form.get("decision", "")
        r = soar.decide(aid, d, "administrator", via="e-mail link")
        return _page("Done" if r["ok"] else "Not completed", f"<p>{html.escape(r['message'])}</p>", r["ok"]), (200 if r["ok"] else 409)

    def _decide_api(aid, decision):
        deny = need_admin()
        if deny: return deny
        r = soar.decide(aid, decision, "admin", via="dashboard")
        return jsonify({"ok": r["ok"], "message": r["message"]}), (200 if r["ok"] else 409)

    @app.route("/api/soar/approve/<aid>", methods=["POST"])
    def api_approve(aid): return _decide_api(aid, "approve")

    @app.route("/api/soar/reject/<aid>", methods=["POST"])
    def api_reject(aid): return _decide_api(aid, "reject")

    @app.route("/api/soar/unblock", methods=["POST"])
    def api_unblock():
        deny = need_admin()
        if deny: return deny
        r = soar.unblock((request.get_json(silent=True) or {}).get("ip", ""), "admin")
        return jsonify(r), (200 if r["ok"] else 409)

    @app.route("/api/soar/state")
    def api_soar_state():
        return jsonify(soar.state())

    @app.route("/api/soar/test-alert", methods=["POST"])
    def api_test_alert():
        if os.getenv("SOAR_TEST_MODE", "true").lower() not in ("1", "true", "yes"):
            return jsonify({"ok": False, "message": "SOAR_TEST_MODE is off"}), 403
        deny = need_admin()
        if deny: return deny
        agents = core._agents() if core.data_mode != "STANDBY" else []
        ag = next((x for x in agents if x.get("id") != "000"), {})
        raw = {"id": f"test-{uuid.uuid4().hex[:10]}", "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
               "description": "TEST: Multiple logon failures - brute force pattern (SOAR test injection)", "level": 12,
               "tag": ag.get("name", "TEST-AGENT"), "agent_id": ag.get("id", "000"), "agent_ip": ag.get("ip", "127.0.0.1"),
               "srcip": os.getenv("SOAR_TEST_IP", "203.0.113.50"), "rule_id": "TEST-100", "mitre_id": "T1110", "mitre_name": "Brute Force",
               "mitre_tactic": "Credential Access", "test": True}
        new = core.ingest([raw])
        return jsonify({"ok": True, "message": "test alert injected (labelled TEST)", "new": len(new)})

    return app


app = create_app()


def background_poller():
    while True:
        try:
            process_alerts()
        except Exception as e:
            app.logger.error(f"[Poller] {e}")
        time.sleep(POLL_INTERVAL)


def start():
    init_source()
    if app.config["PHASE"] >= 2:
        core.post_process_hooks.append(app.soar.handle_new_alerts)
    process_alerts()
    threading.Thread(target=background_poller, daemon=True).start()
    app.logger.info(f"Wazuh Threat Hunter Phase {app.config['PHASE']} on http://{FLASK_HOST}:{FLASK_PORT}")
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=False)


if __name__ == "__main__":
    start()
