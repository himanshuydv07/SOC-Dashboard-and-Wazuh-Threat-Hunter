"""Phase 2 (Review 1) tests: firewall policy, approval workflow, notification, API.
Run:  python -m unittest discover -s tests -v"""
import os, sys, unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("ALERT_SOURCE", "demo")
import wazuh_threat_hunter as core
import firewall, notifier
from soar_store import SoarStore
from soar_engine import SoarEngine
from mock_n8n import MockN8n
from test_phase1 import reset_state

ENV = {"SOAR_MIN_LEVEL": "12", "SOAR_COOLDOWN_MIN": "30", "SOAR_APPROVAL_TTL_MIN": "60", "FIREWALL_MODE": "simulate",
       "NOTIFY_MODE": "n8n", "ADMIN_PASSWORD": "pw-test", "SOAR_TEST_MODE": "true", "SMTP_HOST": "", "SMTP_USER": "", "SMTP_PASS": "",
       "SOAR_ALLOW_PRIVATE": "false", "SOAR_ALLOW_DOC_NETS": "true", "SOAR_NEVER_BLOCK": "", "ADMIN_EMAIL": "admin@example.com"}


def alert(i="a1", level=12, srcip="203.0.113.50", agent_ip="192.168.1.20", **kw):
    a = {"id": i, "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000"), "rule_desc": "Brute force succeeded",
         "rule_level": level, "severity": "CRITICAL" if level >= 12 else "MEDIUM", "srcip": srcip, "agent": "PC1", "agent_ip": agent_ip,
         "rule_id": "100100", "mitre_id": "T1110", "mitre_name": "Brute Force", "mitre_tactic": "Credential Access", "nist_label": "Respond",
         "recommended_action": "Isolate endpoint + block IP", "pipeline_ms": 7, "simulated": False}
    a.update(kw); return a


class Base(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(os.environ, ENV); p.start(); self.addCleanup(p.stop)
        self.n8n = MockN8n().start(); self.addCleanup(self.n8n.stop)
        os.environ["N8N_WEBHOOK_URL"] = self.n8n.url
        self.eng = SoarEngine(store=SoarStore(":memory:"), secret="s3cret")


class TestFirewallPolicy(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(os.environ, ENV); p.start(); self.addCleanup(p.stop)

    def test_T31_policy_accepts_and_refuses(self):
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "::1"):
            self.assertFalse(firewall.check_blockable(ip)[0], ip)
        for ip in ("8.8.8.8", "203.0.113.50", "198.51.100.7"):
            self.assertTrue(firewall.check_blockable(ip)[0], ip)

    def test_T32_injection_strings_rejected(self):
        for bad in ("1.2.3.4; calc", "1.1.1.1 & whoami", "$(reboot)", "8.8.8.8\" dir=in", "", None, "999.1.1.1"):
            self.assertFalse(firewall.check_blockable(bad)[0], str(bad))

    def test_T33_never_block_list(self):
        with mock.patch.dict(os.environ, {"SOAR_NEVER_BLOCK": "8.8.8.0/24"}):
            self.assertFalse(firewall.check_blockable("8.8.8.8")[0])

    def test_T34_simulate_makes_no_system_call(self):
        with mock.patch("firewall.subprocess.run") as run:
            r = firewall.block("203.0.113.50"); u = firewall.unblock("203.0.113.50")
        run.assert_not_called(); self.assertTrue(r["ok"] and u["ok"]); self.assertIn("SIMULATED", r["detail"])

    def test_T35_real_mode_uses_argument_lists_no_shell(self):
        ok = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.dict(os.environ, {"FIREWALL_MODE": "real"}), mock.patch("firewall.is_admin", return_value=True), \
             mock.patch("firewall.sys.platform", "win32"), mock.patch("firewall.shutil.which", return_value="netsh"), \
             mock.patch("firewall.subprocess.run", return_value=ok) as run:
            r = firewall.block("203.0.113.50")
        self.assertTrue(r["ok"])
        for c in run.call_args_list:
            self.assertIsInstance(c.args[0], list); self.assertFalse(c.kwargs.get("shell"))
        flat = [" ".join(c.args[0]) for c in run.call_args_list]
        self.assertTrue(any("remoteip=203.0.113.50" in f and "action=block" in f for f in flat))

    def test_T36_real_mode_refuses_without_admin(self):
        with mock.patch.dict(os.environ, {"FIREWALL_MODE": "real"}), mock.patch("firewall.is_admin", return_value=False), \
             mock.patch("firewall.subprocess.run") as run:
            r = firewall.block("203.0.113.50")
        self.assertFalse(r["ok"]); run.assert_not_called()


class TestStore(unittest.TestCase):
    def test_T37_store_lifecycle_and_expiry(self):
        st = SoarStore(":memory:")
        st.create_action({"id": "x1", "created_at": "2026-01-01T00:00:00+00:00", "expires_at": "2026-01-01T01:00:00+00:00", "status": "PENDING",
                          "alert_id": "A", "srcip": "8.8.8.8", "notify_ms": 40, "block_ms": 5, "detect_ms": 3})
        self.assertTrue(st.has_alert("A")); self.assertEqual(st.averages()["avg_notify_ms"], 40)
        self.assertEqual(len(st.expire_pending("2026-06-01T00:00:00+00:00")), 1)
        self.assertEqual(st.get_action("x1")["status"], "EXPIRED")
        st.add_event("email", "x1", "8.8.8.8", "m", 40, True); self.assertEqual(len(st.list_events()), 1)


class TestEngine(Base):
    def test_T38_ignores_low_level_and_demo_data(self):
        self.assertEqual(self.eng.handle_new_alerts([alert("l", level=8), alert("d", simulated=True)]), [])
        self.assertEqual(self.n8n.received, [])

    def test_T39_proposal_notifies_via_n8n_and_stores_hash_only(self):
        out = self.eng.handle_new_alerts([alert()]); self.assertEqual(len(out), 1)
        a = self.eng.store.get_action(out[0]["id"])
        self.assertEqual(a["status"], "PENDING"); self.assertEqual(a["notify_channel"], "n8n"); self.assertEqual(a["notify_ok"], 1)
        self.assertNotIn(out[0]["raw_token"], str(a))                       # only the HMAC hash is stored
        p = self.n8n.received[0]["json"]
        self.assertEqual(p["to"], "admin@example.com"); self.assertIn("/soar/review/", p["review_url"]); self.assertIn("No action has been taken", p["html"])

    def test_T40_n8n_down_no_smtp_still_pending_and_logged(self):
        self.n8n.fail = True
        out = self.eng.handle_new_alerts([alert()]); a = self.eng.store.get_action(out[0]["id"])
        self.assertEqual((a["status"], a["notify_ok"]), ("PENDING", 0)); self.assertIn("n8n", a["notify_detail"])

    def test_T41_smtp_fallback_when_n8n_down(self):
        self.n8n.fail = True
        env = {"NOTIFY_MODE": "auto", "SMTP_HOST": "smtp.test", "SMTP_USER": "u", "SMTP_PASS": "p", "SMTP_PORT": "465"}
        with mock.patch.dict(os.environ, env), mock.patch("notifier.smtplib.SMTP_SSL") as smtp:
            out = self.eng.handle_new_alerts([alert()])
        self.assertEqual(self.eng.store.get_action(out[0]["id"])["notify_channel"], "smtp")
        smtp.return_value.__enter__.return_value.send_message.assert_called_once()

    def test_T42_no_blockable_source_is_notify_only(self):
        out = self.eng.handle_new_alerts([alert("n", srcip="192.168.1.20")])      # source == endpoint itself
        self.assertEqual(self.eng.store.get_action(out[0]["id"])["status"], "NOTIFY_ONLY")
        self.assertEqual(self.n8n.received[0]["json"]["review_url"], "")

    def test_T43_cooldown_suppresses_duplicate_for_same_ip(self):
        self.assertEqual(len(self.eng.handle_new_alerts([alert("a")])), 1)
        self.assertEqual(len(self.eng.handle_new_alerts([alert("b")])), 0)

    def test_T44_approve_blocks_and_records_timing(self):
        a = self.eng.handle_new_alerts([alert()])[0]
        with mock.patch("firewall.block", return_value={"ok": True, "ms": 12, "mode": "simulate", "detail": "SIMULATED"}) as blk:
            r = self.eng.decide(a["id"], "approve", "admin")
        blk.assert_called_once_with("203.0.113.50"); self.assertTrue(r["ok"])
        row = self.eng.store.get_action(a["id"]); self.assertEqual((row["status"], row["block_ms"]), ("BLOCKED", 12))
        kinds = [e["kind"] for e in self.eng.store.list_events()]; self.assertIn("approve", kinds); self.assertIn("block", kinds)

    def test_T45_reject_never_touches_firewall(self):
        a = self.eng.handle_new_alerts([alert()])[0]
        with mock.patch("firewall.block") as blk:
            r = self.eng.decide(a["id"], "reject", "admin")
        blk.assert_not_called(); self.assertEqual(self.eng.store.get_action(a["id"])["status"], "REJECTED")

    def test_T46_expired_request_cannot_be_approved(self):
        a = self.eng.handle_new_alerts([alert()])[0]
        self.eng.store.update_action(a["id"], expires_at=(datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat())
        with mock.patch("firewall.block") as blk:
            r = self.eng.decide(a["id"], "approve", "admin")
        blk.assert_not_called(); self.assertFalse(r["ok"]); self.assertEqual(self.eng.store.get_action(a["id"])["status"], "EXPIRED")

    def test_T47_second_decision_is_refused(self):
        a = self.eng.handle_new_alerts([alert()])[0]
        self.eng.decide(a["id"], "approve", "admin"); r = self.eng.decide(a["id"], "reject", "admin")
        self.assertFalse(r["ok"]); self.assertIn("already", r["message"])

    def test_T48_token_verification(self):
        a = self.eng.handle_new_alerts([alert()])[0]; row = self.eng.store.get_action(a["id"])
        self.assertTrue(self.eng.verify_token(row, a["raw_token"])); self.assertFalse(self.eng.verify_token(row, "wrong")); self.assertFalse(self.eng.verify_token(row, ""))

    def test_T49_unblock_updates_status(self):
        a = self.eng.handle_new_alerts([alert()])[0]; self.eng.decide(a["id"], "approve", "admin")
        self.assertTrue(self.eng.unblock("203.0.113.50", "admin")["ok"])
        self.assertEqual(self.eng.store.get_action(a["id"])["status"], "UNBLOCKED")
        self.assertFalse(self.eng.unblock("1.1.1.1; calc", "admin")["ok"])

    def test_T50_state_for_dashboard(self):
        a = self.eng.handle_new_alerts([alert()])[0]; s = self.eng.state()
        self.assertEqual(len(s["pending"]), 1); self.assertNotIn("token_hash", s["pending"][0])
        self.assertIsNotNone(s["timing"]["last_notify_ms"]); self.assertTrue(any(e["type"] == "email" for e in s["activity"]))


class TestApi(Base):
    def setUp(self):
        super().setUp()
        import app as appmod
        self.app = appmod.create_app(2, 1, engine=self.eng); self.c = self.app.test_client()
        core.post_process_hooks.clear(); core.post_process_hooks.append(self.eng.handle_new_alerts)
        self.addCleanup(core.post_process_hooks.clear)
        reset_state(); core._active_source = None; core.data_mode = "LIVE"
        self.appmod = appmod

    def login(self, pw="pw-test"): return self.c.post("/login", data={"password": pw})

    def test_T51_actions_need_login_and_password_configured(self):
        a = self.eng.handle_new_alerts([alert()])[0]
        self.assertEqual(self.c.post(f"/api/soar/approve/{a['id']}").status_code, 401)
        with mock.patch.dict(os.environ, {"ADMIN_PASSWORD": ""}):
            self.assertEqual(self.c.post(f"/api/soar/approve/{a['id']}").status_code, 403)

    def test_T52_login_and_approve_via_api(self):
        a = self.eng.handle_new_alerts([alert()])[0]
        self.assertEqual(self.login("bad").status_code, 401)
        self.assertEqual(self.login().status_code, 302)
        r = self.c.post(f"/api/soar/approve/{a['id']}"); self.assertEqual(r.status_code, 200)
        self.assertEqual(self.eng.store.get_action(a["id"])["status"], "BLOCKED")

    def test_T53_email_review_page_token_flow(self):
        a = self.eng.handle_new_alerts([alert()])[0]
        self.assertEqual(self.c.get(f"/soar/review/{a['id']}?t=wrong").status_code, 403)
        page = self.c.get(f"/soar/review/{a['id']}?t={a['raw_token']}"); self.assertEqual(page.status_code, 200); self.assertIn(b"Approve block", page.data)
        self.assertEqual(self.c.post(f"/soar/decide/{a['id']}", data={"t": "wrong", "decision": "approve"}).status_code, 403)
        self.assertEqual(self.c.post(f"/soar/decide/{a['id']}", data={"t": a["raw_token"], "decision": "approve"}).status_code, 200)
        self.assertEqual(self.c.post(f"/soar/decide/{a['id']}", data={"t": a["raw_token"], "decision": "approve"}).status_code, 409)   # single use

    def test_T54_get_request_never_changes_state(self):
        a = self.eng.handle_new_alerts([alert()])[0]
        self.c.get(f"/soar/review/{a['id']}?t={a['raw_token']}&decision=approve")
        self.assertEqual(self.eng.store.get_action(a["id"])["status"], "PENDING")

    def test_T55_test_alert_injection_end_to_end(self):
        self.assertEqual(self.c.post("/api/soar/test-alert").status_code, 401)
        self.login(); r = self.c.post("/api/soar/test-alert"); self.assertEqual(r.status_code, 200)
        self.assertTrue(core.alerts_store[0]["test"] and core.alerts_store[0]["simulated"])
        pend = self.eng.store.list_actions("PENDING"); self.assertEqual(len(pend), 1); self.assertEqual(pend[0]["is_test"], 1)
        self.assertTrue(self.n8n.received[0]["json"]["is_test"])

    def test_T56_state_contains_soar_only_in_phase2(self):
        j = self.c.get("/api/state").get_json(); self.assertIn("soar", j); self.assertFalse(j["soar"]["auth"]["logged_in"])
        p1 = self.appmod.create_app(1).test_client()
        self.assertNotIn("soar", p1.get("/api/state").get_json())
        for u in ("/login", "/api/soar/state", "/soar/review/x?t=y"): self.assertEqual(p1.get(u).status_code, 404, u)

    def test_T57_login_rate_limit(self):
        self.appmod._login_fail.clear()
        codes = [self.login("bad").status_code for _ in range(7)]
        self.assertEqual(codes[:5], [401] * 5); self.assertEqual(codes[5], 429)
        self.appmod._login_fail.clear()

    def test_T58_dashboard_gating_classes(self):
        b = self.c.get("/").data
        self.assertIn(b'class="phase2 rev1"', b)
        self.assertIn(b"Pending Approvals", b)


if __name__ == "__main__":
    unittest.main(verbosity=2)
