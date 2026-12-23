"""Integration tests: the REAL client code against a mock that mimics the Wazuh
API / Indexer response shapes.   python -m unittest discover -s tests -v"""
import os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["PROJECT_PHASE"] = "1"
import wazuh_threat_hunter as core
from mock_wazuh import MockWazuh, API_USER, API_PASS, IDX_USER, IDX_PASS
from test_phase1 import reset_state


class TestLiveWazuh(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = MockWazuh().start()
    @classmethod
    def tearDownClass(cls):
        cls.m.stop()

    def patch(self, api_pass=API_PASS, idx_pass=IDX_PASS, src="indexer"):
        ps = [mock.patch.object(core, "WAZUH_API", self.m.url), mock.patch.object(core, "WAZUH_USER", API_USER),
              mock.patch.object(core, "WAZUH_PASS", api_pass), mock.patch.object(core, "INDEXER_URL", self.m.url),
              mock.patch.object(core, "INDEXER_USER", IDX_USER), mock.patch.object(core, "INDEXER_PASS", idx_pass),
              mock.patch.object(core, "ALERT_SOURCE", src)]
        for p in ps: p.start(); self.addCleanup(p.stop)
        core.wazuh.token, core.wazuh.token_expiry = None, 0
        reset_state()

    def test_T22_live_mode_selected(self):
        self.patch(); self.assertEqual(core.init_source(), "LIVE")

    def test_T23_real_alert_fields_flow_through(self):
        self.patch(); core.init_source(); new = core.process_alerts()
        self.assertEqual(len(new), 3)
        a = [x for x in new if x["rule_id"] == "5712"][0]
        self.assertEqual((a["severity"], a["mitre_id"], a["srcip"], a["agent"], a["nist_phase"]),
                         ("HIGH", "T1110", "203.0.113.9", "DESKTOP-83EVHIG", "DE"))
        self.assertFalse(any(x["simulated"] for x in new))

    def test_T24_second_poll_adds_nothing(self):
        self.patch(); core.init_source(); core.process_alerts()
        self.assertEqual(core.process_alerts(), []); self.assertEqual(core.metrics_store["total"], 3)

    def test_T25_endpoints_from_manager_api(self):
        self.patch(); core.init_source()
        ep = core.get_endpoint_data()
        self.assertEqual(len(ep), 1)                      # manager (000) is skipped
        self.assertEqual((ep[0]["name"], ep[0]["status"], ep[0]["fim_events"]), ("DESKTOP-83EVHIG", "active", 42))

    def test_T26_status_report_ready(self):
        self.patch(); r = core.get_wazuh_status()
        self.assertTrue(r["ready"]); self.assertEqual(r["manager_api"]["agents_active"], 2)
        self.assertEqual(r["indexer"]["alerts_in_window"], 3)

    def test_T27_wrong_api_password_detected(self):
        self.patch(api_pass="bad"); r = core.get_wazuh_status()
        self.assertFalse(r["manager_api"]["ok"]); self.assertFalse(r["ready"])

    def test_T28_indexer_down_in_strict_mode_is_standby_not_demo(self):
        self.patch(idx_pass="bad", src="indexer"); self.assertEqual(core.init_source(), "STANDBY")

    def test_T29_auto_mode_with_bad_indexer_falls_back_to_demo(self):
        self.patch(idx_pass="bad", src="auto"); self.assertEqual(core.init_source(), "DEMO")

    def test_T30_api_status_route(self):
        self.patch()
        import app as appmod
        j = appmod.app.test_client().get("/api/wazuh/status").get_json()
        self.assertTrue(j["ready"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
