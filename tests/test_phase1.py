"""Phase 1 test-suite.  Run:  python -m unittest discover -s tests -v"""
import os, sys, unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["ALERT_SOURCE"] = "demo"
os.environ["PROJECT_PHASE"] = "1"

import wazuh_threat_hunter as core
from mitre_mapper import get_mitre_tag
from alert_sources import normalise_indexer_hit, IndexerSource, DemoSource


def reset_state():
    core.alerts_store.clear(); core.timing_store.clear(); core._seen_alert_ids.clear()
    core.mitre_seen.clear()
    for k in core.metrics_store: core.metrics_store[k] = 0
    for k in core.nist_counts:   core.nist_counts[k] = 0


class TestSeverity(unittest.TestCase):
    def test_T01_boundaries(self):
        cases = {0: "LOW", 4: "LOW", 5: "MEDIUM", 7: "MEDIUM", 8: "HIGH",
                 11: "HIGH", 12: "CRITICAL", 15: "CRITICAL"}
        for lvl, exp in cases.items():
            self.assertEqual(core.get_severity(lvl), exp, f"level {lvl}")

    def test_T02_invalid_level_defaults_medium(self):
        for bad in ("info", None, "", "x"):
            self.assertEqual(core.get_severity(bad), "MEDIUM")


class TestMitre(unittest.TestCase):
    def test_T03_keyword_mapping(self):
        self.assertEqual(get_mitre_tag("sshd: authentication failure")[0], "T1110")
        self.assertEqual(get_mitre_tag("Registry Value changed")[0], "T1112")
        self.assertEqual(get_mitre_tag("Rootkit detected")[0], "T1014")

    def test_T04_unknown_description(self):
        self.assertEqual(get_mitre_tag("completely unrelated text")[0], "T0000")

    def test_T05_native_wazuh_mitre_preferred(self):
        t = core.rule_triage({"description": "failed login", "level": 10,
                              "mitre_id": "T1078", "mitre_name": "Valid Accounts",
                              "mitre_tactic": "Initial Access"})
        self.assertEqual(t["mitre_id"], "T1078")
        self.assertEqual(t["mitre_tactic"], "Initial Access")


class TestNist(unittest.TestCase):
    def test_T06_phase_mapping(self):
        m = {12: "RS", 9: "DE", 6: "PR", 2: "ID"}
        for lvl, ph in m.items():
            self.assertEqual(core.rule_triage({"description": "x", "level": lvl})["nist_phase"], ph)

    def test_T07_score_empty_and_sum(self):
        reset_state()
        self.assertEqual(sum(core.get_nist_score().values()), 0)
        core.nist_counts.update({"ID": 1, "PR": 1, "DE": 1, "RS": 1})
        self.assertEqual(core.get_nist_score()["PR"], 25)
        reset_state()


SAMPLE_HIT = {"_id": "abc123", "_source": {
    "timestamp": "2026-10-05T10:00:00.000+0000",
    "rule": {"id": "5712", "level": 10, "description": "sshd: brute force",
             "mitre": {"id": ["T1110"], "technique": ["Brute Force"], "tactic": ["Credential Access"]}},
    "agent": {"id": "001", "name": "web01", "ip": "10.0.0.5"},
    "data": {"srcip": "203.0.113.9"}}}


class TestIndexer(unittest.TestCase):
    def test_T08_normalise_full_document(self):
        n = normalise_indexer_hit(SAMPLE_HIT)
        self.assertEqual((n["level"], n["srcip"], n["mitre_id"], n["tag"]),
                         (10, "203.0.113.9", "T1110", "web01"))

    def test_T09_normalise_sparse_document(self):
        n = normalise_indexer_hit({"_id": "z", "_source": {"rule": {"level": "x"}}})
        self.assertEqual(n["level"], 0); self.assertEqual(n["mitre_id"], "")

    def test_T10_indexer_fetch_parses_response(self):
        resp = mock.Mock(); resp.raise_for_status = lambda: None
        resp.json.return_value = {"hits": {"hits": [SAMPLE_HIT, SAMPLE_HIT]}}
        with mock.patch("alert_sources.requests.post", return_value=resp) as p:
            out = IndexerSource("https://x:9200", "u", "p").fetch(5)
        self.assertEqual(len(out), 2)
        self.assertEqual(p.call_args.kwargs["json"]["size"], 5)

    def test_T11_indexer_down_falls_back_to_demo(self):
        reset_state()
        with mock.patch.object(core, "ALERT_SOURCE", "auto"), \
             mock.patch("wazuh_threat_hunter.IndexerSource.ping", return_value=False):
            self.assertEqual(core.init_source(), "DEMO")


class TestPipeline(unittest.TestCase):
    def setUp(self):
        reset_state()
        core._active_source = DemoSource(seed=7); core.data_mode = "DEMO"

    def test_T12_pipeline_updates_stores(self):
        new = core.process_alerts(25)
        self.assertEqual(len(new), 25)
        self.assertEqual(core.metrics_store["total"], 25)
        self.assertEqual(sum(core.nist_counts.values()), 25)
        self.assertEqual(sum(core.metrics_store[k] for k in ("critical", "high", "medium", "low")), 25)
        self.assertTrue(all(a["simulated"] for a in core.alerts_store))

    def test_T13_deduplication(self):
        raw = [{"id": "same", "description": "File added", "level": 5}]
        core._active_source = mock.Mock(fetch=lambda n: raw, name="m")
        self.assertEqual(len(core.process_alerts()), 1)
        self.assertEqual(len(core.process_alerts()), 0)
        self.assertEqual(core.metrics_store["total"], 1)

    def test_T14_store_capped_at_200_and_shared_reference(self):
        ref = core.alerts_store
        core._active_source = mock.Mock(fetch=lambda n: [
            {"id": f"i{k}", "description": "x", "level": 3} for k in range(250)])
        core.process_alerts(250)
        self.assertEqual(len(core.alerts_store), 200)
        self.assertIs(ref, core.alerts_store)

    def test_T15_source_error_is_survived(self):
        core._active_source = mock.Mock(fetch=mock.Mock(side_effect=RuntimeError("down")))
        self.assertEqual(core.process_alerts(), [])


class TestAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import app as appmod
        cls.c = appmod.app.test_client()

    def setUp(self):
        reset_state(); core._active_source = DemoSource(seed=3); core.data_mode = "DEMO"
        core.process_alerts(25)

    def test_T16_health(self):
        j = self.c.get("/api/health").get_json()
        self.assertEqual((j["phase"], j["mode"]), (1, "DEMO"))

    def test_T17_state_shape(self):
        j = self.c.get("/api/state").get_json()
        for k in ("metrics", "alerts", "nist_scores", "endpoints", "status", "mitre_count"):
            self.assertIn(k, j)
        self.assertEqual(len(j["endpoints"]), 3)

    def test_T18_alert_filter_and_limit(self):
        rows = self.c.get("/api/alerts?limit=3").get_json()
        self.assertLessEqual(len(rows), 3)
        for r in self.c.get("/api/alerts?severity=high").get_json():
            self.assertEqual(r["severity"], "HIGH")

    def test_T19_mitre_endpoint(self):
        j = self.c.get("/api/mitre").get_json()
        self.assertTrue(j["techniques"]); self.assertTrue(j["tactics"])

    def test_T20_dashboard_served_and_phase_gated(self):
        r = self.c.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b'class="phase1 rev1"', r.data)

    def test_T21_phase2_routes_not_exposed(self):
        for u in ("/soar/block-ip?ip=1.1.1.1", "/soar/unblock-ip?ip=1.1.1.1", "/api/report/pdf"):
            self.assertEqual(self.c.get(u).status_code, 404, u)


if __name__ == "__main__":
    unittest.main(verbosity=2)
