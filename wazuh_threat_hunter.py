"""
wazuh_threat_hunter.py -- core engine (Phase 1)
Pipeline:  source.fetch() -> rule_triage() -> MITRE + NIST + severity -> stores
Sources :  Wazuh Indexer (real alerts) | Demo generator | legacy manager logs
"""
import os, time, logging, requests, urllib3
from datetime import datetime, timezone
from dotenv import load_dotenv
from mitre_mapper import get_mitre_tag
from alert_sources import IndexerSource, ManagerLogSource, DemoSource

urllib3.disable_warnings()
load_dotenv()
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("ThreatHunter")

# ---- configuration (accepts both the old and the new variable names) ----
WAZUH_API  = os.getenv("WAZUH_API_URL") or os.getenv("WAZUH_HOST", "https://localhost:55000")
WAZUH_USER = os.getenv("WAZUH_API_USER") or os.getenv("WAZUH_USER", "wazuh-wui")
WAZUH_PASS = os.getenv("WAZUH_API_PASS") or os.getenv("WAZUH_PASS", "MyS3cr37P450r.*-")
INDEXER_URL  = os.getenv("INDEXER_URL",  "https://localhost:9200")
INDEXER_USER = os.getenv("INDEXER_USER", "admin")
INDEXER_PASS = os.getenv("INDEXER_PASS", "SecretPassword")
ALERT_SOURCE = os.getenv("ALERT_SOURCE", "auto").lower()   # auto|indexer|manager|demo
LOOKBACK_H   = int(os.getenv("ALERT_LOOKBACK_HOURS", "24"))
FETCH_LIMIT  = int(os.getenv("ALERT_FETCH_LIMIT", "100"))

NIST_MAP  = {"CRITICAL": "RS", "HIGH": "DE", "MEDIUM": "PR", "LOW": "ID"}
NIST_FULL = {"ID": "Identify", "PR": "Protect", "DE": "Detect", "RS": "Respond", "RC": "Recover"}

alerts_store  = []
metrics_store = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
nist_counts   = {"ID": 0, "PR": 0, "DE": 0, "RS": 0, "RC": 0}
mitre_seen    = set()
timing_store  = []
_seen_alert_ids = set()


def get_severity(level):
    """Wazuh rule level (0-15) -> CRITICAL / HIGH / MEDIUM / LOW."""
    try:
        l = int(level)
        if l >= 12: return "CRITICAL"
        if l >= 8:  return "HIGH"
        if l >= 5:  return "MEDIUM"
        return "LOW"
    except (TypeError, ValueError):
        return "MEDIUM"


def rule_triage(alert):
    """Enrich one normalised alert: severity, MITRE ATT&CK, NIST CSF phase, action."""
    t0    = time.time()
    desc  = alert.get("description", alert.get("message", "Unknown"))
    level = alert.get("level", 3)
    sev   = get_severity(level)
    # prefer the technique Wazuh itself attached; fall back to keyword mapper
    if alert.get("mitre_id"):
        mitre_id    = alert["mitre_id"]
        mitre_name  = alert.get("mitre_name") or "ATT&CK technique"
        mitre_tactic = alert.get("mitre_tactic") or "Unknown"
    else:
        mitre_id, mitre_name, mitre_tactic = get_mitre_tag(desc)
    actions = {
        "CRITICAL": "Isolate endpoint + block IP",
        "HIGH":     "Investigate + monitor",
        "MEDIUM":   "Review logs",
        "LOW":      "Log and monitor",
    }
    return {
        "severity": sev, "summary": desc[:80],
        "mitre_id": mitre_id, "mitre_name": mitre_name, "mitre_tactic": mitre_tactic,
        "nist_phase": NIST_MAP.get(sev, "DE"),
        "recommended_action": actions.get(sev, "Investigate"),
        "triage_ms": round((time.time() - t0) * 1000, 3),
    }


class WazuhClient:
    """Wazuh Manager REST API client (JWT auth) -- used for agent inventory + FIM."""
    def __init__(self):
        self.token = None
        self.token_expiry = 0

    def authenticate(self):
        try:
            r = requests.post(f"{WAZUH_API}/security/user/authenticate",
                              auth=(WAZUH_USER, WAZUH_PASS), verify=False, timeout=10)
            r.raise_for_status()
            self.token = r.json()["data"]["token"]
            self.token_expiry = time.time() + 800
            log.info("Wazuh API auth OK")
            return True
        except Exception as e:
            log.error(f"Wazuh API auth failed: {e}")
            return False

    def headers(self):
        if time.time() > self.token_expiry:
            self.authenticate()
        return {"Authorization": f"Bearer {self.token}"}

    def _get(self, path, params=None):
        try:
            r = requests.get(f"{WAZUH_API}{path}", headers=self.headers(),
                             params=params, verify=False, timeout=15)
            r.raise_for_status()
            return r.json().get("data", {}).get("affected_items", [])
        except Exception as e:
            log.error(f"GET {path} failed: {e}")
            return []

    def _get_data(self, path, params=None):
        """Return the whole 'data' object (includes total_affected_items)."""
        try:
            r = requests.get(f"{WAZUH_API}{path}", headers=self.headers(),
                             params=params, verify=False, timeout=15)
            r.raise_for_status()
            return r.json().get("data", {})
        except Exception as e:
            log.error(f"GET {path} failed: {e}")
            return {}

    def get_alerts(self, limit=20):   # legacy: manager log lines
        return self._get("/manager/logs", {"limit": limit, "sort": "-timestamp"})

    def get_agents(self):
        return self._get("/agents", {"limit": 50})

    def get_fim(self, agent_id):
        return self._get(f"/syscheck/{agent_id}", {"limit": 10})

    def get_fim_total(self, agent_id):
        return self._get_data(f"/syscheck/{agent_id}", {"limit": 1}).get("total_affected_items", 0)

    def get_sca(self, agent_id):
        return self._get(f"/sca/{agent_id}")


wazuh = WazuhClient()

# ---- choose the alert source --------------------------------------------
_active_source = None          # set by init_source()
data_mode = "STANDBY"          # LIVE | DEMO | LEGACY | STANDBY


def init_source():
    """Pick the alert source once at start-up. 'auto' tries the indexer, else demo."""
    global _active_source, data_mode
    if ALERT_SOURCE == "demo":
        _active_source, data_mode = DemoSource(), "DEMO"
    elif ALERT_SOURCE == "manager":
        wazuh.authenticate()
        _active_source, data_mode = ManagerLogSource(wazuh), "LEGACY"
    else:
        idx = IndexerSource(INDEXER_URL, INDEXER_USER, INDEXER_PASS, lookback_hours=LOOKBACK_H)
        if idx.ping():
            _active_source, data_mode = idx, "LIVE"
            wazuh.authenticate()
        elif ALERT_SOURCE == "indexer":
            _active_source, data_mode = idx, "STANDBY"   # keep retrying
        else:
            log.warning("Wazuh Indexer unreachable -> falling back to DEMO data")
            _active_source, data_mode = DemoSource(), "DEMO"
    log.info(f"Alert source = {_active_source.name} (mode {data_mode})")
    return data_mode


post_process_hooks = []     # callables(new_alerts) run after every batch (Phase 2: SOAR engine)


def process_alerts(limit=None):
    """Fetch -> ingest(). Returns the NEW alerts."""
    if _active_source is None:
        init_source()
    limit = limit or FETCH_LIMIT
    t0 = time.time()
    try:
        raw_list = _active_source.fetch(limit)
    except Exception as e:
        log.error(f"Fetch failed: {e}")
        return []
    return ingest(raw_list, t0)


def ingest(raw_list, t0=None):
    """De-duplicate -> triage -> update stores -> run hooks. Used for real and injected alerts."""
    t0 = t0 or time.time()
    if not raw_list:
        return []
    new_alerts = []
    for raw in reversed(raw_list):          # oldest first so newest ends on top
        aid = raw.get("id") or (raw.get("timestamp", "") + raw.get("description", "")[:30])
        if aid in _seen_alert_ids:
            continue
        _seen_alert_ids.add(aid)
        if len(_seen_alert_ids) > 5000:
            for k in list(_seen_alert_ids)[:1000]:
                _seen_alert_ids.discard(k)

        tri = rule_triage(raw)
        sev = tri["severity"]
        metrics_store["total"] += 1
        metrics_store[sev.lower()] += 1
        np_ = tri["nist_phase"]
        nist_counts[np_] += 1
        if tri["mitre_id"] != "T0000":
            mitre_seen.add(tri["mitre_id"])

        alert_obj = {
            "id": aid,
            "timestamp": raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "agent": raw.get("tag", "manager"),
            "agent_ip": raw.get("agent_ip", ""),
            "srcip": raw.get("srcip") or raw.get("agent_ip", ""),
            "rule_id": raw.get("rule_id", ""),
            "rule_desc": raw.get("description", ""),
            "rule_level": raw.get("level", 0),
            "severity": sev, "summary": tri["summary"],
            "mitre_id": tri["mitre_id"], "mitre_name": tri["mitre_name"],
            "mitre_tactic": tri["mitre_tactic"],
            "nist_phase": np_, "nist_label": NIST_FULL.get(np_, np_),
            "recommended_action": tri["recommended_action"],
            "triage_ms": tri["triage_ms"],
            "pipeline_ms": round((time.time() - t0) * 1000),
            "simulated": data_mode == "DEMO" or bool(raw.get("test")),
            "test": bool(raw.get("test")),
        }
        alerts_store.insert(0, alert_obj)
        new_alerts.append(alert_obj)

    del alerts_store[200:]          # in-place: other modules hold a reference to this list
    pipeline_ms = round((time.time() - t0) * 1000)
    timing_store.insert(0, {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "alerts_processed": len(new_alerts), "pipeline_ms": pipeline_ms,
        "email_ms": None, "block_ms": None,
    })
    del timing_store[50:]
    log.info(f"ingest: {len(new_alerts)} new | {pipeline_ms}ms | {data_mode}")
    for hook in list(post_process_hooks):      # never let a hook break ingestion
        try:
            hook(new_alerts)
        except Exception as e:
            log.error(f"post-process hook failed: {e}")
    return new_alerts


def _agents():
    if data_mode == "DEMO":
        return DemoSource.agents()
    return wazuh.get_agents()


def get_endpoint_data():
    result = []
    for a in _agents()[:10]:
        aid = a.get("id", "000")
        if aid == "000":
            continue
        fim = len([x for x in alerts_store if x.get("rule_id") in ("550", "554", "750")
                   and x.get("agent") == a.get("name")]) if data_mode == "DEMO" else wazuh.get_fim_total(aid)
        result.append({
            "id": aid, "name": a.get("name", "unknown"), "ip": a.get("ip", "N/A"),
            "os": a.get("os", {}).get("name", "N/A"), "status": a.get("status", "disconnected"),
            "last_seen": a.get("lastKeepAlive", "N/A"), "fim_events": fim,
        })
    return result


def get_server_security_data():
    """Phase 2 feature (SCA / CVE view). Returns [] in Phase 1."""
    return []


def get_nist_score():
    total = sum(nist_counts.values())
    if total == 0:
        return {k: 0 for k in nist_counts}
    return {k: round((v / total) * 100) for k, v in nist_counts.items()}


def get_dashboard_state():
    return {
        "metrics": metrics_store, "mitre_count": len(mitre_seen),
        "alerts": alerts_store[:50], "nist_scores": get_nist_score(),
        "nist_counts": nist_counts, "timing": timing_store[:10],
        "endpoints": get_endpoint_data(), "server_security": get_server_security_data(),
        "status": data_mode, "source": _active_source.name if _active_source else None,
        "last_update": datetime.now(timezone.utc).isoformat(),
    }


def get_wazuh_status():
    """Live connectivity report (used by /api/wazuh/status and check_wazuh.py)."""
    rep = {"mode": data_mode, "source": _active_source.name if _active_source else None,
           "manager_api": {"url": WAZUH_API, "ok": False},
           "indexer": {"url": INDEXER_URL, "ok": False}}
    if wazuh.authenticate():
        rep["manager_api"]["ok"] = True
        ag = wazuh.get_agents()
        rep["manager_api"]["agents_total"] = len(ag)
        rep["manager_api"]["agents_active"] = sum(1 for a in ag if a.get("status") == "active")
    idx = IndexerSource(INDEXER_URL, INDEXER_USER, INDEXER_PASS, lookback_hours=LOOKBACK_H)
    if idx.ping():
        rep["indexer"]["ok"] = True
        try:
            rep["indexer"]["alerts_in_window"] = idx.count()
            rep["indexer"]["window_hours"] = LOOKBACK_H
        except Exception as e:
            rep["indexer"]["error"] = str(e)[:120]
    rep["ready"] = rep["manager_api"]["ok"] and rep["indexer"]["ok"]
    return rep
