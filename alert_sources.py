"""
alert_sources.py  --  Phase 1 alert acquisition layer
=====================================================
Three interchangeable sources, all returning the SAME normalised dict so the
rest of the pipeline (triage -> MITRE -> NIST -> dashboard) never changes:

    {id, timestamp, description, level, tag, agent_id, agent_ip, srcip,
     rule_id, mitre_id, mitre_name, mitre_tactic}

  IndexerSource     real Wazuh alerts from the Wazuh Indexer (OpenSearch)
  ManagerLogSource  legacy source: Wazuh *manager* log lines (not alerts)
  DemoSource        simulated, clearly-labelled alerts for offline demos
"""
import random
import time
from datetime import datetime, timezone, timedelta

import requests


def _first(v, default=""):
    """Wazuh stores rule.mitre.* as lists; return the first element."""
    if isinstance(v, (list, tuple)):
        return v[0] if v else default
    return v if v not in (None, "") else default


def normalise_indexer_hit(hit):
    """Convert one OpenSearch hit (wazuh-alerts-* document) to our schema."""
    src = hit.get("_source", {})
    rule = src.get("rule", {}) or {}
    agent = src.get("agent", {}) or {}
    data = src.get("data", {}) or {}
    mitre = rule.get("mitre", {}) or {}
    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0
    return {
        "id": hit.get("_id") or src.get("id", ""),
        "timestamp": src.get("timestamp", ""),
        "description": rule.get("description", "No description"),
        "level": level,
        "tag": agent.get("name", "manager"),
        "agent_id": agent.get("id", "000"),
        "agent_ip": agent.get("ip", ""),
        "srcip": data.get("srcip", "") or agent.get("ip", ""),
        "rule_id": rule.get("id", ""),
        "mitre_id": _first(mitre.get("id")),
        "mitre_name": _first(mitre.get("technique")),
        "mitre_tactic": _first(mitre.get("tactic")),
    }


class IndexerSource:
    """Real Wazuh alerts from the Wazuh Indexer (OpenSearch, index wazuh-alerts-*)."""
    name = "indexer"

    def __init__(self, url, user, password, index="wazuh-alerts-*", verify=False, lookback_hours=24):
        self.url, self.user, self.password = url.rstrip("/"), user, password
        self.index, self.verify, self.lookback = index, verify, lookback_hours

    def _query(self, limit):
        return {"size": limit, "sort": [{"timestamp": {"order": "desc"}}],
                "query": {"bool": {"filter": [
                    {"range": {"rule.level": {"gte": 1}}},
                    {"range": {"timestamp": {"gte": f"now-{self.lookback}h"}}}]}}}

    def fetch(self, limit=50):
        r = requests.post(f"{self.url}/{self.index}/_search", json=self._query(limit),
                          auth=(self.user, self.password), verify=self.verify, timeout=15)
        r.raise_for_status()
        hits = r.json().get("hits", {}).get("hits", [])
        return [normalise_indexer_hit(h) for h in hits]

    def count(self):
        """Total alerts in the look-back window (used by the status check)."""
        r = requests.post(f"{self.url}/{self.index}/_count",
                          json={"query": self._query(0)["query"]},
                          auth=(self.user, self.password), verify=self.verify, timeout=10)
        r.raise_for_status()
        return r.json().get("count", 0)

    def ping(self):
        try:
            requests.get(self.url, auth=(self.user, self.password),
                         verify=self.verify, timeout=5).raise_for_status()
            return True
        except Exception:
            return False


class ManagerLogSource:
    """Legacy behaviour of the original prototype (/manager/logs)."""
    name = "manager"

    def __init__(self, client):
        self.client = client

    def fetch(self, limit=20):
        out = []
        for r in self.client.get_alerts(limit):
            out.append({
                "id": r.get("timestamp", "") + r.get("description", "")[:30],
                "timestamp": r.get("timestamp", ""),
                "description": r.get("description", ""),
                "level": r.get("level", 3), "tag": r.get("tag", "manager"),
                "agent_id": "000", "agent_ip": "127.0.0.1", "srcip": "127.0.0.1",
                "rule_id": "", "mitre_id": "", "mitre_name": "", "mitre_tactic": "",
            })
        return out


# (rule_id, level, description, mitre_id, technique, tactic, weight, needs_srcip)
DEMO_SCENARIOS = [
    ("18107", 3, "Windows: Logon success", "T1078", "Valid Accounts", "Defense Evasion", 14, False),
    ("60106", 3, "Windows logon success (interactive)", "T1078", "Valid Accounts", "Initial Access", 10, False),
    ("750", 5, "Registry Value Integrity Checksum Changed", "T1112", "Modify Registry", "Defense Evasion", 14, False),
    ("554", 5, "File added to the system", "T1565", "Stored Data Manipulation", "Impact", 8, False),
    ("550", 7, "Integrity checksum changed", "T1565", "Stored Data Manipulation", "Impact", 8, False),
    ("5710", 5, "sshd: attempt to login using a non-existent user", "T1110", "Brute Force", "Credential Access", 8, True),
    ("60122", 5, "Logon failure - unknown user or bad password", "T1110", "Brute Force", "Credential Access", 8, True),
    ("5712", 10, "sshd: brute force trying to get access to the system", "T1110", "Brute Force", "Credential Access", 7, True),
    ("40111", 10, "Multiple authentication failures", "T1110", "Brute Force", "Credential Access", 5, True),
    ("61138", 5, "New Windows service created", "T1543", "Create or Modify System Process", "Persistence", 5, False),
    ("92052", 8, "Windows command prompt started by an abnormal process", "T1059", "Command and Scripting Interpreter", "Execution", 4, False),
    ("510", 12, "Host-based anomaly detection event (rootcheck): rootkit detected", "T1014", "Rootkit", "Defense Evasion", 2, False),
    ("100100", 15, "Multiple Windows logon failures - brute force attack succeeded", "T1110", "Brute Force", "Credential Access", 2, True),
    ("651", 12, "Active response: host blocked after repeated attacks", "T1562", "Impair Defenses", "Defense Evasion", 1, True),
]
DEMO_AGENTS = [("001", "DESKTOP-DEMO01", "192.168.56.101", "Microsoft Windows 11 Home"),
               ("002", "ubuntu-srv-01", "192.168.56.102", "Ubuntu 22.04.4 LTS"),
               ("003", "win-srv-02", "192.168.56.103", "Microsoft Windows Server 2022")]
# RFC 5737 documentation ranges: never real hosts
DEMO_ATTACKERS = ["203.0.113.45", "203.0.113.77", "198.51.100.23", "198.51.100.9", "192.0.2.150"]


class DemoSource:
    """Simulated alert stream (clearly labelled DEMO in the dashboard)."""
    name = "demo"

    def __init__(self, seed=None):
        self.rng = random.Random(seed)
        self.counter = 0

    def fetch(self, limit=10):
        # first call = a batch of 'history'; later polls = a few new alerts
        n = min(limit, 25) if self.counter == 0 else self.rng.randint(1, 5)
        weights = [s[6] for s in DEMO_SCENARIOS]
        now = datetime.now(timezone.utc)
        out = []
        for i in range(n):
            rid, lvl, desc, mid, mname, tac, _, needs_ip = self.rng.choices(DEMO_SCENARIOS, weights)[0]
            aid, aname, aip, _os = self.rng.choice(DEMO_AGENTS)
            self.counter += 1
            ts = (now - timedelta(seconds=(n - i) * 2)).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
            out.append({
                "id": f"demo-{int(time.time())}-{self.counter}", "timestamp": ts,
                "description": desc, "level": lvl, "tag": aname,
                "agent_id": aid, "agent_ip": aip,
                "srcip": self.rng.choice(DEMO_ATTACKERS) if needs_ip else aip,
                "rule_id": rid, "mitre_id": mid, "mitre_name": mname, "mitre_tactic": tac,
            })
        return out

    @staticmethod
    def agents():
        now = datetime.now(timezone.utc).isoformat()
        return [{"id": a, "name": n, "ip": ip, "os": {"name": os_}, "status": "active",
                 "lastKeepAlive": now} for a, n, ip, os_ in DEMO_AGENTS]
