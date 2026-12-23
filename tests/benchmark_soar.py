"""Response-time benchmark for the SOAR layer (mock n8n on localhost, simulated firewall).
   python tests/benchmark_soar.py      Measures OUR code + local HTTP only - not real e-mail delivery."""
import os, sys, time, statistics, platform
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.update(FIREWALL_MODE="simulate", NOTIFY_MODE="n8n", SOAR_COOLDOWN_MIN="0", ADMIN_EMAIL="a@b.c")
from mock_n8n import MockN8n
from soar_engine import SoarEngine
from soar_store import SoarStore
from datetime import datetime, timezone

n8n = MockN8n().start(); os.environ["N8N_WEBHOOK_URL"] = n8n.url
eng = SoarEngine(store=SoarStore(":memory:"), secret="bench")
N = 100
def alert(i): return {"id": f"b{i}", "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000"), "rule_desc": "bench", "rule_level": 12,
    "severity": "CRITICAL", "srcip": f"203.0.113.{i % 250 + 1}", "agent": "PC", "agent_ip": "192.168.1.5", "rule_id": "1", "mitre_id": "T1110",
    "mitre_name": "Brute Force", "mitre_tactic": "Credential Access", "nist_label": "Respond", "recommended_action": "x", "pipeline_ms": 1}
prop, notify, block, ids = [], [], [], []
for i in range(N):
    eng.store.db.execute("DELETE FROM actions WHERE srcip=?", (f"203.0.113.{i % 250 + 1}",)); eng.store.db.commit()
    t0 = time.perf_counter(); out = eng.handle_new_alerts([alert(i)]); prop.append((time.perf_counter() - t0) * 1000)
    ids.append(out[0]["id"]); notify.append(eng.store.get_action(out[0]["id"])["notify_ms"])
for aid in ids:
    t0 = time.perf_counter(); eng.decide(aid, "approve", "bench"); block.append((time.perf_counter() - t0) * 1000)
p = lambda xs, q: sorted(xs)[int(len(xs) * q) - 1]
print(f"Python {platform.python_version()} on {platform.system()} {platform.machine()}  |  {N} proposals, mock n8n on localhost, simulated firewall")
print(f"proposal + DB + notify (total) : mean {statistics.mean(prop):7.2f} ms | p95 {p(prop, .95):7.2f} ms | max {max(prop):7.2f} ms")
print(f"  of which n8n webhook round-trip: mean {statistics.mean(notify):7.2f} ms | p95 {p(notify, .95):7.2f} ms")
print(f"approve -> (simulated) block + DB : mean {statistics.mean(block):7.2f} ms | p95 {p(block, .95):7.2f} ms | max {max(block):7.2f} ms")
n8n.stop()
