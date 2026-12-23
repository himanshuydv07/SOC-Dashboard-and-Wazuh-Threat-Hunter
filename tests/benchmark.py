"""Measure triage + pipeline throughput on YOUR machine:  python tests/benchmark.py"""
import os, sys, time, statistics, platform
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["ALERT_SOURCE"] = "demo"
import wazuh_threat_hunter as core
from alert_sources import DemoSource

print(f"Python {platform.python_version()} on {platform.system()} {platform.machine()}")
core._active_source = DemoSource(seed=1); core.data_mode = "DEMO"
rows = []
for n in (100, 500, 1000, 5000):
    core._seen_alert_ids.clear()
    batch = DemoSource(seed=n)
    batch.counter = 1                          # skip 'history' mode
    raw = []
    while len(raw) < n:
        raw += [dict(r, id=f"b{n}-{len(raw)+i}") for i, r in enumerate(batch.fetch(5))]
    raw = raw[:n]
    core._active_source = type("S", (), {"name": "bench", "fetch": lambda self, l, r=raw: r})()
    t0 = time.perf_counter(); core.process_alerts(n); dt = time.perf_counter() - t0
    rows.append((n, dt * 1000, n / dt))
    print(f"{n:>6} alerts | {dt*1000:9.1f} ms total | {dt*1000/n:7.4f} ms/alert | {n/dt:10.0f} alerts/s")
lat = []
for r in raw[:1000]:
    t0 = time.perf_counter(); core.rule_triage(r); lat.append((time.perf_counter() - t0) * 1000)
print(f"rule_triage latency: mean {statistics.mean(lat):.4f} ms | p95 {sorted(lat)[int(len(lat)*.95)]:.4f} ms")
