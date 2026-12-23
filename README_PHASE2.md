# Wazuh Threat Hunter — Phase 2 (Review 1): SOAR with human approval

VIT Bhopal · Capstone · Team: Himanshu Yadav, Bhakti Chopra, Muskaan Khatoon, Gattrey Pandey, Raj Rajput · Supervisor: Dr. Atul Onkarrao Thakare

**Start here:** `SETUP_GUIDE_PHASE2.md` (step-by-step for beginners).

## What Review 1 of Phase 2 delivers
| Capability | Where |
|---|---|
| Response trigger for Wazuh level ≥ 12 (configurable), cooldown, expiry | `soar_engine.py` |
| E-mail notification through **n8n** (importable workflow) with **SMTP fallback** | `notifier.py`, `n8n/` |
| **Human approval**: e-mail review page (single-use token) or dashboard login | `app.py` |
| Validated, shell-free **IP block / unblock** (Windows Firewall, iptables, or SIMULATED) | `firewall.py` |
| **Audit log + response timing** in SQLite (`data/soar.db`) | `soar_store.py` |
| Dashboard (plain light interface, no external libraries): pending approvals, blocked IPs, SOAR log, response-time table | `templates/dashboard.html` |
| 58 automated tests, response-time benchmark, SOAR pre-flight | `tests/`, `check_soar.py` |

Phase 2 **Review 2** (next): PDF forensic report, ML IP scoring, SCA/CVE server view, threat-intelligence look-ups, hardening (HTTPS, auth), final testing. Those parts of the dashboard are hidden in this build.

## Flow
```
Wazuh Indexer alert (level >= SOAR_MIN_LEVEL)
   -> soar_engine: policy check (blockable?), cooldown, create PENDING request + token hash
   -> notifier: n8n webhook -> Send e-mail (fallback: SMTP)      [time recorded]
   -> administrator: e-mail "Review and decide" page  OR  dashboard (login)
   -> APPROVE -> firewall.block() [time recorded] -> BLOCKED     REJECT / timeout -> nothing happens
   -> UNBLOCK later from the dashboard
```

## Key files
`app.py` (Flask factory + routes) · `soar_engine.py` · `soar_store.py` · `firewall.py` · `notifier.py` · `alert_sources.py` + `wazuh_threat_hunter.py` (Phase 1 engine, now with post-processing hooks) · `check_wazuh.py`, `check_soar.py` · `start_live.bat/.sh`, `start_n8n.bat/.sh`, `start_wazuh_stack.bat/.sh` · `n8n/wazuh_soar_workflow.json`, `n8n/docker-compose.yml` · `wazuh-stack/` (Wazuh 4.7.0 single node, no keys) · `tests/` · `docs/`

## HTTP interface (Phase 2 additions)
`GET /login` `POST /login` `GET /logout` · `GET /soar/review/<id>?t=<token>` · `POST /soar/decide/<id>` · `POST /api/soar/approve/<id>` · `POST /api/soar/reject/<id>` · `POST /api/soar/unblock` · `GET /api/soar/state` · `POST /api/soar/test-alert` (admin, test mode) · `/api/state` now also returns `soar`.

## Safety properties (tested)
No automatic blocking · single-use time-limited tokens (only an HMAC hash is stored) · state changes only by POST · private/loopback/own/allow-listed addresses refused · argument-list subprocess calls, no shell · simulate mode by default · login rate limit · Phase 2 routes do not exist when `PROJECT_PHASE=1`.

## Limits (be honest in the viva)
Live e-mail through your own n8n/Gmail and a real firewall rule are verified on your machine (guide Steps 5–8); the repository tests use test doubles. Dashboard is HTTP on localhost with a single admin password (HTTPS/roles planned for Review 2). Level-12 alerts are rare, so the demo uses a clearly labelled TEST alert.

MIT licence of the original code base: see `LICENSE`.
