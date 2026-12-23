"""soar_engine.py - SOAR orchestration with HUMAN APPROVAL (Phase 2, Review 1).

Flow:  alert (level >= SOAR_MIN_LEVEL)  ->  proposal (PENDING) + notification (n8n / SMTP)
       -> administrator APPROVES or REJECTS (e-mail review page or dashboard)
       -> approve = firewall block (audited, timed)   |   reject / timeout = nothing is blocked
The system NEVER blocks on its own."""
import hashlib, hmac, os, secrets, time, uuid
from datetime import datetime, timedelta, timezone

import firewall, notifier
from soar_store import SoarStore, now_iso


def _f(n, d): return float(os.getenv(n, d))
def _s(n, d=""): return os.getenv(n, d).strip()


class SoarEngine:
    def __init__(self, store=None, secret=None):
        self.store = store or SoarStore(_s("SOAR_DB", "data/soar.db"))
        self.secret = (secret or _s("SOAR_SECRET") or secrets.token_hex(32)).encode()
        self.min_level = int(_f("SOAR_MIN_LEVEL", 12))
        self.cooldown = _f("SOAR_COOLDOWN_MIN", 30)
        self.ttl = _f("SOAR_APPROVAL_TTL_MIN", 60)
        self.enabled = _s("SOAR_ENABLED", "true").lower() in ("1", "true", "yes")
        self.base_url = _s("FLASK_BASE_URL", "http://127.0.0.1:8080").rstrip("/")
        self.to = _s("ADMIN_EMAIL", "admin@example.com")

    # ---------- tokens ----------
    def _hash(self, token):
        return hmac.new(self.secret, token.encode(), hashlib.sha256).hexdigest()

    def verify_token(self, action, token):
        return bool(token and action and action.get("token_hash") and hmac.compare_digest(self._hash(token), action["token_hash"]))

    # ---------- hook: called for every batch of new alerts ----------
    def handle_new_alerts(self, alerts):
        if not self.enabled:
            return []
        self.expire_stale()
        out = []
        for a in alerts:
            if int(a.get("rule_level", 0) or 0) < self.min_level:
                continue
            if a.get("simulated") and not a.get("test"):       # demo-generator data never triggers SOAR
                continue
            if self.store.has_alert(a["id"]):
                continue
            out.append(self._propose(a))
        return [x for x in out if x]

    def _propose(self, a):
        ip = a.get("srcip") or ""
        blockable, reason = (False, "no source address")
        if ip and ip != a.get("agent_ip"):
            blockable, reason = firewall.check_blockable(ip)
        elif ip:
            reason = "source equals the monitored endpoint itself"
        since = (datetime.now(timezone.utc) - timedelta(minutes=self.cooldown)).isoformat()
        if blockable and self.store.find_open_for_ip(ip, since):
            self.store.add_event("cooldown", None, ip, f"suppressed duplicate proposal for {ip} (cooldown {self.cooldown:g} min)")
            return None
        token = secrets.token_urlsafe(24)
        aid = uuid.uuid4().hex[:12]
        now = datetime.now(timezone.utc)
        lag = None
        try:
            lag = max(0, round((now - datetime.fromisoformat(a["timestamp"].replace("Z", "+00:00").replace("+0000", "+00:00"))).total_seconds() * 1000))
        except Exception:
            pass
        row = {"id": aid, "created_at": now.isoformat(), "expires_at": (now + timedelta(minutes=self.ttl)).isoformat(),
               "status": "PENDING" if blockable else "NOTIFY_ONLY", "alert_id": a["id"], "rule_id": a.get("rule_id", ""),
               "level": int(a.get("rule_level", 0)), "description": a.get("rule_desc", ""), "severity": a.get("severity", ""),
               "srcip": ip, "agent": a.get("agent", ""), "agent_ip": a.get("agent_ip", ""), "mitre_id": a.get("mitre_id", ""),
               "mitre_name": a.get("mitre_name", ""), "mitre_tactic": a.get("mitre_tactic", ""), "nist_label": a.get("nist_label", ""),
               "is_test": 1 if a.get("test") else 0, "blockable": 1 if blockable else 0, "block_reason": reason,
               "token_hash": self._hash(token), "detect_ms": a.get("pipeline_ms"), "ingest_lag_ms": lag}
        self.store.create_action(row)
        self.store.add_event("proposal", aid, ip, f"L{row['level']} {row['description'][:60]} - " + ("awaiting approval" if blockable else f"notify only ({reason})"))
        # notify
        review_url = f"{self.base_url}/soar/review/{aid}?t={token}"
        subject, html_body = notifier.build_message({**row, "recommended_action": a.get("recommended_action", ""), "alert_time": a.get("timestamp", ""),
                                                      "blockable": blockable}, review_url, int(self.ttl))
        payload = {"to": self.to, "subject": subject, "html": html_body, "severity": row["severity"], "level": row["level"],
                   "rule": row["description"], "agent": row["agent"], "srcip": ip, "mitre_id": row["mitre_id"], "mitre_tactic": row["mitre_tactic"],
                   "nist_label": row["nist_label"], "timestamp": a.get("timestamp", ""), "review_url": review_url if blockable else "",
                   "action_id": aid, "is_test": bool(row["is_test"])}
        res = notifier.notify(payload)
        self.store.update_action(aid, notify_channel=res["channel"], notify_ok=1 if res["ok"] else 0, notify_ms=res["ms"], notify_detail=res["detail"][:200])
        self.store.add_event("email", aid, ip, f"{res['channel']}: {res['detail'][:80]}", res["ms"], res["ok"])
        row.update(notify_ok=res["ok"], notify_ms=res["ms"])
        row["raw_token"] = token        # returned to caller only (used by tests / never stored)
        return row

    # ---------- decisions ----------
    def expire_stale(self):
        for r in self.store.expire_pending(now_iso()):
            self.store.add_event("expire", r["id"], r["srcip"], "approval window elapsed - nothing blocked")

    def decide(self, action_id, decision, who, via="dashboard"):
        """decision: approve | reject.  Returns dict(ok, message, action)."""
        with self.store.lock:
            a = self.store.get_action(action_id)
            if not a:
                return {"ok": False, "message": "unknown action", "action": None}
            if a["status"] != "PENDING":
                return {"ok": False, "message": f"already {a['status']}", "action": a}
            if a["expires_at"] < now_iso():
                self.store.update_action(action_id, status="EXPIRED")
                self.store.add_event("expire", action_id, a["srcip"], "approval window elapsed - nothing blocked")
                return {"ok": False, "message": "approval window expired", "action": self.store.get_action(action_id)}
            if decision == "reject":
                self.store.update_action(action_id, status="REJECTED", decided_at=now_iso(), decided_by=f"{who} via {via}")
                self.store.add_event("reject", action_id, a["srcip"], f"rejected by {who} ({via}) - nothing blocked")
                return {"ok": True, "message": "rejected - no action taken", "action": self.store.get_action(action_id)}
            if decision != "approve":
                return {"ok": False, "message": "invalid decision", "action": a}
            self.store.add_event("approve", action_id, a["srcip"], f"approved by {who} ({via})")
            res = firewall.block(a["srcip"])
            if res["ok"]:
                self.store.update_action(action_id, status="BLOCKED", decided_at=now_iso(), decided_by=f"{who} via {via}",
                                         block_ms=res["ms"], blocked_at=now_iso(), error=None)
                self.store.add_event("block", action_id, a["srcip"], res["detail"][:120], res["ms"], True)
                return {"ok": True, "message": f"blocked {a['srcip']} ({res['mode']})", "detail": res["detail"], "action": self.store.get_action(action_id)}
            self.store.update_action(action_id, status="FAILED", decided_at=now_iso(), decided_by=f"{who} via {via}", block_ms=res["ms"], error=res["detail"][:200])
            self.store.add_event("block", action_id, a["srcip"], "FAILED: " + res["detail"][:100], res["ms"], False)
            return {"ok": False, "message": res["detail"], "action": self.store.get_action(action_id)}

    def unblock(self, ip, who, via="dashboard"):
        parsed = firewall.parse_ip(ip)
        if not parsed:
            return {"ok": False, "message": "invalid IP"}
        ip = str(parsed)
        res = firewall.unblock(ip)
        rows = [r for r in self.store.list_actions("BLOCKED", 200) if r["srcip"] == ip]
        if res["ok"]:
            for r in rows:
                self.store.update_action(r["id"], status="UNBLOCKED", unblocked_at=now_iso())
        self.store.add_event("unblock", rows[0]["id"] if rows else None, ip, f"{res['detail'][:100]} (by {who} via {via})", res["ms"], res["ok"])
        return {"ok": res["ok"], "message": res["detail"]}

    # ---------- dashboard view ----------
    def state(self):
        ui_type = {"email": "email", "approve": "approve", "block": "block", "unblock": "unblock", "reject": "reject",
                   "expire": "expire", "proposal": "proposal", "cooldown": "expire"}
        events = [{"type": ui_type.get(e["kind"], "email"), "kind": e["kind"], "ip": e["ip"] or "", "desc": e["message"],
                   "duration_ms": e["duration_ms"], "success": bool(e["success"]), "timestamp": e["ts"]} for e in self.store.list_events(60)]
        pending = [self._pub(r) for r in self.store.list_actions("PENDING", 20)]
        blocked = [self._pub(r) for r in self.store.list_actions("BLOCKED", 50)]
        last = next((r for r in self.store.list_actions(None, 20) if r["notify_ms"] is not None), None)
        last_block = next((r for r in self.store.list_actions(None, 50) if r["block_ms"] is not None), None)
        timing = {"last_notify_ms": last["notify_ms"] if last else None, "last_block_ms": last_block["block_ms"] if last_block else None,
                  **self.store.averages()}
        return {"enabled": self.enabled, "min_level": self.min_level, "firewall_mode": firewall.mode(), "notify_mode": os.getenv("NOTIFY_MODE", "auto"),
                "ttl_min": self.ttl, "activity": events, "pending": pending, "blocked": blocked, "timing": timing, "timeline": self.store.timeline(20)}

    @staticmethod
    def _pub(r):
        keys = ("id", "created_at", "expires_at", "status", "level", "description", "severity", "srcip", "agent", "mitre_id", "mitre_tactic",
                "is_test", "notify_channel", "notify_ok", "notify_ms", "block_ms", "decided_by", "decided_at", "blocked_at", "error")
        return {k: r.get(k) for k in keys}
