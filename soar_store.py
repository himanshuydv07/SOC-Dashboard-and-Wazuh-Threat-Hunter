"""soar_store.py - SQLite persistence for the SOAR layer (Phase 2).
Two tables: `actions` (one row per response proposal / decision) and `events` (audit trail)."""
import sqlite3, threading
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS actions (
  id TEXT PRIMARY KEY, created_at TEXT, expires_at TEXT, status TEXT,
  alert_id TEXT, rule_id TEXT, level INTEGER, description TEXT, severity TEXT,
  srcip TEXT, agent TEXT, agent_ip TEXT, mitre_id TEXT, mitre_name TEXT, mitre_tactic TEXT,
  nist_label TEXT, is_test INTEGER DEFAULT 0, blockable INTEGER DEFAULT 0, block_reason TEXT,
  token_hash TEXT, notify_channel TEXT, notify_ok INTEGER, notify_ms INTEGER, notify_detail TEXT,
  detect_ms INTEGER, ingest_lag_ms INTEGER, decided_at TEXT, decided_by TEXT,
  block_ms INTEGER, blocked_at TEXT, unblocked_at TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, kind TEXT, action_id TEXT,
  ip TEXT, message TEXT, duration_ms INTEGER, success INTEGER);
CREATE INDEX IF NOT EXISTS ix_actions_status ON actions(status);
CREATE INDEX IF NOT EXISTS ix_actions_srcip ON actions(srcip);
"""

def now_iso():
    return datetime.now(timezone.utc).isoformat()


class SoarStore:
    def __init__(self, path=":memory:"):
        self.path = path
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.executescript(SCHEMA)
            self.db.commit()

    # ---- actions ----
    def create_action(self, d):
        cols = ", ".join(d.keys()); qs = ", ".join("?" for _ in d)
        with self.lock:
            self.db.execute(f"INSERT INTO actions ({cols}) VALUES ({qs})", list(d.values()))
            self.db.commit()

    def update_action(self, aid, **f):
        if not f: return
        sets = ", ".join(f"{k}=?" for k in f)
        with self.lock:
            self.db.execute(f"UPDATE actions SET {sets} WHERE id=?", [*f.values(), aid])
            self.db.commit()

    def get_action(self, aid):
        with self.lock:
            r = self.db.execute("SELECT * FROM actions WHERE id=?", (aid,)).fetchone()
        return dict(r) if r else None

    def list_actions(self, status=None, limit=50):
        q, args = "SELECT * FROM actions", []
        if status:
            q += " WHERE status=?"; args.append(status)
        q += " ORDER BY created_at DESC LIMIT ?"; args.append(limit)
        with self.lock:
            return [dict(r) for r in self.db.execute(q, args).fetchall()]

    def find_open_for_ip(self, ip, since_iso):
        """Pending/blocked action for this IP created after `since_iso` (cooldown check)."""
        with self.lock:
            r = self.db.execute(
                "SELECT id FROM actions WHERE srcip=? AND status IN ('PENDING','BLOCKED') AND created_at>=? LIMIT 1",
                (ip, since_iso)).fetchone()
        return r["id"] if r else None

    def has_alert(self, alert_id):
        with self.lock:
            return self.db.execute("SELECT 1 FROM actions WHERE alert_id=?", (alert_id,)).fetchone() is not None

    def expire_pending(self, now_iso_str):
        with self.lock:
            rows = self.db.execute("SELECT id, srcip FROM actions WHERE status='PENDING' AND expires_at<?", (now_iso_str,)).fetchall()
            for r in rows:
                self.db.execute("UPDATE actions SET status='EXPIRED' WHERE id=?", (r["id"],))
            self.db.commit()
        return [dict(r) for r in rows]

    # ---- events ----
    def add_event(self, kind, action_id, ip, message, duration_ms=None, success=True):
        with self.lock:
            self.db.execute("INSERT INTO events (ts,kind,action_id,ip,message,duration_ms,success) VALUES (?,?,?,?,?,?,?)",
                            (now_iso(), kind, action_id, ip, message, duration_ms, 1 if success else 0))
            self.db.commit()

    def list_events(self, limit=100):
        with self.lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]

    def timeline(self, limit=20):
        with self.lock:
            rows = self.db.execute(
                "SELECT created_at, detect_ms, notify_ms, block_ms FROM actions "
                "WHERE notify_ms IS NOT NULL OR block_ms IS NOT NULL ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in reversed(rows)]

    def averages(self):
        with self.lock:
            r = self.db.execute("SELECT AVG(notify_ms) n, AVG(block_ms) b, AVG(detect_ms) d, COUNT(*) c FROM actions").fetchone()
        return {"avg_notify_ms": round(r["n"]) if r["n"] is not None else None,
                "avg_block_ms": round(r["b"]) if r["b"] is not None else None,
                "avg_detect_ms": round(r["d"]) if r["d"] is not None else None, "actions_total": r["c"]}
