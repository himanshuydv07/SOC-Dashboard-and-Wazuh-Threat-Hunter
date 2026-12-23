"""Tiny stand-in for the Wazuh Manager API (:55000) and Wazuh Indexer (:9200).
Responses copy the real JSON shapes. Used ONLY by the integration tests; it is
NOT a replacement for the real stack (see check_wazuh.py for the real check)."""
import logging, threading
from flask import Flask, jsonify, request
from werkzeug.serving import make_server

API_USER, API_PASS = "wazuh-wui", "api-pass"
IDX_USER, IDX_PASS = "admin", "idx-pass"

def _hit(i, rid, lvl, desc, mid, tech, tac, srcip=None):
    src = {"timestamp": f"2026-10-05T10:00:{i:02d}.000+0000",
           "rule": {"id": rid, "level": lvl, "description": desc,
                    "mitre": {"id": [mid], "technique": [tech], "tactic": [tac]}},
           "agent": {"id": "001", "name": "DESKTOP-83EVHIG", "ip": "192.168.1.20"}}
    if srcip: src["data"] = {"srcip": srcip}
    return {"_id": f"real-{i}", "_source": src}

HITS = [_hit(1, "750", 5, "Registry Value Integrity Checksum Changed", "T1112", "Modify Registry", "Defense Evasion"),
        _hit(2, "60122", 5, "Logon failure - Unknown user or bad password", "T1110", "Brute Force", "Credential Access", "203.0.113.7"),
        _hit(3, "5712", 10, "sshd: brute force trying to get access to the system", "T1110", "Brute Force", "Credential Access", "203.0.113.9")]

def make_app():
    app = Flask("mock_wazuh")
    ok = lambda u, p: (request.authorization and request.authorization.username == u and request.authorization.password == p)

    @app.post("/security/user/authenticate")
    def auth():
        if not ok(API_USER, API_PASS): return jsonify({"title": "Unauthorized"}), 401
        return jsonify({"data": {"token": "mock-jwt"}, "error": 0})

    def bearer(): return request.headers.get("Authorization") == "Bearer mock-jwt"

    @app.get("/agents")
    def agents():
        if not bearer(): return jsonify({}), 401
        items = [{"id": "000", "name": "wazuh.manager", "status": "active"},
                 {"id": "001", "name": "DESKTOP-83EVHIG", "ip": "192.168.1.20", "status": "active",
                  "os": {"name": "Microsoft Windows 11 Home Single Language"}, "lastKeepAlive": "2026-10-05T10:00:30Z"}]
        return jsonify({"data": {"affected_items": items, "total_affected_items": 2}})

    @app.get("/syscheck/<aid>")
    def syscheck(aid):
        if not bearer(): return jsonify({}), 401
        return jsonify({"data": {"affected_items": [{"file": "x"}], "total_affected_items": 42}})

    @app.get("/")
    def root():
        if not ok(IDX_USER, IDX_PASS): return jsonify({}), 401
        return jsonify({"name": "wazuh.indexer", "version": {"number": "7.10.2"}})

    @app.post("/wazuh-alerts-<path:rest>/_search")
    def search(rest):
        if not ok(IDX_USER, IDX_PASS): return jsonify({}), 401
        size = request.get_json().get("size", 10)
        return jsonify({"hits": {"total": {"value": len(HITS)}, "hits": list(reversed(HITS))[:size]}})

    @app.post("/wazuh-alerts-<path:rest>/_count")
    def count(rest):
        if not ok(IDX_USER, IDX_PASS): return jsonify({}), 401
        return jsonify({"count": len(HITS)})
    return app

logging.getLogger('werkzeug').setLevel(logging.ERROR)

class MockWazuh:
    def __init__(self):
        self.srv = make_server("127.0.0.1", 0, make_app(), threaded=True)
        self.port = self.srv.server_port
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
    def start(self): self.t.start(); return self
    def stop(self): self.srv.shutdown()
    @property
    def url(self): return f"http://127.0.0.1:{self.port}"
