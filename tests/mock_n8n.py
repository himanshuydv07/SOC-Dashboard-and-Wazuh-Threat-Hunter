"""Stand-in for the n8n webhook (records what our SOAR layer sends)."""
import logging, threading
from flask import Flask, jsonify, request
from werkzeug.serving import make_server

logging.getLogger('werkzeug').setLevel(logging.ERROR)

class MockN8n:
    def __init__(self, fail=False):
        self.received, self.fail = [], fail
        app = Flask("mock_n8n")
        @app.post("/webhook/wazuh-alerts")
        def hook():
            if self.fail: return jsonify({"message": "boom"}), 500
            self.received.append({"json": request.get_json(), "secret": request.headers.get("X-SOAR-Secret")})
            return jsonify({"status": "sent"})
        self.srv = make_server("127.0.0.1", 0, app, threaded=True)
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
    def start(self): self.t.start(); return self
    def stop(self): self.srv.shutdown()
    @property
    def url(self): return f"http://127.0.0.1:{self.srv.server_port}/webhook/wazuh-alerts"
