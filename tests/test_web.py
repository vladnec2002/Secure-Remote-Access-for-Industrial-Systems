import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from isra.lab import LabSession
from isra.web import WebLab, WebServer


class WebTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        lab = LabSession(Path(self.temp.name) / "pki", {"plain": 0, "tls": 0})
        self.controller = WebLab(lab)
        self.server = WebServer(0, self.controller)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01})
        self.thread.start()
        self.addCleanup(self.cleanup)

    def cleanup(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()
        self.temp.cleanup()

    def http(self, path, data=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        request_headers = {"X-Lab-Token": self.server.token, "Origin": self.server.origin}
        body = raw
        if data is not None:
            body = json.dumps(data)
            request_headers["Content-Type"] = "application/json"
        request_headers.update(headers or {})
        try:
            conn.request("POST" if body is not None else "GET", path, body=body, headers=request_headers)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def wait(self):
        end = time.monotonic() + 15
        while time.monotonic() < end:
            status, _, body = self.http("/api/state")
            self.assertEqual(status, 200)
            state = json.loads(body)
            if not state["busy"]:
                self.assertIsNone(state["error"], state["error"])
                return state
            time.sleep(.02)
        self.fail("Background job did not finish")

    def action(self, **data):
        status, _, _ = self.http("/api/action", data)
        self.assertEqual(status, 202)
        return self.wait()

    def test_assets_and_private_files_are_never_served(self):
        status, headers, body = self.http("/")
        self.assertEqual(status, 200)
        self.assertIn(self.server.token.encode(), body)
        self.assertNotIn(b"__LAB_TOKEN__", body)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        for path in ("/app.js", "/style.css"):
            self.assertEqual(self.http(path)[0], 200)
        for path in ("/../certs-v2/ca/ca.key", "/certs-v2/ca/ca.key", "/audit/web.jsonl", "/web.py"):
            self.assertEqual(self.http(path)[0], 404)

    def test_host_token_origin_and_schema_are_required(self):
        self.assertEqual(self.http("/api/state", headers={"X-Lab-Token": ""})[0], 403)
        self.assertEqual(self.http("/", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.http("/", headers={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.http("/api/action", {"action": "start"}, {"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.http("/api/action", {"action": "start"}, {"X-Lab-Token": ""})[0], 403)
        for request in ([], {"action": "start", "role": "operator"}, {"action": "shell"},
                        {"action": "pump", "mode": "tls", "identity": "../ca", "enabled": True},
                        {"action": "pump", "mode": "tls", "identity": "viewer", "enabled": "true"}):
            self.assertEqual(self.http("/api/action", request)[0], 400)
        self.assertEqual(self.http("/api/action", raw="x"*17000, headers={"Content-Type": "application/json"})[0], 413)
        self.assertFalse(self.controller.snapshot()["running"])

    def test_real_tcp_tls_rbac_and_capture_via_http(self):
        state = self.action(action="start")
        self.assertTrue(state["running"])
        self.assertEqual(state["states"]["tls"]["transport"]["tls"], "TLSv1.3")
        state = self.action(action="pump", mode="tls", identity="operator", enabled=True)
        self.assertTrue(state["states"]["tls"]["response"]["state"]["pump"])
        state = self.action(action="pump", mode="tls", identity="viewer", enabled=False)
        self.assertEqual(state["result"]["response"]["code"], "authorization_denied")
        state = self.action(action="refresh", identity="operator")
        self.assertTrue(state["states"]["tls"]["response"]["state"]["pump"])
        state = self.action(action="demo")
        self.assertTrue(state["result"]["passed"])
        self.assertTrue(state["states"]["plain"]["response"]["state"]["pump"])
        self.assertFalse(state["states"]["tls"]["response"]["state"]["pump"])
        self.assertTrue(any(e["event"] == "authentication_failed" for e in state["events"]))
        self.assertFalse(self.action(action="stop")["running"])

    def test_http_remains_responsive_while_worker_is_busy(self):
        gate = threading.Event()
        entered = threading.Event()
        original = self.controller.lab.start
        def delayed():
            entered.set()
            gate.wait(4)
            return original()
        self.controller.lab.start = delayed
        try:
            self.assertEqual(self.http("/api/action", {"action": "start"})[0], 202)
            self.assertTrue(entered.wait(2))
            self.assertTrue(json.loads(self.http("/api/state")[2])["busy"])
            self.assertEqual(self.http("/api/action", {"action": "start"})[0], 409)
        finally:
            gate.set()
        self.assertTrue(self.wait()["running"])

    def test_failed_start_reports_error_and_allows_retry(self):
        self.controller.lab.cert_dir.mkdir()
        self.assertEqual(self.http("/api/action", {"action": "start"})[0], 202)
        end = time.monotonic() + 8
        while self.controller.snapshot()["busy"] and time.monotonic() < end:
            time.sleep(.02)
        snapshot = self.controller.snapshot()
        self.assertIn("FileNotFoundError", snapshot["error"])
        self.assertFalse(snapshot["running"])
        self.assertEqual(self.http("/api/action", {"action": "start"})[0], 202)
