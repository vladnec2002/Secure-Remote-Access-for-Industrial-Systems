"""Loopback-only browser UI. TCP/mTLS commands use the existing LabSession."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import threading
import webbrowser

from .lab import LabSession, ROOT, run_tests
from .pki_layout import name

ASSETS = Path(__file__).with_name("web_assets")
MAX_BODY = 16384


class BusyError(RuntimeError):
    pass


def validate_action(data):
    if not isinstance(data, dict):
        raise ValueError("Cerere invalidă.")
    action = data.get("action")
    fields = {
        "start": set(), "stop": set(), "refresh": {"identity"},
        "pump": {"mode", "identity", "enabled"}, "inject": {"mode"},
        "demo": set(), "rbac": set(), "revocation": set(), "professor": set(),
        "renew": {"identity"}, "crl": set(), "tests": set(),
        "probe": {"mode", "identity", "text", "oversized"},
    }
    if not isinstance(action, str) or action not in fields or set(data) != fields[action] | {"action"}:
        raise ValueError("Acțiune necunoscută sau câmpuri invalide.")
    if "identity" in data:
        name(data["identity"])
        if data["identity"] == "server":
            raise ValueError("Selectează o identitate client.")
    if "mode" in data and data["mode"] not in ("plain", "tls"):
        raise ValueError("Canal invalid.")
    for key in ("enabled", "oversized"):
        if key in data and type(data[key]) is not bool:
            raise ValueError("Opțiune invalidă.")
    if action == "probe" and (not isinstance(data["text"], str) or len(data["text"].encode("utf-8")) > 4096):
        raise ValueError("Mesajul JSON depășește 4096 octeți.")
    return action


class WebLab:
    """Serialize lab operations; HTTP state reads never wait for network I/O."""
    def __init__(self, lab=None):
        self.lab = lab if lab is not None else LabSession(audit_file=ROOT / "audit/web.jsonl")
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="web-lab")
        self.lock = threading.Lock()
        self.closed = False
        self.data = {"busy": False, "action": None, "running": False, "revision": 0,
                     "states": {}, "certificates": {}, "identities": ["operator", "viewer", "demo-viewer"],
                     "result": None, "error": None, "updated": None}

    def snapshot(self):
        with self.lock:
            state = json.loads(json.dumps(self.data))
        state["events"] = self.lab.audit.since()[-150:]
        return state

    def submit(self, data):
        action = validate_action(data)
        with self.lock:
            if self.closed or self.data["busy"]:
                raise BusyError("O operație este în curs. Așteaptă finalizarea ei.")
            if action not in {"start", "renew", "crl", "tests"} and not self.data["running"]:
                raise ValueError("Pornește mai întâi laboratorul.")
            self.data.update(busy=True, action=action, error=None)
        self.executor.submit(self._work, action, data)

    def _read(self, identity):
        states = {}
        for mode in ("plain", "tls"):
            try:
                states[mode] = self.lab.status(mode, identity)
            except (OSError, ValueError, RuntimeError) as exc:
                states[mode] = {"response": {"ok": False, "error": str(exc)}}
        return states

    def _certificates(self, identity):
        result = {}
        for selected in (identity, "server"):
            try:
                info = self.lab.certificate(selected)
                info.pop("certificate", None)  # Do not expose local filesystem paths.
                result[selected] = info
            except (OSError, ValueError) as exc:
                result[selected] = {"status": "unavailable", "error": str(exc)}
        return result

    def _work(self, action, data):
        identity = data.get("identity", "operator")
        result = None
        error = None
        states = None
        try:
            if action == "start":
                result = self.lab.start()
                states = self._read(identity)
            elif action == "stop":
                self.lab.stop()
                result, states = {"stopped": True}, {}
            elif action == "refresh":
                result = states = self._read(identity)
            elif action == "pump":
                result = self.lab.pump(data["mode"], data["enabled"], identity)
                states = {**self.snapshot()["states"], data["mode"]: result}
            elif action == "inject":
                result = self.lab.inject(data["mode"])
                states = self._read(identity)
            elif action == "demo":
                result = self.lab.demonstrate()
                states = result["final"]
            elif action == "probe":
                result = self.lab.probe(data["mode"], data["text"], data["oversized"], identity=identity)
                states = self._read(identity)
            elif action in {"rbac", "revocation", "professor"}:
                result = {"rbac": self.lab.demonstrate_rbac, "revocation": self.lab.demonstrate_revocation,
                          "professor": self.lab.demonstrate_security}[action]()
                states = self._read(identity)
            elif action == "renew":
                result = {"identity": identity, "serial": self.lab.renew(identity)}
            elif action == "crl":
                result = self.lab.refresh_crl()
            elif action == "tests":
                result = run_tests()
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        try:
            identities = self.lab.identities()
        except OSError:
            identities = ["operator", "viewer", "demo-viewer"]
        certificates = self._certificates(identity)
        with self.lock:
            self.data.update(busy=False, running=bool(self.lab.servers), result=result, error=error,
                             action=action, identities=identities, certificates=certificates,
                             revision=self.data["revision"] + 1,
                             updated=datetime.now(timezone.utc).isoformat())
            if states is not None:
                self.data["states"] = states

    def close(self):
        with self.lock:
            self.closed = True
        self.executor.shutdown(wait=True)
        self.lab.stop()


class WebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = not hasattr(socket, "SO_EXCLUSIVEADDRUSE")

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __init__(self, port=8765, controller=None):
        self.controller = controller if controller is not None else WebLab()
        self.token = secrets.token_urlsafe(32)
        try:
            super().__init__(("127.0.0.1", port), Handler)
        except Exception:
            self.controller.close()
            raise
        self.origin = f"http://127.0.0.1:{self.server_port}"
        self._closed = False

    def server_close(self):
        super().server_close()
        if hasattr(self, "_closed") and not self._closed:
            self._closed = True
            self.controller.close()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *args):
        pass

    def _send(self, status, body, content_type="application/json; charset=utf-8"):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(body)
        except (OSError, TimeoutError):
            pass

    def _allowed(self, api=False):
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
            self._send(403, {"error": "Adresă locală invalidă."})
            return False
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            self._send(403, {"error": "Acces extern refuzat."})
            return False
        if api and not secrets.compare_digest(self.headers.get("X-Lab-Token", ""), self.server.token):
            self._send(403, {"error": "Sesiune invalidă. Reîncarcă pagina."})
            return False
        return True

    def do_GET(self):
        if not self._allowed(self.path.startswith("/api/")):
            return
        if self.path == "/api/state":
            self._send(200, self.server.controller.snapshot())
            return
        files = {"/": ("index.html", "text/html; charset=utf-8"),
                 "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                 "/style.css": ("style.css", "text/css; charset=utf-8")}
        if self.path not in files:
            self._send(404, {"error": "Pagina nu există."})
            return
        filename, mime = files[self.path]
        body = (ASSETS / filename).read_bytes()
        if filename == "index.html":
            body = body.replace(b"__LAB_TOKEN__", self.server.token.encode("ascii"))
        self._send(200, body, mime)

    def do_POST(self):
        if not self._allowed(api=True):
            return
        if self.headers.get("Origin") != self.server.origin:
            self._send(403, {"error": "Origine invalidă."})
            return
        if self.path != "/api/action":
            self._send(404, {"error": "Acțiune indisponibilă."})
            return
        try:
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                raise ValueError("Se acceptă numai JSON.")
            if self.headers.get("Transfer-Encoding"):
                raise ValueError("Format de transfer invalid.")
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= MAX_BODY:
                self._send(413, {"error": "Cerere prea mare sau goală."})
                return
            payload = self.rfile.read(size)
            if len(payload) != size:
                raise ValueError("Cerere incompletă.")
            self.server.controller.submit(json.loads(payload.decode("utf-8")))
        except BusyError as exc:
            self._send(409, {"error": str(exc)})
        except (ValueError, UnicodeError) as exc:
            self._send(400, {"error": str(exc)})
        except (OSError, TimeoutError):
            self._send(408, {"error": "Citirea cererii a expirat."})
        else:
            self._send(202, {"accepted": True})


def main():
    parser = argparse.ArgumentParser(description="SSI — local web interface")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    with WebServer(args.port) as server:
        print(f"SSI Web: {server.origin}", flush=True)
        print("Ctrl+C opreste aplicatia si gateway-urile. Inchiderea tabului nu le opreste.", flush=True)
        if not args.no_browser:
            webbrowser.open(server.origin)
        try:
            server.serve_forever(poll_interval=0.1)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
