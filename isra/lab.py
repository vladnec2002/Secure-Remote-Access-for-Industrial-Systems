"""UI-independent laboratory lifecycle; all control uses real local sockets."""
from pathlib import Path
from datetime import datetime, timezone
import json
import socket
import struct
import subprocess
import sys
import threading
import time

from .audit import Audit
from .pki_layout import DEFAULT_PKI, certificate_status, name
from .protocol import MAX_MESSAGE_BYTES, ProtocolError, receive, send
from .security import client_context, server_context
from .server import Gateway

ROOT = Path(__file__).resolve().parent.parent
PORTS = {"plain": 5000, "tls": 5443}


class LabSession:
    def __init__(self, cert_dir=None, ports=None, *, allow_legacy=False, audit_file=None):
        self.cert_dir = Path(cert_dir).resolve() if cert_dir is not None else ROOT / DEFAULT_PKI
        self.ports = dict(PORTS if ports is None else ports)
        self.servers = {}
        self.allow_legacy = allow_legacy
        self.audit = Audit(audit_file if audit_file else ROOT / "audit/web.jsonl" if cert_dir is None else None)

    def admin(self, action, *args):
        result = subprocess.run([sys.executable, "-m", "isra.pki_admin", "--root", str(self.cert_dir),
                                 action, *args], cwd=ROOT, capture_output=True, text=True, timeout=30,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or "Operația CA a eșuat")
        return json.loads(result.stdout)["result"]

    def prepare_certificates(self):
        if not self.cert_dir.exists():
            if self.allow_legacy:
                from .certificates import generate_pki
                generate_pki(self.cert_dir)
            else:
                self.admin("init")
        # Validate keys, trust store and certificate loading before starting either listener.
        server = server_context(self.cert_dir, allow_legacy=self.allow_legacy)
        client_context(self.cert_dir)
        return server

    def start(self):
        if self.servers:
            return self.describe()
        server_tls = self.prepare_certificates()
        try:
            for mode in PORTS:
                gateway = Gateway(self.ports[mode], server_tls if mode == "tls" else None, audit=self.audit)
                thread = threading.Thread(target=gateway.serve_forever,
                                          kwargs={"poll_interval": 0.05}, daemon=True)
                thread.start()
                self.servers[mode] = (gateway, thread)
        except Exception:
            self.stop()
            raise
        return self.describe()

    def describe(self):
        return {mode: {"port": server.server_address[1], "running": True}
                for mode, (server, _) in self.servers.items()}

    def stop(self):
        for server, thread in self.servers.values():
            server.shutdown()
            thread.join()
            server.server_close()
        self.servers.clear()

    def _endpoint(self, mode):
        if mode not in self.servers:
            raise RuntimeError("Pornește laboratorul înainte de a trimite comenzi.")
        return self.servers[mode][0].server_address[1]

    def exchange(self, mode, message=None, *, raw_frame=None, identity="operator"):
        port = self._endpoint(mode)
        start = time.monotonic()
        timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        cursor = self.audit.cursor()
        if self.allow_legacy and not (self.cert_dir / "gateway").is_dir() and identity == "operator":
            identity = "client"
        context = client_context(self.cert_dir, identity=identity) if mode == "tls" else None
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        peer_port = raw.getsockname()[1]
        try:
            conn = context.wrap_socket(raw, server_hostname="localhost") if context else raw
            with conn:
                transport = {"mode": mode, "port": port, "tls": conn.version() if mode == "tls" else None,
                             "cipher": conn.cipher()[0] if mode == "tls" else None}
                if raw_frame is None:
                    send(conn, message)
                else:
                    conn.sendall(raw_frame)
                response = receive(conn)
        except (OSError, ProtocolError):
            if mode != "tls":
                raise
            # OpenSSL may close before the worker publishes the verification reason.
            failure = self.audit.wait_for_auth_failure(cursor, peer_port)
            if failure is not None:
                return {"response": {"ok": False, "code": "authentication_failed", "error": failure["reason"]},
                            "audit_sequence": failure["sequence"], "authentication_event": failure,
                            "connection": {"peer_port": peer_port, "gateway_port": port, "timestamp_utc": timestamp}}
            raise
        finally:
            raw.close()
        return {"response": response, "transport": transport,
                "connection": {"peer_port": peer_port, "gateway_port": port, "timestamp_utc": timestamp},
                "latency_ms": round((time.monotonic() - start) * 1000, 2)}

    def status(self, mode, identity="operator"):
        return self.exchange(mode, {"command": "get_status"}, identity=identity)

    def pump(self, mode, enabled, identity="operator"):
        return self.exchange(mode, {"command": "set_pump", "value": enabled}, identity=identity)

    def identities(self):
        return sorted(path.name for path in (self.cert_dir / "clients").iterdir()
                      if path.is_dir() and (path / "current").is_file())

    def certificate(self, identity):
        return certificate_status(self.cert_dir, name(identity))

    def refresh_crl(self):
        self.admin("refresh-crl")
        self.audit.record("crl_published", transport="admin", execution="succeeded", reason="scheduled_refresh")
        return {"crl": "published"}

    def revoke(self, identity):
        serial = self.admin("revoke", identity)
        self.audit.record("crl_published", transport="admin", identity=identity, execution="succeeded",
                          reason="client_certificate_revocation")
        return serial

    def renew(self, identity):
        serial = self.admin("renew", identity)
        self.audit.record("certificate_renewed", transport="admin", identity=identity, execution="succeeded")
        return serial

    def demonstrate_rbac(self):
        before = self.status("tls", "viewer")
        state = before["response"]["state"]["pump"]
        denied = self.pump("tls", not state, "viewer")
        after = self.status("tls", "viewer")
        if denied["response"].get("code") != "authorization_denied" or after["response"]["state"]["pump"] != state:
            raise RuntimeError("RBAC demonstration failed")
        return {"viewer_reads": before, "viewer_control": denied, "state_unchanged": True}

    def demonstrate_revocation(self):
        identity = "demo-viewer"
        if self.certificate(identity)["status"] != "valid":
            self.renew(identity)
        before = self.status("tls", identity)
        if not before["response"].get("ok"):
            raise RuntimeError("Demo certificate could not authenticate before revocation")
        serial = self.revoke(identity)
        rejected = self.status("tls", identity)
        if rejected["response"].get("error") != "certificate_revoked":
            raise RuntimeError("No gateway verification evidence of revocation")
        return {"identity": identity, "serial": serial, "before": before, "after": rejected,
                "certificate": self.certificate(identity)}

    def demonstrate_security(self):
        operator = self.pump("tls", False)
        if not operator["response"].get("ok"):
            raise RuntimeError("Operator control failed")
        rbac = self.demonstrate_rbac()
        unauthenticated = self.exchange("tls", {"command": "get_status"}, identity=None)
        if unauthenticated["response"].get("error") != "PEER_DID_NOT_RETURN_A_CERTIFICATE":
            raise RuntimeError("No gateway verification evidence of missing client certificate")
        revoked = self.demonstrate_revocation()
        after = self.pump("tls", True)
        if after["response"].get("state", {}).get("pump") is not True:
            raise RuntimeError("Operator control after revocation failed")
        return {"operator": operator, "rbac": rbac, "no_certificate": unauthenticated,
                "revocation": revoked, "operator_after": after}

    def inject(self, mode):
        result = self.exchange(mode, {"command": "set_pump", "value": True}, identity=None)
        code = result["response"].get("code")
        outcome = ("tls_rejected" if code == "authentication_failed"
                   else "accepted" if result["response"].get("ok") else "application_rejected")
        return {"outcome": outcome, **result}

    def probe(self, mode, text=None, oversized=False, *, identity="operator"):
        if oversized:
            frame = struct.pack("!I", MAX_MESSAGE_BYTES + 1)
        else:
            payload = text.encode("utf-8")
            if not 1 <= len(payload) <= MAX_MESSAGE_BYTES:
                raise ValueError("Mesajul trebuie să aibă 1–4096 octeți UTF-8.")
            frame = struct.pack("!I", len(payload)) + payload
        return self.exchange(mode, raw_frame=frame, identity=identity)

    def demonstrate(self):
        # Local import keeps the scenario independent of the web server and gateway lifecycle.
        from .capture_scenario import run
        return run(self)


def run_tests():
    result = subprocess.run([sys.executable, "-m", "unittest", "discover", "-v"],
                            cwd=ROOT, capture_output=True, text=True, timeout=120,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return {"passed": result.returncode == 0, "output": result.stdout + result.stderr}
