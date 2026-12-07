"""Local gateway with bounded worker count and an independent process clock."""
import argparse
import logging
import socket
import socketserver
import threading
import time
from hashlib import sha256

from cryptography import x509

from .audit import Audit
from .pki_layout import DEFAULT_PKI
from .process import ProcessSimulator
from .protocol import ProtocolError, receive, send, validate_command
from .security import GatewayPolicy

LOG = logging.getLogger("isra.gateway")
HOST = "127.0.0.1"
TIMEOUT = 5.0


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        conn.settimeout(TIMEOUT)
        mode = "tls" if self.server.tls_context is not None else "plain"
        def event(kind, **details):
            return self.server.audit.record(kind, transport=mode, peer=self.client_address[1], **details)

        identity = role = fingerprint = None
        try:
            if mode == "tls":
                policy = self.server.tls_context
                try:
                    context, roles = policy.snapshot() if isinstance(policy, GatewayPolicy) else (policy, None)
                except (OSError, ValueError, x509.ExtensionNotFound):
                    event("authentication_failed", reason="trust_configuration_unavailable")
                    LOG.warning("TLS handshake rejected: trust configuration unavailable")
                    return
                try:
                    conn = context.wrap_socket(conn, server_side=True)
                except OSError as exc:
                    reason = getattr(exc, "reason", None) or type(exc).__name__
                    verify_code = getattr(exc, "verify_code", None)
                    category = {23: "certificate_revoked", 10: "certificate_expired", 9: "certificate_not_yet_valid",
                                18: "unknown_ca", 19: "unknown_ca", 20: "unknown_ca", 21: "unknown_ca"}
                    event("authentication_failed", reason=category.get(verify_code, reason), verify_code=verify_code)
                    LOG.warning("TLS handshake rejected: %s", reason)
                    return
                fingerprint = sha256(conn.getpeercert(binary_form=True)).hexdigest()
                if roles is not None:
                    identity, role = roles.get(fingerprint, (None, None))
                else:
                    identity, role = "legacy-client", "legacy"
                event("authentication_succeeded", identity=identity, role=role, fingerprint=fingerprint)
                LOG.info("Authenticated TLS peer; version=%s", conn.version())
            command = None
            message = None
            try:
                message = receive(conn, TIMEOUT)
                command, _ = validate_command(message)
            except ProtocolError as exc:
                requested = message.get("command") if message is not None else None
                requested = requested if requested in ("get_status", "set_pump") else None
                event("command", identity=identity, role=role, fingerprint=fingerprint, command=requested,
                      authorization="not_evaluated", execution="not_executed", reason="invalid_message")
                send(conn, {"ok": False, "error": str(exc), "code": "invalid_request"})
                return
            allowed = mode == "plain" or role in {"legacy", "operator"} or (role == "viewer" and command == "get_status")
            authz = "not_applicable" if mode == "plain" or role == "legacy" else "allowed" if allowed else "denied"
            if not allowed:
                event("command", identity=identity, role=role, command=command, fingerprint=fingerprint,
                      authorization=authz, execution="not_executed", reason="insufficient_permission")
                response = {"ok": False, "code": "authorization_denied", "error": "Insufficient permission"}
                if identity is not None:
                    response["principal"] = {"identity": identity, "role": role}
                send(conn, response)
                return
            if command == "set_pump":
                # A failed audit write must not silently precede a change of process state.
                event("command_authorized", identity=identity, role=role, command=command, fingerprint=fingerprint,
                      authorization=authz, execution="pending")
            try:
                state = self.server.process.execute(message)
            except Exception:
                event("command", identity=identity, role=role, command=command, fingerprint=fingerprint,
                      authorization=authz, execution="failed", reason="process_error")
                send(conn, {"ok": False, "code": "execution_failed", "error": "Process execution failed"})
                LOG.exception("Process execution failed")
                return
            event("command", identity=identity, role=role, command=command, fingerprint=fingerprint,
                  authorization=authz, execution="succeeded")
            response = {"ok": True, "state": state}
            if identity is not None and role != "legacy":
                response["principal"] = {"identity": identity, "role": role}
            send(conn, response)
        except TimeoutError:
            event("transport_interrupted", identity=identity, role=role, fingerprint=fingerprint, reason="timeout")
        except OSError as exc:
            LOG.info("Connection rejected or interrupted: %s", type(exc).__name__)
        finally:
            conn.close()


class Gateway(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = not hasattr(socket, "SO_EXCLUSIVEADDRUSE")
    daemon_threads = False
    block_on_close = True
    request_queue_size = 16

    def server_bind(self):
        # Windows SO_REUSEADDR can allow a second process to bind the same port.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __init__(self, port=5000, tls_context=None, process=None, audit=None):
        self.tls_context = tls_context
        self.audit = audit if audit is not None else Audit()
        self.process = process if process is not None else ProcessSimulator()
        self._slots = threading.BoundedSemaphore(16)
        self._stop_clock = threading.Event()
        self._clock_thread = None
        super().__init__((HOST, port), Handler)
        self._clock_thread = threading.Thread(target=self._clock, name="process-clock", daemon=True)
        self._clock_thread.start()

    def _clock(self):
        previous = time.monotonic()
        while not self._stop_clock.wait(0.1):
            now = time.monotonic()
            self.process.tick(now - previous)
            previous = now

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def server_close(self):
        self._stop_clock.set()
        if self._clock_thread is not None:
            self._clock_thread.join()
        super().server_close()


def main():
    parser = argparse.ArgumentParser(description="Industrial gateway — local simulator only")
    parser.add_argument("--mode", choices=("plain", "tls"), required=True)
    parser.add_argument("--cert-dir", default=DEFAULT_PKI)
    parser.add_argument("--legacy-pki", action="store_true", help="Explicitly allow old PKI without RBAC or CRL")
    parser.add_argument("--audit-file", default=None)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    context = None
    port = 5000
    if args.mode == "tls":
        from .security import server_context
        context, port = server_context(args.cert_dir, allow_legacy=args.legacy_pki), 5443
    with Gateway(port, context, audit=Audit(args.audit_file or f"audit/gateway-{args.mode}.jsonl")) as server:
        LOG.info("Gateway %s at %s:%d — SIMULATOR ONLY", args.mode, HOST, port)
        try:
            server.serve_forever(poll_interval=0.1)
        except KeyboardInterrupt:
            LOG.info("Gateway stopped")


if __name__ == "__main__":
    main()
