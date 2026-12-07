"""TLS 1.3 only, private lab CA, mandatory peer verification."""
from pathlib import Path
from hashlib import sha256
import ssl
import tempfile
import threading
from types import MappingProxyType

from cryptography import x509

from .pki_layout import DEFAULT_PKI, current, current_serial, name, read_crl, registry, utc_now


def _tls13(context):
    if not ssl.HAS_TLSv1_3:
        raise RuntimeError("Python/OpenSSL must support TLS 1.3")
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    return context


class GatewayPolicy:
    """Rebuild an immutable TLS/roles snapshot when published material changes."""
    def __init__(self, directory):
        self.root = Path(directory) / "gateway"
        self._lock = threading.Lock()
        self._version = None
        self._number = 0
        self.snapshot()

    def snapshot(self):
        with self._lock:
            ca_pem = (self.root / "ca.crt").read_bytes()
            crl_pem = (self.root / "clients.crl").read_bytes()
            roles = (self.root / "roles.json").read_bytes()
            pointer = (self.root / "identity" / "current").read_bytes()
            version = tuple(sha256(data).digest() for data in (ca_pem, crl_pem, roles, pointer))
            if version != self._version:
                ca = x509.load_pem_x509_certificate(ca_pem)
                crl = read_crl(crl_pem, ca)
                number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
                if number < self._number or (number == self._number and self._version and
                                              version[1] != self._version[1]):
                    raise ValueError("CRL rollback or number reuse")
                entries = MappingProxyType({fingerprint: (entry["identity"], entry["role"])
                                            for fingerprint, entry in registry(roles).items()})
                context = _tls13(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
                context.verify_mode = ssl.CERT_REQUIRED
                context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
                # A resumed session may bypass a new certificate check. Force full handshakes.
                context.num_tickets = 0
                context.options |= ssl.OP_NO_TICKET
                location = self.root / "identity" / current_serial(pointer)
                context.load_cert_chain(str(location / "identity.crt"), str(location / "identity.key"))
                # Load exactly the verified bytes, even if an administrator publishes concurrently.
                with tempfile.TemporaryDirectory(prefix="isra-trust-") as temporary:
                    bundle = Path(temporary) / "trust.pem"
                    bundle.write_bytes(ca_pem + b"\n" + crl_pem)
                    context.load_verify_locations(cafile=str(bundle))
                self._cached = (context, entries)
                self._interval = (crl.last_update_utc, crl.next_update_utc)
                self._version, self._number = version, number
            if not self._interval[0] <= utc_now() < self._interval[1]:
                raise ValueError("CRL is not current")
            return self._cached


def server_context(cert_dir=DEFAULT_PKI, *, allow_legacy=False):
    root = Path(cert_dir)
    if (root / "gateway").is_dir() or not allow_legacy:
        return GatewayPolicy(root)
    context = _tls13(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    context.load_verify_locations(cafile=str(root / "ca.crt"))
    context.load_cert_chain(str(root / "server.crt"), str(root / "server.key"))
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def client_context(cert_dir=DEFAULT_PKI, *, identity="operator"):
    root = Path(cert_dir)
    context = _tls13(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    if (root / "gateway").is_dir() or (root / "clients").is_dir():
        if identity is None:
            trust = root / "gateway" / "ca.crt"
        else:
            base = root / "clients" / name(identity)
            trust = base / "ca.crt"
            location = current(base)
            context.load_cert_chain(str(location / "identity.crt"), str(location / "identity.key"))
        context.load_verify_locations(cafile=str(trust))
        return context
    context.load_verify_locations(cafile=str(root / "ca.crt"))
    # PROTOCOL_TLS_CLIENT keeps CERT_REQUIRED and hostname checking enabled.
    if identity is not None:
        identity = "client" if identity == "operator" else name(identity)
        context.load_cert_chain(str(root / f"{identity}.crt"), str(root / f"{identity}.key"))
    return context
