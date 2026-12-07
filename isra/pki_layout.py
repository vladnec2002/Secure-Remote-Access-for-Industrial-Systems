"""Read-only deployment layout shared by gateway, client and CA tools."""
from datetime import datetime, timezone
import json
from pathlib import Path
import re

from cryptography import x509

DEFAULT_PKI = "certs-v2"
ROLES = {"operator", "viewer"}


def utc_now():
    return datetime.now(timezone.utc)


def name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", value):
        raise ValueError("Identity must match [a-z][a-z0-9-]{0,47}")
    return value


def current_serial(pointer):
    serial = pointer.decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{1,40}", serial):
        raise ValueError("Invalid certificate version pointer")
    return serial


def current(directory):
    return directory / current_serial((directory / "current").read_bytes())


def read_cert(path):
    return x509.load_pem_x509_certificate(path.read_bytes())


def read_crl(data, ca):
    crl = x509.load_pem_x509_crl(data)
    if crl.issuer != ca.subject or not crl.is_signature_valid(ca.public_key()):
        raise ValueError("Invalid CRL issuer or signature")
    if crl.next_update_utc is None or crl.last_update_utc >= crl.next_update_utc:
        raise ValueError("Invalid CRL validity interval")
    return crl


def registry(data):
    entries = json.loads(data)
    if not isinstance(entries, dict):
        raise ValueError("Invalid role registry")
    for fingerprint, entry in entries.items():
        if (not re.fullmatch(r"[0-9a-f]{64}", fingerprint) or not isinstance(entry, dict)
                or set(entry) != {"identity", "role"} or not isinstance(entry["role"], str)
                or entry["role"] not in ROLES):
            raise ValueError("Invalid role registry entry")
        name(entry["identity"])
    return entries


def certificate_status(root, identity):
    root = Path(root)
    server = identity == "server"
    base = root / "gateway" / "identity" if server else root / "clients" / name(identity)
    version = current(base)
    cert = read_cert(version / "identity.crt")
    crl = read_crl((root / "gateway" / "clients.crl").read_bytes(),
                   read_cert(root / "gateway" / "ca.crt"))
    now = utc_now()
    expires = cert.not_valid_after_utc
    status = ("revoked" if not server and crl.get_revoked_certificate_by_serial_number(cert.serial_number)
              is not None else "expired" if expires <= now else
              "not_yet_valid" if cert.not_valid_before_utc > now else "valid")
    return {"identity": identity, "status": status, "expires": expires.isoformat(),
            "days_left": (expires - now).days, "serial": format(cert.serial_number, "x"),
            "certificate": str(version / "identity.crt"), "crl_expires": crl.next_update_utc.isoformat(),
            "crl_current": crl.last_update_utc <= now < crl.next_update_utc}
