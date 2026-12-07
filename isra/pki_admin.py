"""Offline lab CA operations. The gateway imports only read-only PKI code."""
import argparse
from contextlib import contextmanager
from datetime import timedelta
import json
import os
from pathlib import Path
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .certificates import _certificate, _key, _name, _write_identity
from .pki_layout import DEFAULT_PKI, ROLES, current, name, read_cert, read_crl, registry, utc_now

PEM = serialization.Encoding.PEM


def atomic_write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        stream.write(data)
    try:
        for attempt in range(6):
            try:
                os.replace(temp, path)
                break
            except PermissionError:
                if os.name != "nt" or attempt == 5:
                    raise
                # A reader may hold the previous file briefly without delete sharing.
                time.sleep(0.02)
    finally:
        temp.unlink(missing_ok=True)


@contextmanager
def _locked(root):
    lock = root / "ca" / ".admin.lock"
    with lock.open("x"):
        pass
    try:
        yield
    finally:
        lock.unlink()


def _private_key(algorithm):
    if algorithm not in {"ecdsa", "rsa"}:
        raise ValueError("Use ecdsa or rsa")
    return ec.generate_private_key(ec.SECP256R1()) if algorithm == "ecdsa" else _key()


def _authority(root):
    cert = read_cert(root / "ca" / "ca.crt")
    key = serialization.load_pem_private_key((root / "ca" / "ca.key").read_bytes(), password=None)
    if key.public_key() != cert.public_key():
        raise ValueError("CA key does not match CA certificate")
    if cert.not_valid_after_utc <= utc_now() + timedelta(days=30):
        raise ValueError("CA requires rotation before issuing new certificates or CRLs")
    return cert, key


def _publish_crl(root, ca, key, revoked, number):
    now = utc_now()
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
               .last_update(now - timedelta(minutes=1)).next_update(now + timedelta(days=30))
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
               .add_extension(x509.CRLNumber(number), False))
    for entry in revoked:
        builder = builder.add_revoked_certificate(entry)
    atomic_write(root / "gateway" / "clients.crl", builder.sign(key, hashes.SHA256()).public_bytes(PEM))


def _issue(root, ca, ca_key, identity, role, algorithm, *, expired=False, enroll=True):
    name(identity)
    server = identity == "server"
    if not server and role not in ROLES:
        raise ValueError("Specify operator or viewer")
    base = root / "gateway" / "identity" if server else root / "clients" / identity
    key = _private_key(algorithm)
    cert = _certificate(identity, key, ca.subject, ca_key, server=server, expired=expired)
    serial = format(cert.serial_number, "x")
    version = base / serial
    version.mkdir(parents=True, mode=0o700)
    _write_identity(version, "identity", key, cert)
    if not server:
        atomic_write(base / "ca.crt", ca.public_bytes(PEM))
        if enroll:
            roles = root / "gateway" / "roles.json"
            entries = registry(roles.read_bytes())
            entries[cert.fingerprint(hashes.SHA256()).hex()] = {"identity": identity, "role": role}
            atomic_write(roles, json.dumps(entries, indent=2).encode("utf-8"))
    atomic_write(base / "current", (serial + "\n").encode("ascii"))
    return serial


def initialize(output=DEFAULT_PKI, *, algorithm="ecdsa"):
    root = Path(output)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    for folder in ("ca", "gateway", "clients"):
        (root / folder).mkdir(mode=0o700)
    key = _private_key(algorithm)
    subject = _name("ISRA Lab CA v2")
    ca = _certificate("ISRA Lab CA v2", key, subject, key, ca=True, days=3650)
    _write_identity(root / "ca", "ca", key, ca)
    (root / "gateway" / "ca.crt").write_bytes(ca.public_bytes(PEM))
    (root / "gateway" / "roles.json").write_text("{}", encoding="utf-8")
    _publish_crl(root, ca, key, [], 1)
    for identity, role in (("server", None), ("operator", "operator"), ("viewer", "viewer"),
                           ("demo-viewer", "viewer")):
        _issue(root, ca, key, identity, role, algorithm)
    return root


def issue(root, identity, role=None, *, algorithm="ecdsa", renew=False):
    root = Path(root)
    name(identity)
    base = root / "gateway" / "identity" if identity == "server" else root / "clients" / identity
    with _locked(root):
        exists = (base / "current").exists()
        if exists != renew:
            raise ValueError("Use renew for an existing identity and issue for a new identity")
        if renew and identity != "server":
            old = read_cert(current(base) / "identity.crt")
            entries = registry((root / "gateway" / "roles.json").read_bytes())
            previous = entries[old.fingerprint(hashes.SHA256()).hex()]["role"]
            if role is not None and role != previous:
                raise ValueError("Renewal cannot change role; issue a separate identity")
            role = previous
        return _issue(root, *_authority(root), identity, role, algorithm)


def publish(root, identity=None, serial=None):
    root = Path(root)
    with _locked(root):
        ca, key = _authority(root)
        crl = read_crl((root / "gateway" / "clients.crl").read_bytes(), ca)
        revoked = list(crl)
        if identity is not None:
            if name(identity) == "server":
                raise ValueError("This CRL is for client certificates")
            base = root / "clients" / identity
            if serial is not None:
                from .pki_layout import current_serial
                version = base / current_serial(serial.encode("ascii"))
            else:
                version = current(base)
            cert = read_cert(version / "identity.crt")
            cert.verify_directly_issued_by(ca)
            serial = format(cert.serial_number, "x")
            if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is None:
                revoked.append(x509.RevokedCertificateBuilder().serial_number(cert.serial_number)
                               .revocation_date(utc_now()).build())
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        _publish_crl(root, ca, key, revoked, number + 1)
    return serial


def main():
    parser = argparse.ArgumentParser(description="Offline CA administration for the local ISRA lab")
    parser.add_argument("--root", default=DEFAULT_PKI)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("init", "issue", "renew"):
        command = sub.add_parser(action)
        command.add_argument("--algorithm", choices=("ecdsa", "rsa"), default="ecdsa")
        if action != "init":
            command.add_argument("identity")
            command.add_argument("--role", choices=sorted(ROLES))
    revoke = sub.add_parser("revoke")
    revoke.add_argument("identity")
    revoke.add_argument("--serial")
    sub.add_parser("refresh-crl")
    args = parser.parse_args()
    try:
        if args.action == "init":
            result = str(initialize(args.root, algorithm=args.algorithm))
        elif args.action in {"issue", "renew"}:
            result = issue(args.root, args.identity, args.role, algorithm=args.algorithm, renew=args.action == "renew")
        else:
            result = publish(args.root, getattr(args, "identity", None), getattr(args, "serial", None))
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"{type(exc).__name__}: {exc}\n")
    print(json.dumps({"action": args.action, "result": result}))


if __name__ == "__main__":
    main()
