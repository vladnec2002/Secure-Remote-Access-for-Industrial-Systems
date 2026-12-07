"""Generate disposable lab PKI. Never reuse these identities in real systems."""
import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(name, key, issuer, issuer_key, *, ca=False, server=False, expired=False, days=30):
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(_name(name)).issuer_name(issuer)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=2 if expired else 1))
               .not_valid_after(now - timedelta(days=1) if expired else now + timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                   key_encipherment=not ca and isinstance(key, rsa.RSAPrivateKey), data_encipherment=False, key_agreement=False,
                   key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False), critical=True))
    if not ca:
        purpose = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        builder = builder.add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
    if server:
        builder = builder.add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _write_identity(root, name, key, cert):
    # O_EXCL avoids overwriting; restrictive permissions apply from creation on POSIX.
    descriptor = os.open(root / f"{name}.key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    (root / f"{name}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def generate_pki(output="certs", *, test_fixtures=False):
    root = Path(output)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    ca_key = _key()
    ca_name = _name("ISRA Lab CA")
    _write_identity(root, "ca", ca_key, _certificate("ISRA Lab CA", ca_key, ca_name, ca_key, ca=True))
    for name, server in (("server", True), ("client", False)):
        key = _key()
        _write_identity(root, name, key, _certificate(name, key, ca_name, ca_key, server=server))
    if test_fixtures:
        rogue_key = _key()
        rogue_name = _name("Untrusted Lab CA")
        _write_identity(root, "rogue-ca", rogue_key,
                        _certificate("Untrusted Lab CA", rogue_key, rogue_name, rogue_key, ca=True))
        key = _key()
        _write_identity(root, "rogue", key, _certificate("rogue", key, rogue_name, rogue_key))
        key = _key()
        _write_identity(root, "expired", key, _certificate("expired", key, ca_name, ca_key, expired=True))
    return root


def main():
    parser = argparse.ArgumentParser(description="Generate local disposable lab certificates (30 days)")
    parser.add_argument("--out", default="certs")
    args = parser.parse_args()
    try:
        root = generate_pki(args.out)
    except FileExistsError:
        parser.exit(1, "Directory exists. Choose another --out; existing keys are never overwritten.\n")
    print(f"Lab PKI created in {root}; keep ca.key offline and private.")


if __name__ == "__main__":
    main()
