from datetime import datetime, timedelta
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from isra.certificates import generate_pki
from isra.client import request
from isra.lab import LabSession
from isra.pki_admin import _authority, _issue, _publish_crl, initialize, issue, publish
from isra.pki_layout import certificate_status, current, utc_now
from isra.protocol import ProtocolError
from isra.security import client_context, server_context


class ManagedSecurityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = initialize(Path(temp.name) / "pki")
        self.audit = Path(temp.name) / "audit.jsonl"
        self.lab = LabSession(self.root, {"plain": 0, "tls": 0}, audit_file=self.audit)
        self.addCleanup(self.lab.stop)
        self.lab.start()

    def test_capture_scenario_correlates_same_command_and_rejected_handshake(self):
        report = self.lab.demonstrate()
        self.assertTrue(report["passed"])
        self.assertEqual(len(report["steps"]), 10)
        for mode in ("plain", "tls"):
            steps = {item["phase"]: item for item in report["steps"] if item["mode"] == mode}
            on = steps["legitimate_on"]
            denied_or_accepted = steps["no_client_certificate"]
            self.assertEqual(on["intended_command"], denied_or_accepted["intended_command"])
            self.assertTrue(on["response"]["state"]["pump"])
            self.assertFalse(steps["status_before"]["response"]["state"]["pump"])
            self.assertIs(steps["status_after"]["response"]["state"]["pump"], mode == "plain")
            self.assertEqual(on["connection"]["gateway_port"], self.lab.describe()[mode]["port"])
            self.assertGreater(on["connection"]["peer_port"], 0)
        failure = report["authentication_event"]
        self.assertEqual(failure["peer_port"], denied_or_accepted["connection"]["peer_port"])
        self.assertEqual(failure["sequence"], denied_or_accepted["audit_sequence"])
        self.assertIsNone(failure["identity"])
        self.assertIsNone(failure["command"])
        self.assertEqual(failure["reason"], "PEER_DID_NOT_RETURN_A_CERTIFICATE")

    def test_revoked_tls_operator_never_falls_back_to_running_plain_gateway(self):
        self.assertFalse(self.lab.status("plain")["response"]["state"]["pump"])
        cursor = self.lab.audit.cursor()
        publish(self.root, "operator")
        blocked = self.lab.pump("tls", True)
        self.assertEqual(blocked["response"]["code"], "authentication_failed")
        self.assertEqual(blocked["response"]["error"], "certificate_revoked")
        self.assertFalse(any(e["transport"] == "plain" for e in self.lab.audit.since(cursor)))
        self.assertFalse(self.lab.status("plain")["response"]["state"]["pump"])
        self.assertFalse(self.lab.status("tls", "viewer")["response"]["state"]["pump"])

    def test_roles_tls_and_invalid_role_field(self):
        read = self.lab.status("tls", "viewer")
        self.assertEqual(read["transport"]["tls"], "TLSv1.3")
        self.assertTrue(read["transport"]["cipher"])
        self.assertEqual(read["response"]["principal"], {"identity": "viewer", "role": "viewer"})
        self.assertFalse(read["response"]["state"]["pump"])
        for target in (True, False):
            # Set the opposite state with an Operator, then try to change it as a Viewer.
            self.assertTrue(self.lab.pump("tls", not target)["response"]["ok"])
            self.assertEqual(self.lab.pump("tls", target, "viewer")["response"]["code"], "authorization_denied")
            self.assertIs(self.lab.status("tls")["response"]["state"]["pump"], not target)
        for item in ('{"command":"set_pump","value":true,"role":"operator"}',
                     '{"command":"set_pump","value":1}', '{"command":"get_status","role":"viewer"}'):
            self.assertEqual(self.lab.probe("tls", item)["response"]["code"], "invalid_request")
        self.assertTrue(self.lab.probe("tls", oversized=True)["response"]["ok"] is False)
        self.assertIs(self.lab.status("tls")["response"]["state"]["pump"], True)

    def test_unknown_fingerprint_denied_even_with_same_subject(self):
        original = client_context(self.root, identity="operator")
        _issue(self.root, *_authority(self.root), "operator", "operator", "ecdsa", enroll=False)
        result = self.lab.status("tls")
        self.assertEqual(result["response"]["code"], "authorization_denied")
        self.assertTrue(request({"command": "get_status"}, port=self.lab._endpoint("tls"),
                                context=original)["ok"])

    def test_uncertified_and_expired_clients_have_specific_audit_reasons(self):
        _issue(self.root, *_authority(self.root), "expired", "viewer", "ecdsa", expired=True)
        self.assertEqual(certificate_status(self.root, "expired")["status"], "expired")
        self.assertEqual(self.lab.status("tls", "expired")["response"]["error"], "certificate_expired")
        self.assertEqual(self.lab.exchange("tls", {"command": "get_status"}, identity=None)["response"]["error"],
                         "PEER_DID_NOT_RETURN_A_CERTIFICATE")
        rogue = generate_pki(self.root.parent / "unknown-ca")
        ctx = client_context(self.root, identity=None)
        ctx.load_cert_chain(str(rogue / "client.crt"), str(rogue / "client.key"))
        cursor = self.lab.audit.cursor()
        with self.assertRaises((ssl.SSLError, ConnectionError, ProtocolError)):
            request({"command": "get_status"}, port=self.lab._endpoint("tls"), context=ctx)
        failure = self.lab.audit.wait_for_auth_failure(cursor, timeout=2)
        self.assertIsNotNone(failure)
        self.assertEqual(failure["reason"], "unknown_ca")

    def test_revocation_hot_reload_rotation_and_audit(self):
        old_context = client_context(self.root, identity="viewer")
        old = current(self.root / "clients" / "viewer")
        self.assertTrue(self.lab.status("tls", "viewer")["response"]["ok"])
        publish(self.root, "viewer")
        rejected = self.lab.status("tls", "viewer")
        self.assertEqual(rejected["response"]["error"], "certificate_revoked")
        self.assertEqual(self.lab.certificate("viewer")["status"], "revoked")
        self.assertTrue(self.lab.pump("tls", True)["response"]["ok"])
        issue(self.root, "viewer", algorithm="rsa", renew=True)
        renewed = current(self.root / "clients" / "viewer")
        self.assertNotEqual(old, renewed)
        self.assertTrue((old / "identity.key").is_file())
        self.assertIsInstance(x509.load_pem_x509_certificate((renewed / "identity.crt").read_bytes()).public_key(),
                              rsa.RSAPublicKey)
        self.assertEqual(self.lab.status("tls", "viewer")["response"]["principal"]["role"], "viewer")
        with self.assertRaises((ssl.SSLError, ConnectionError, ProtocolError)):
            request({"command": "get_status"}, port=self.lab._endpoint("tls"), context=old_context)
        self.lab.pump("tls", False, "viewer")
        events = [json.loads(line) for line in self.audit.read_text().splitlines()]
        failed = next(event for event in events if event["sequence"] == rejected["audit_sequence"])
        self.assertEqual((failed["event"], failed["identity"], failed["verify_code"]), ("authentication_failed", None, 23))
        denied = events[-1]
        self.assertEqual((denied["identity"], denied["role"], denied["command"], denied["authorization"],
                          denied["execution"]), ("viewer", "viewer", "set_pump", "denied", "not_executed"))
        self.assertEqual(len(denied["fingerprint_sha256"]), 64)
        self.assertIsNotNone(datetime.fromisoformat(denied["timestamp"]).tzinfo)
        self.assertNotIn("PRIVATE KEY", self.audit.read_text())

    def test_server_rotation_and_crl_rollback_fail_closed(self):
        old = current(self.root / "gateway" / "identity")
        self.assertIsInstance(x509.load_pem_x509_certificate((old / "identity.crt").read_bytes()).public_key(),
                              ec.EllipticCurvePublicKey)
        issue(self.root, "server", algorithm="rsa", renew=True)
        self.assertNotEqual(old, current(self.root / "gateway" / "identity"))
        self.assertTrue(self.lab.status("tls")["response"]["ok"])
        path = self.root / "gateway" / "clients.crl"
        previous = path.read_bytes()
        publish(self.root, "viewer")
        self.assertTrue(self.lab.status("tls")["response"]["ok"])
        path.write_bytes(previous)
        self.assertEqual(self.lab.status("tls")["response"]["error"], "trust_configuration_unavailable")

    def test_gateway_runs_with_deployed_files_only(self):
        import shutil
        target = self.root.parent / "runtime-only"
        shutil.copytree(self.root / "gateway", target / "gateway")
        self.assertFalse((target / "ca").exists())
        self.assertTrue(server_context(target).snapshot())

    def test_modern_gateway_rejects_tls12_and_checks_server_hostname(self):
        older = client_context(self.root)
        older.minimum_version = ssl.TLSVersion.TLSv1_2
        older.maximum_version = ssl.TLSVersion.TLSv1_2
        port = self.lab._endpoint("tls")
        with self.assertRaises(ssl.SSLError):
            request({"command": "get_status"}, port=port, context=older)
        with self.assertRaises(ssl.SSLCertVerificationError):
            request({"command": "get_status"}, port=port, context=client_context(self.root), server_name="wrong.example")

    def test_corrupt_crl_blocks_handshakes_until_republished(self):
        path = self.root / "gateway" / "clients.crl"
        signed = path.read_bytes()
        path.write_bytes(b"not a CRL")
        self.assertEqual(self.lab.status("tls")["response"]["error"], "trust_configuration_unavailable")
        path.write_bytes(signed)
        publish(self.root)
        self.assertTrue(self.lab.status("tls")["response"]["ok"])

    def test_expired_crl_requires_refresh(self):
        ca, key = _authority(self.root)
        with patch("isra.pki_admin.utc_now", return_value=utc_now() - timedelta(days=31)):
            _publish_crl(self.root, ca, key, [], 2)
        self.assertFalse(self.lab.certificate("operator")["crl_current"])
        self.assertEqual(self.lab.status("tls")["response"]["error"], "trust_configuration_unavailable")
        publish(self.root)
        self.assertTrue(self.lab.status("tls")["response"]["ok"])

    def test_professor_scenario_can_repeat_without_revoking_normal_users(self):
        first = self.lab.demonstrate_security()
        second = self.lab.demonstrate_security()
        self.assertNotEqual(first["revocation"]["serial"], second["revocation"]["serial"])
        self.assertEqual(self.lab.certificate("viewer")["status"], "valid")
        self.assertTrue(second["operator_after"]["response"]["state"]["pump"])
