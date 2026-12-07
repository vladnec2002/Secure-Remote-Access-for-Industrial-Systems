from pathlib import Path
import socket
import ssl
import tempfile
import unittest

from isra.certificates import generate_pki
from isra.client import request
from isra.protocol import ProtocolError
from isra.security import client_context, server_context
from isra.unauthorized_client import attempt
from .test_tcp import RunningGateway


class TLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.certs = generate_pki(Path(cls.temp.name) / "certs", test_fixtures=True)

    def test_tls13_and_mutual_authentication(self):
        context = client_context(self.certs)
        with RunningGateway(server_context(self.certs, allow_legacy=True)) as gateway:
            with socket.create_connection(("127.0.0.1", gateway.port)) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as conn:
                    self.assertEqual(conn.version(), "TLSv1.3")
                    self.assertTrue(conn.getpeercert())
                    from isra.protocol import send, receive
                    send(conn, {"command": "get_status"})
                    self.assertTrue(receive(conn)["ok"])
            self.assertTrue(request({"command": "set_pump", "value": True}, port=gateway.port,
                                    context=context)["state"]["pump"])

    def test_no_certificate_rogue_expired_and_wrong_purpose_rejected(self):
        with RunningGateway(server_context(self.certs, allow_legacy=True)) as gateway:
            for identity in (None, "rogue", "expired", "server"):
                with self.subTest(identity=identity), self.assertRaises((ssl.SSLError, ConnectionError, ProtocolError)):
                    request({"command": "set_pump", "value": True}, port=gateway.port,
                            context=client_context(self.certs, identity=identity))
            self.assertFalse(request({"command": "get_status"}, port=gateway.port,
                                     context=client_context(self.certs))["state"]["pump"])

    def test_hostname_and_untrusted_server(self):
        with RunningGateway(server_context(self.certs, allow_legacy=True)) as gateway:
            with self.assertRaises(ssl.SSLCertVerificationError):
                request({"command": "get_status"}, port=gateway.port,
                        context=client_context(self.certs), server_name="wrong.example")
            # Fresh trust store containing only the unrelated CA.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.load_verify_locations(str(self.certs / "rogue-ca.crt"))
            context.load_cert_chain(str(self.certs / "client.crt"), str(self.certs / "client.key"))
            with self.assertRaises(ssl.SSLCertVerificationError):
                request({"command": "get_status"}, port=gateway.port, context=context)

    def test_tls12_rejected(self):
        context = client_context(self.certs)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        with RunningGateway(server_context(self.certs, allow_legacy=True)) as gateway:
            with self.assertRaises(ssl.SSLError):
                request({"command": "get_status"}, port=gateway.port, context=context)

    def test_validation_applies_after_tls_authentication(self):
        from isra.protocol import send, receive
        with RunningGateway(server_context(self.certs, allow_legacy=True)) as gateway:
            with socket.create_connection(("127.0.0.1", gateway.port), timeout=2) as raw:
                with client_context(self.certs).wrap_socket(raw, server_hostname="localhost") as conn:
                    send(conn, {"command": "set_pump", "value": 1})
                    self.assertFalse(receive(conn)["ok"])
            self.assertFalse(request({"command": "get_status"}, port=gateway.port,
                                     context=client_context(self.certs))["state"]["pump"])

    def test_unauthorized_demo_in_both_modes(self):
        with RunningGateway() as plain:
            self.assertEqual(attempt("plain", port=plain.port)["outcome"], "accepted")
        with RunningGateway(server_context(self.certs, allow_legacy=True)) as secure:
            with self.assertLogs("isra.gateway", level="WARNING") as logs:
                result = attempt("tls", cert_dir=self.certs, port=secure.port)
            self.assertIn(result["outcome"], {"tls_rejected", "connection_rejected"})
            self.assertTrue(any("PEER_DID_NOT_RETURN_A_CERTIFICATE" in entry for entry in logs.output))
            self.assertFalse(request({"command": "get_status"}, port=secure.port,
                                     context=client_context(self.certs))["state"]["pump"])

    def test_existing_pki_never_overwritten(self):
        before = (self.certs / "ca.key").read_bytes()
        with self.assertRaises(FileExistsError):
            generate_pki(self.certs)
        self.assertEqual(before, (self.certs / "ca.key").read_bytes())
