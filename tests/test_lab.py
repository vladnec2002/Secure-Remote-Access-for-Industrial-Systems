from pathlib import Path
import tempfile
import unittest

from isra.certificates import generate_pki
from isra.lab import LabSession


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.certs = generate_pki(Path(cls.temp.name) / "certs")

    def setUp(self):
        self.lab = LabSession(self.certs, ports={"plain": 0, "tls": 0}, allow_legacy=True)
        self.addCleanup(self.lab.stop)

    def test_start_stop_and_restart(self):
        info = self.lab.start()
        self.assertEqual(set(info), {"plain", "tls"})
        self.assertEqual(info, self.lab.start())
        self.assertEqual(self.lab.status("tls")["transport"]["tls"], "TLSv1.3")
        self.lab.pump("plain", True)
        self.lab.stop()
        with self.assertRaises(RuntimeError):
            self.lab.status("plain")
        self.lab.start()
        self.assertFalse(self.lab.status("plain")["response"]["state"]["pump"])

    def test_demo_and_server_validation(self):
        self.lab.start()
        self.assertTrue(self.lab.demonstrate()["passed"])
        for mode in ("plain", "tls"):
            for payload in ('{"command":"set_pump","value":1}', '{"x":1,"x":2}', '{'):
                self.assertFalse(self.lab.probe(mode, payload)["response"]["ok"])
            self.assertFalse(self.lab.probe(mode, oversized=True)["response"]["ok"])
            self.assertTrue(self.lab.status(mode)["response"]["ok"])

    def test_failed_second_listener_rolls_back_first(self):
        self.lab.start()
        port = self.lab.describe()["tls"]["port"]
        other = LabSession(self.certs, ports={"plain": 0, "tls": port}, allow_legacy=True)
        self.addCleanup(other.stop)
        with self.assertRaises(OSError):
            other.start()
        self.assertEqual(other.servers, {})
        self.assertTrue(self.lab.status("tls")["response"]["ok"])

    def test_automatic_certificates_and_existing_keys_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            lab = LabSession(Path(folder) / "new-certs", ports={"plain": 0, "tls": 0}, allow_legacy=True)
            try:
                lab.start()
                before = (lab.cert_dir / "ca.key").read_bytes()
                lab.stop()
                lab.start()
                self.assertEqual(before, (lab.cert_dir / "ca.key").read_bytes())
            finally:
                lab.stop()
