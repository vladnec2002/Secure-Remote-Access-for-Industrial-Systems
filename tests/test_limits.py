import socket
import unittest
from unittest.mock import patch

from isra.client import request
from isra.protocol import receive, send
from .test_tcp import RunningGateway


class ResourceLimitTests(unittest.TestCase):
    def test_frame_deadline_expires_without_body(self):
        left, right = socket.socketpair()
        with left, right:
            left.sendall(b"\x00\x00\x00\x10")
            with self.assertRaises(TimeoutError):
                receive(right, timeout=0.05)

    def test_stalled_connection_is_closed_and_gateway_recovers(self):
        with patch("isra.server.TIMEOUT", 0.1), RunningGateway() as gateway:
            with socket.create_connection(("127.0.0.1", gateway.port), timeout=2) as conn:
                conn.sendall(b"\x00\x00\x00\x10")
                self.assertEqual(conn.recv(1), b"")
            self.assertTrue(request({"command": "get_status"}, port=gateway.port)["ok"])

    def test_worker_saturation_is_bounded_and_recovers(self):
        with RunningGateway() as gateway:
            slots = gateway.server._slots
            for _ in range(16):
                self.assertTrue(slots.acquire(False))
            try:
                with socket.create_connection(("127.0.0.1", gateway.port), timeout=1) as conn:
                    with self.assertRaises((OSError, ValueError)):
                        send(conn, {"command": "get_status"})
                        receive(conn, timeout=1)
            finally:
                for _ in range(16):
                    slots.release()
            self.assertTrue(request({"command": "get_status"}, port=gateway.port)["ok"])
