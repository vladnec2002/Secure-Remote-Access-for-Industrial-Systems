import socket
import struct
import threading
import unittest

from isra.client import request
from isra.protocol import MAX_MESSAGE_BYTES, receive
from isra.server import Gateway


class RunningGateway:
    def __init__(self, context=None):
        self.server = Gateway(0, context)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()


class TCPTests(unittest.TestCase):
    def test_busy_port_reports_socket_error(self):
        with RunningGateway() as gateway:
            with self.assertRaises(OSError):
                Gateway(gateway.port)

    def test_plain_control_and_unauthenticated_injection(self):
        with RunningGateway() as gateway:
            self.assertFalse(request({"command": "get_status"}, port=gateway.port)["state"]["pump"])
            # No credentials: anyone on this local lab endpoint can change the pump.
            result = request({"command": "set_pump", "value": True}, port=gateway.port)
            self.assertTrue(result["state"]["pump"])
            self.assertTrue(request({"command": "get_status"}, port=gateway.port)["state"]["pump"])

    def test_invalid_frame_and_command_leave_process_unchanged(self):
        with RunningGateway() as gateway:
            for frame in (struct.pack("!I", MAX_MESSAGE_BYTES + 1),
                          struct.pack("!I", 19) + b'{"command":"shell"}'):
                with socket.create_connection(("127.0.0.1", gateway.port)) as conn:
                    conn.sendall(frame)
                    self.assertFalse(receive(conn)["ok"])
            self.assertFalse(request({"command": "get_status"}, port=gateway.port)["state"]["pump"])

    def test_concurrent_commands(self):
        from concurrent.futures import ThreadPoolExecutor
        with RunningGateway() as gateway, ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(lambda _: request({"command": "get_status"}, port=gateway.port), range(24)))
            self.assertTrue(all(result["ok"] for result in responses))
