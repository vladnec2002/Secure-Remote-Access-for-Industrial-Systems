import json
import struct
import unittest

from isra.process import ProcessSimulator
from isra.protocol import MAX_MESSAGE_BYTES, ProtocolError, encode, receive, validate_command


class ChunkSocket:
    def __init__(self, data):
        self.data = bytearray(data)

    def recv(self, size):
        chunk = self.data[:min(size, 2)]
        del self.data[:len(chunk)]
        return bytes(chunk)

    def settimeout(self, timeout):
        pass


class ProtocolTests(unittest.TestCase):
    def test_fragmentation_and_coalescing(self):
        stream = ChunkSocket(encode({"command": "get_status"}) + encode({"ok": True}))
        self.assertEqual(receive(stream), {"command": "get_status"})
        self.assertEqual(receive(stream), {"ok": True})

    def test_bad_sizes_and_truncation(self):
        for data in (b"", b"\x00", struct.pack("!I", 0), struct.pack("!I", MAX_MESSAGE_BYTES + 1),
                     struct.pack("!I", 10) + b"{}"):
            with self.subTest(data=data), self.assertRaises(ProtocolError):
                receive(ChunkSocket(data))

    def test_invalid_json(self):
        for payload in (b"[]", b"{", b"\xff", b'{"x":1,"x":2}', b'{"x":NaN}',
                        b'{"x":1e999}', json.dumps({"x": [[[[[[[[[0]]]]]]]]]}).encode()):
            with self.subTest(payload=payload), self.assertRaises(ProtocolError):
                receive(ChunkSocket(struct.pack("!I", len(payload)) + payload))

    def test_encoding_limits(self):
        for message in ({"x": "a" * MAX_MESSAGE_BYTES}, {"x": float("nan")}, []):
            with self.assertRaises(ProtocolError):
                encode(message)

    def test_command_schema(self):
        for message in ({}, {"command": "shell"}, {"command": "set_pump", "value": 1},
                        {"command": "set_pump", "value": "true"},
                        {"command": "get_status", "extra": 1}, {"command": ["get_status"]}):
            with self.subTest(message=message), self.assertRaises(ProtocolError):
                validate_command(message)


class SimulatorTests(unittest.TestCase):
    def test_dynamics_and_cooling(self):
        sim = ProcessSimulator()
        sim.execute({"command": "set_pump", "value": True})
        sim.tick(20)
        warm = sim.execute({"command": "get_status"})
        self.assertGreater(warm["temperature_c"], 22)
        self.assertGreater(warm["pressure_bar"], 1)
        sim.execute({"command": "set_pump", "value": False})
        sim.tick(1000)
        cold = sim.execute({"command": "get_status"})
        self.assertEqual(cold["temperature_c"], 22)
        self.assertEqual(cold["pressure_bar"], 1)

    def test_rejected_command_does_not_change_state(self):
        sim = ProcessSimulator()
        with self.assertRaises(ProtocolError):
            sim.execute({"command": "set_pump", "value": "on"})
        self.assertFalse(sim.execute({"command": "get_status"})["pump"])
        for seconds in (0, -1, float("inf"), True):
            with self.assertRaises(ValueError):
                sim.tick(seconds)
