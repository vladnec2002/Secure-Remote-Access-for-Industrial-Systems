"""Bounded length-prefixed UTF-8 JSON. One request and response per connection."""
import json
import math
import struct
import time

MAX_MESSAGE_BYTES = 4096
MAX_DEPTH = 8


class ProtocolError(ValueError):
    pass


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("Duplicate JSON key")
        result[key] = value
    return result


def _check_tree(value, depth=0):
    if depth > MAX_DEPTH:
        raise ProtocolError("JSON nesting too deep")
    if isinstance(value, float) and not math.isfinite(value):
        raise ProtocolError("Non-finite number")
    children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    for child in children:
        _check_tree(child, depth + 1)


def encode(message):
    if not isinstance(message, dict):
        raise ProtocolError("Expected a JSON object")
    try:
        _check_tree(message)
        payload = json.dumps(message, allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (ValueError, TypeError, RecursionError) as exc:
        raise ProtocolError("Invalid JSON value") from exc
    if not 1 <= len(payload) <= MAX_MESSAGE_BYTES:
        raise ProtocolError("Message size outside allowed range")
    return struct.pack("!I", len(payload)) + payload


def _read_exact(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Message deadline exceeded")
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ProtocolError("Truncated message")
        data.extend(chunk)
    return bytes(data)


def receive(sock, timeout=5.0):
    deadline = time.monotonic() + timeout
    size = struct.unpack("!I", _read_exact(sock, 4, deadline))[0]
    if not 1 <= size <= MAX_MESSAGE_BYTES:
        raise ProtocolError("Message size outside allowed range")
    try:
        result = json.loads(_read_exact(sock, size, deadline).decode("utf-8"), object_pairs_hook=_unique_object)
        if not isinstance(result, dict):
            raise ProtocolError("Expected a JSON object")
        _check_tree(result)
        return result
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ProtocolError("Invalid JSON object") from exc


def send(sock, message):
    sock.sendall(encode(message))


def validate_command(message):
    command = message.get("command")
    if command == "get_status" and set(message) == {"command"}:
        return command, None
    if command == "set_pump" and set(message) == {"command", "value"} and type(message["value"]) is bool:
        return command, message["value"]
    raise ProtocolError("Use get_status or set_pump with a boolean value; no extra fields")
