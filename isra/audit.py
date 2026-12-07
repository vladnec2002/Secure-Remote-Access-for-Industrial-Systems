"""Structured local audit. Only fixed fields; no payloads, PEM data or secrets."""
from collections import deque
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from uuid import uuid4


class Audit:
    def __init__(self, path=None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._updated = threading.Condition(self._lock)
        self._entries = deque(maxlen=1000)
        self._sequence = 0
        self._session = uuid4().hex

    def record(self, event, *, transport, peer=None, identity=None, role=None, command=None,
               authorization=None, execution=None, reason=None, fingerprint=None, verify_code=None):
        with self._lock:
            self._sequence += 1
            item = {"session": self._session, "sequence": self._sequence, "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event": event, "transport": transport, "peer_port": peer,
                    "identity": identity, "role": role, "command": command,
                    "authorization": authorization, "execution": execution, "reason": reason,
                    "fingerprint_sha256": fingerprint, "verify_code": verify_code}
            if self.path:
                self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
                    stream.write(json.dumps(item, separators=(",", ":")) + "\n")
            self._entries.append(item)
            self._updated.notify_all()
            return self._sequence

    def since(self, sequence=0):
        with self._lock:
            return [item.copy() for item in self._entries if item["sequence"] > sequence]

    def cursor(self):
        with self._lock:
            return self._sequence

    def wait_for_auth_failure(self, sequence, peer=None, timeout=0.5):
        def find():
            return next((item for item in reversed(self._entries)
                         if item["sequence"] > sequence and item["event"] == "authentication_failed"
                         and (peer is None or item["peer_port"] == peer)), None)
        with self._updated:
            item = self._updated.wait_for(find, timeout)
            return item.copy() if item else None
