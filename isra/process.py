"""Deterministic educational model; no fieldbus, PLC or hardware integration."""
import math
import threading

from .protocol import validate_command


class ProcessSimulator:
    def __init__(self):
        self._lock = threading.Lock()
        self._pump = False
        self._temperature = 22.0
        self._pressure = 1.0
        self._elapsed = 0.0

    def _snapshot(self):
        return {"pump": self._pump, "temperature_c": round(self._temperature, 2),
                "pressure_bar": round(self._pressure, 3), "simulation_seconds": round(self._elapsed, 2)}

    def execute(self, message):
        command, value = validate_command(message)
        with self._lock:
            if command == "set_pump":
                self._pump = value
            return self._snapshot()

    def tick(self, seconds):
        if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds <= 0:
            raise ValueError("seconds must be positive and finite")
        with self._lock:
            target_t, target_p = (45.0, 4.0) if self._pump else (22.0, 1.0)
            self._temperature += (target_t - self._temperature) * (1 - math.exp(-seconds / 20))
            self._pressure += (target_p - self._pressure) * (1 - math.exp(-seconds / 5))
            self._elapsed += seconds
