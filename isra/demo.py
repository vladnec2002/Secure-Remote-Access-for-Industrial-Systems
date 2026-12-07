"""One-command reproducible demonstration on the two specified lab ports."""
from contextlib import contextmanager
import argparse
from pathlib import Path
import logging
import json
import subprocess
import sys
import tempfile
import threading

from .pki_admin import initialize
from .server import Gateway
from .security import server_context
from .capture_scenario import summary
from .lab import LabSession


@contextmanager
def running(port, context=None):
    with Gateway(port, context) as gateway:
        thread = threading.Thread(target=gateway.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield
        finally:
            gateway.shutdown()
            thread.join()


def _cli(module, mode, command, certs):
    args = [sys.executable, "-m", f"isra.{module}", "--mode", mode,
            "--cert-dir", str(certs), command]
    result = subprocess.run(args, capture_output=True, text=True, timeout=15, check=True)
    print(f"{module} --mode {mode} {command}\n{result.stdout}", flush=True)
    return json.loads(result.stdout)


def classic():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    with tempfile.TemporaryDirectory(prefix="isra-demo-") as directory:
        certs = initialize(Path(directory) / "certs")
        with running(5000), running(5443, server_context(certs)):
            print("PLAIN TCP :5000 - unauthorized command changes the simulated pump", flush=True)
            _cli("client", "plain", "pump-off", certs)
            injected = _cli("unauthorized_client", "plain", "pump-on", certs)
            after = _cli("client", "plain", "status", certs)
            if injected["outcome"] != "accepted" or after["state"]["pump"] is not True:
                raise RuntimeError("Plain injection demonstration failed")
            print("TLS 1.3 mTLS :5443 - same command rejected without a certificate", flush=True)
            _cli("client", "tls", "pump-off", certs)
            _cli("unauthorized_client", "tls", "pump-on", certs)
            after = _cli("client", "tls", "status", certs)
            if after["state"]["pump"] is not False:
                raise RuntimeError("Unauthorized command changed the TLS simulator")
            legitimate = _cli("client", "tls", "pump-on", certs)
            if legitimate["state"]["pump"] is not True:
                raise RuntimeError("Authenticated control failed")
            print("PASS: plain injection accepted; mTLS rejected it; authenticated control works.", flush=True)


def capture(evidence=None):
    with tempfile.TemporaryDirectory(prefix="isra-capture-") as directory:
        lab = LabSession(Path(directory) / "pki")
        try:
            lab.start()
            report = lab.demonstrate()
        finally:
            lab.stop()
    if evidence is not None:
        with evidence.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    print(summary(report), flush=True)


def main():
    parser = argparse.ArgumentParser(description="Demonstrate TCP and mTLS on localhost")
    parser.add_argument("--capture", action="store_true", help="Generate labeled Wireshark flows")
    parser.add_argument("--evidence", type=Path, help="Write a new JSON evidence file (with --capture)")
    args = parser.parse_args()
    if args.evidence and not args.capture:
        parser.error("--evidence requires --capture")
    if args.evidence and args.evidence.exists():
        parser.error("--evidence must name a new file")
    if args.capture:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="backslashreplace")
        capture(args.evidence)
    else:
        classic()


if __name__ == "__main__":
    main()
