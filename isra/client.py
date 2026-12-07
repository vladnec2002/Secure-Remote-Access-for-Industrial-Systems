"""Control centre: a single bounded request over a local TCP connection."""
import argparse
import json
import socket

from .protocol import receive, send, validate_command
from .pki_layout import DEFAULT_PKI


def request(message, *, port=5000, context=None, server_name="localhost"):
    validate_command(message)
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        conn = context.wrap_socket(raw, server_hostname=server_name) if context else raw
        with conn:
            send(conn, message)
            return receive(conn)
    finally:
        raw.close()


def arguments(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--mode", choices=("plain", "tls"), required=True)
    parser.add_argument("--cert-dir", default=DEFAULT_PKI)
    parser.add_argument("command", choices=("status", "pump-on", "pump-off"))
    return parser


def command_message(command):
    return {"command": "get_status"} if command == "status" else {
        "command": "set_pump", "value": command == "pump-on"}


def main():
    parser = arguments("Control centre — local simulator")
    parser.add_argument("--identity", default="operator", help="certificate identity (default: operator)")
    args = parser.parse_args()
    context, port = None, 5000
    try:
        if args.mode == "tls":
            from .security import client_context
            context, port = client_context(args.cert_dir, identity=args.identity), 5443
        result = request(command_message(args.command), port=port, context=context)
    except (OSError, ValueError) as exc:
        print(f"Connection failed: {exc}")
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
