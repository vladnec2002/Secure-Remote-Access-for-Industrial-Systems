"""Attempt command injection against this project's local simulator only."""
import json
import ssl

from .client import arguments, command_message, request
from .pki_layout import DEFAULT_PKI
from .protocol import ProtocolError


def attempt(mode, command="pump-on", *, cert_dir=DEFAULT_PKI, port=None):
    context = None
    if mode == "tls":
        from .security import client_context
        context = client_context(cert_dir, identity=None)
    endpoint = port if port is not None else (5443 if mode == "tls" else 5000)
    try:
        result = request(command_message(command), port=endpoint, context=context)
    except ssl.SSLError as exc:
        return {"outcome": "tls_rejected", "reason": str(exc)}
    except (ConnectionError, ProtocolError) as exc:
        return {"outcome": "connection_rejected", "reason": str(exc),
                "evidence": "Check gateway TLS handshake log for the authentication failure reason"}
    except OSError as exc:
        # A stopped server or reset alone is not proof of mutual authentication.
        return {"outcome": "inconclusive", "reason": str(exc)}
    return {"outcome": "accepted" if result.get("ok") is True else "application_rejected", "response": result}


def main():
    args = arguments("Unauthorised local lab client — sends no client certificate").parse_args()
    result = attempt(args.mode, args.command, cert_dir=args.cert_dir)
    print(json.dumps(result, indent=2))
    expected = {"accepted"} if args.mode == "plain" else {"tls_rejected", "connection_rejected"}
    return 0 if result["outcome"] in expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
