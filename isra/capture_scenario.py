"""Generate and identify the laboratory flows to inspect in Wireshark."""


def _state(result, expected, label):
    response = result["response"]
    if response.get("ok") is not True or response.get("state", {}).get("pump") is not expected:
        raise RuntimeError(f"{label}: starea așteptată a pompei este {expected}.")


def run(lab):
    steps = []
    final = {}
    for mode in ("plain", "tls"):
        on = lab.pump(mode, True)
        _state(on, True, f"{mode}: pornire legitimă")
        if mode == "tls":
            role = on["response"].get("principal", {}).get("role")
            if on["transport"]["tls"] != "TLSv1.3" or (role != "operator" and not lab.allow_legacy):
                raise RuntimeError("Controlul legitim nu a fost confirmat prin TLS 1.3.")
        off = lab.pump(mode, False)
        _state(off, False, f"{mode}: resetare înainte de tentativă")
        before = lab.status(mode)
        _state(before, False, f"{mode}: citire înainte de tentativă")
        attempt = lab.inject(mode)
        if mode == "plain":
            _state(attempt, True, "TCP: comandă acceptată fără autentificare")
        elif (attempt["response"].get("code") != "authentication_failed" or
              attempt["response"].get("error") != "PEER_DID_NOT_RETURN_A_CERTIFICATE" or
              "audit_sequence" not in attempt):
            raise RuntimeError("Gateway-ul TLS nu a confirmat lipsa certificatului client.")
        after = lab.status(mode)
        _state(after, mode == "plain", f"{mode}: citire după tentativă")
        for phase, command, result in (
            ("legitimate_on", {"command": "set_pump", "value": True}, on),
            ("reset_off", {"command": "set_pump", "value": False}, off),
            ("status_before", {"command": "get_status"}, before),
            ("no_client_certificate", {"command": "set_pump", "value": True}, attempt),
            ("status_after", {"command": "get_status"}, after),
        ):
            steps.append({"mode": mode, "phase": phase, "intended_command": command, **result})
        final[mode] = after
    failed = next(step for step in steps if "audit_sequence" in step)
    return {"passed": True, "steps": steps, "final": final, "authentication_event": failed["authentication_event"]}


def summary(report):
    lines = ["Wireshark | fiecare rând identifică o conexiune TCP distinctă"]
    labels = {"legitimate_on": "Pornire legitimă", "reset_off": "Resetare",
              "status_before": "Stare înainte", "no_client_certificate": "Client fără certificat",
              "status_after": "Stare după"}
    for step in report["steps"]:
        connection, response = step["connection"], step["response"]
        pump = response.get("state", {}).get("pump")
        result = f"pompă {'PORNITĂ' if pump else 'OPRITĂ'}" if response.get("ok") else response["error"]
        audit = f" · audit #{step['audit_sequence']}" if "audit_sequence" in step else ""
        lines.append(f"{step['mode'].upper():6} {labels[step['phase']]:23} {connection['timestamp_utc']} · "
                     f"{connection['peer_port']} → {connection['gateway_port']} · {result}{audit}")
    tls = report["final"]["tls"]["transport"]
    lines.append(f"PASS · TCP: pompa PORNITĂ / TLS: pompa OPRITĂ · {tls['tls']} / {tls['cipher']}")
    return "\n".join(lines)
