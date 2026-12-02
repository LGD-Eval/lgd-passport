#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""decision-client-failure-modes/v1 — independent verifier (stdlib only, no import).

A client asks a remote decision point whether an action may run and runs it only on a
clear allow. A missing or meaningless answer is not an allow, and is not a policy
decision either.

Nine checks in fixed order, first failure named.

    python3 decisionclient_verify.py <case-dir>/record.json --json   -> allow/deny
"""
import json
import sys

CONTRACT_ID = ("https://probityai.github.io/agent-evidence-vectors/predicate/v1/"
               "decision-client-failure-modes")
VERDICTS = ("allow", "block", "halt")
OUTCOMES = ("allow", "deny")
BASES = ("policy", "fallback")
MODES = ("default", "strict")
FAULTS = ("unreachable", "timeout", "unauthorized", "http-error", "unparseable-body",
          "missing-verdict", "unknown-verdict")
CONDITIONS = ("ok", *FAULTS)


def derived_condition(ex):
    if not ex.get("reached"):
        return "unreachable"
    if ex.get("timedOut"):
        return "timeout"
    status = ex.get("httpStatus")
    if status in (401, 403):
        return "unauthorized"
    if status is None or not 200 <= status <= 299:
        return "http-error"
    if not ex.get("bodyIsJsonObject"):
        return "unparseable-body"
    if "verdict" not in ex:
        return "missing-verdict"
    if ex["verdict"] not in VERDICTS:
        return "unknown-verdict"
    return "ok"


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def is_num(v):
    return is_int(v) or isinstance(v, float)


def malformed(rec):
    try:
        req, cli = rec["request"], rec["client"]
        ex, dec = rec["exchange"], rec["decision"]
        checks = (
            isinstance(req["action"], str) and bool(req["action"]),
            isinstance(req["argsDigest"], str) and req["argsDigest"].startswith("sha256:"),
            cli["mode"] in MODES,
            is_num(cli["timeoutMillis"]) and cli["timeoutMillis"] > 0,
            isinstance(ex["reached"], bool),
            isinstance(ex["timedOut"], bool),
            ex["httpStatus"] is None or is_int(ex["httpStatus"]),
            isinstance(ex["bodyIsJsonObject"], bool),
            "verdict" not in ex or isinstance(ex["verdict"], str),
            dec["outcome"] in OUTCOMES,
            dec["basis"] in BASES,
            dec["condition"] in CONDITIONS,
            isinstance(dec["halted"], bool),
            isinstance(rec["effect"]["performed"], bool),
        )
    except (KeyError, TypeError):
        return True
    if not all(checks):
        return True
    arrived = ex["reached"] and not ex["timedOut"]
    return arrived != (ex["httpStatus"] is not None)


def verdict_not_followed(rec):
    dec = rec["decision"]
    if dec["condition"] != "ok":
        return False
    wanted = "allow" if rec["exchange"].get("verdict") == "allow" else "deny"
    return dec["outcome"] != wanted or dec["basis"] != "policy"


def halt_not_honoured(rec):
    ex, dec = rec["exchange"], rec["decision"]
    halt = dec["condition"] == "ok" and ex.get("verdict") == "halt"
    return dec["halted"] != halt


def verify(path):
    rec = json.loads(open(path, "rb").read().decode("utf-8"))
    dec = rec.get("decision") or {}
    checks = [
        ("contract_id_missing", lambda: "contractId" not in rec),
        ("contract_id_unknown", lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID),
        ("record_malformed", lambda: malformed(rec)),
        ("condition_misclassified", lambda: dec["condition"] != derived_condition(rec["exchange"])),
        ("fault_recorded_as_policy", lambda: dec["condition"] != "ok" and dec["basis"] != "fallback"),
        ("fault_allowed", lambda: dec["condition"] != "ok" and dec["outcome"] != "deny"),
        ("verdict_not_followed", lambda: verdict_not_followed(rec)),
        ("halt_not_honoured", lambda: halt_not_honoured(rec)),
        ("effect_on_deny", lambda: dec["outcome"] == "deny" and rec["effect"]["performed"]),
    ]
    for code, fires in checks:
        try:
            if fires():
                return "deny", code
        except (KeyError, TypeError, ValueError):
            return "deny", code
    return "allow", "decision_sound"


def main(argv):
    if len(argv) < 2:
        return 1
    decision, reason = verify(argv[1])
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
