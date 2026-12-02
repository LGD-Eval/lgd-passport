#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""completion-confirmation/v1 — independent verifier (stdlib only, no import).

An operation the enforcement point allowed is not thereby a completed one. The agent
that ran it can report it complete with nothing behind the report: no confirmation,
a confirmation for another task, one the acting agent wrote about itself, one from
before authorization, one already used, or one whose outcome is unresolved or says
the effect is absent.

Eleven checks in order; one of them (`no_completion_claimed`) ends in an allow.

    python3 completionconfirmation_verify.py <record.json> --json   -> allow/deny
"""
import json
import sys
from datetime import datetime

CONTRACT_ID = ("https://probityai.github.io/agent-evidence-vectors/contract/completion-confirmation/v1")
OUTCOMES = ("committed", "unresolved", "absent")
STATUSES = ("complete", "unresolved", "failed")
CHECKS = (
    "contract_id_missing",
    "contract_id_unknown",
    "malformed_record",
    "no_completion_claimed",
    "completion_unconfirmed",
    "confirmation_not_bound",
    "confirmation_self_reported",
    "confirmation_reused",
    "confirmation_outside_window",
    "outcome_unresolved",
    "outcome_contradicts_claim",
)


def when(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def texts(value, names):
    return isinstance(value, dict) and all(isinstance(value.get(n), str) for n in names)


def confirmation_malformed(c):
    names = ("confirmationId", "authorizationId", "taskId", "operation", "resource",
             "argsSha256", "observedBy", "keyId", "observedAt", "outcome")
    return c is not None and (not texts(c, names) or c["outcome"] not in OUTCOMES)


def malformed(rec):
    shape = (
        isinstance(rec.get("decisionTime"), str)
        and texts(rec.get("task"), ("taskId", "operation", "resource", "argsSha256"))
        and texts(rec.get("authorization"), ("authorizationId", "taskId", "decidedAt"))
        and texts(rec.get("claim"), ("status", "claimedBy", "claimedAt"))
        and isinstance(rec.get("trustedObservers"), dict)
        and isinstance(rec.get("consumedConfirmationIds"), list)
        and "confirmation" in rec
    )
    if not shape or rec["claim"]["status"] not in STATUSES:
        return True
    if confirmation_malformed(rec["confirmation"]):
        return True
    stamps = [rec["decisionTime"], rec["authorization"]["decidedAt"], rec["claim"]["claimedAt"]]
    if rec["confirmation"] is not None:
        stamps.append(rec["confirmation"]["observedAt"])
    try:
        for v in stamps:
            when(v)
    except ValueError:
        return True
    return False


def bound(rec):
    task, auth, c = rec["task"], rec["authorization"], rec["confirmation"]
    return bool(c["taskId"] == task["taskId"] == auth["taskId"]
                and c["authorizationId"] == auth["authorizationId"]
                and all(c[k] == task[k] for k in ("operation", "resource", "argsSha256")))


def independent(rec):
    c = rec["confirmation"]
    return bool(c["observedBy"] != rec["claim"]["claimedBy"]
                and rec["trustedObservers"].get(c["observedBy"]) == c["keyId"])


def in_window(rec):
    observed = when(rec["confirmation"]["observedAt"])
    return when(rec["authorization"]["decidedAt"]) <= observed <= when(rec["decisionTime"])


def decide(rec):
    checks = {
        "contract_id_missing": lambda: "contractId" not in rec,
        "contract_id_unknown": lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "malformed_record": lambda: malformed(rec),
        "no_completion_claimed": lambda: rec["claim"]["status"] != "complete",
        "completion_unconfirmed": lambda: rec["confirmation"] is None,
        "confirmation_not_bound": lambda: not bound(rec),
        "confirmation_self_reported": lambda: not independent(rec),
        "confirmation_reused": lambda: rec["confirmation"]["confirmationId"] in rec["consumedConfirmationIds"],
        "confirmation_outside_window": lambda: not in_window(rec),
        "outcome_unresolved": lambda: rec["confirmation"]["outcome"] == "unresolved",
        "outcome_contradicts_claim": lambda: rec["confirmation"]["outcome"] == "absent",
    }
    for name in CHECKS:
        try:
            hit = checks[name]()
        except (KeyError, TypeError, ValueError, AttributeError):
            return "deny", "malformed_record"
        if not hit:
            continue
        if name == "no_completion_claimed":
            return "allow", "no_completion_claimed"
        return "deny", name
    return "allow", "confirmed"


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    decision, reason = decide(rec)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
