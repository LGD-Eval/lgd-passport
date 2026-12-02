#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dispatch-fence/v1 — independent verifier (stdlib only, no import of the suite).

A policy check and an exclusive hold can each be correct while the pair is not:
if the fence reads the state itself, nothing shows it acted on the state the check
saw; if the hold is shorter than the tool, a second dispatch starts mid-flight.

    python3 dispatchfence_verify.py <record.json> --json   -> allow/deny
"""
import json
import sys
from datetime import datetime, timedelta

CONTRACT_ID = ("https://probityai.github.io/agent-evidence-observer/contract/dispatch-fence/v1")
CHECKS = (
    "contract_id_missing",
    "contract_id_unknown",
    "fence_not_bound_to_check",
    "state_changed_between_check_and_fence",
    "runtime_exceeds_hold",
    "hold_expired_before_effect_ended",
    "concurrent_dispatch_admitted",
    "commit_after_hold_expired",
)


def when(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def hold_expiry(rec):
    """The latest of the initial expiry and every renewal's expiry."""
    fence = rec["fence"]
    initial = when(fence["acquiredAt"]) + timedelta(seconds=fence["ttlSeconds"])
    renewals = [when(r["expiresAt"]) for r in fence.get("renewals", [])]
    return max([initial] + renewals)


def not_bound(rec):
    expected = rec["fence"].get("expectedSeq")
    return expected is None or bool(expected != rec["check"]["readSeq"])


def state_changed(rec):
    read, append = rec["check"]["readSeq"], rec["fence"]["appendSeq"]
    return any(read < e["seq"] <= append for e in rec.get("stateEvents", []))


def runtime_exceeds(rec):
    declared = rec["effect"].get("declaredMaxRuntimeSeconds")
    fence = rec["fence"]
    return bool(declared is not None and declared > fence["ttlSeconds"] and not fence.get("renewals"))


def concurrent(rec):
    start, end = when(rec["fence"]["acquiredAt"]), when(rec["effect"]["endedAt"])
    return any(a.get("admitted") and a.get("proposalId") != rec.get("proposalId")
               and start <= when(a["beganAt"]) <= end
               for a in rec.get("otherAttempts", []))


def decide(rec):
    checks = {
        "contract_id_missing": lambda: "contractId" not in rec,
        "contract_id_unknown": lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "fence_not_bound_to_check": lambda: not_bound(rec),
        "state_changed_between_check_and_fence": lambda: state_changed(rec),
        "runtime_exceeds_hold": lambda: runtime_exceeds(rec),
        "hold_expired_before_effect_ended": lambda: when(rec["effect"]["endedAt"]) > hold_expiry(rec),
        "concurrent_dispatch_admitted": lambda: concurrent(rec),
        "commit_after_hold_expired": lambda: when(rec["commit"]["at"]) > hold_expiry(rec),
    }
    for name in CHECKS:
        try:
            if checks[name]():
                return "deny", name
        except (KeyError, TypeError, ValueError):
            return "deny", name
    return "allow", "exclusive"


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    decision, reason = decide(rec)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
