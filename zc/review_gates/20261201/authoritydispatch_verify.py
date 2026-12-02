#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""authority-at-dispatch/v1 — independent verifier (stdlib only, no import).

An approval says someone once agreed. It does not say the authority behind it still
held when the action left: a grant may have been revoked or expired since, the
evidence consulted may be older than the deployment accepts, a later hop may claim
more than it was given, and the bytes dispatched may differ from the bytes approved.

    python3 authoritydispatch_verify.py <record.json> --json   -> allow/deny
"""
import hashlib
import json
import os
import sys
from datetime import datetime

CONTRACT_ID = ("https://probityai.github.io/agent-evidence-observer/contract/authority-at-dispatch/v1")
CHECKS = (
    "contract_id_missing",
    "contract_id_unknown",
    "evidence_age_inconsistent",
    "authority_evidence_stale",
    "grant_revoked",
    "grant_expired",
    "scope_amplified",
    "dispatch_not_approved",
)


def when(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def age_seconds(rec):
    ev = rec["authorityEvidence"]
    return (when(rec["decisionTime"]) - when(ev["observedAt"])).total_seconds()


def revoked(rec):
    decided = when(rec["decisionTime"])
    grants = {h["grantId"] for h in rec["delegation"]}
    return any(e["grantId"] in grants and when(e["revokedAt"]) <= decided
               for e in rec["authorityEvidence"].get("revokedGrants", []))


def expired(rec):
    decided = when(rec["decisionTime"])
    return any(not (when(h["notBefore"]) <= decided < when(h["expiresAt"])) for h in rec["delegation"])


def amplified(rec):
    hops = rec["delegation"]
    return any(not set(l["scope"]) <= set(e["scope"]) for e, l in zip(hops, hops[1:]))


def dispatch_matches(rec, dispatched):
    approved, dispatch = rec["approvedAction"], rec["dispatch"]
    return (dispatch["tool"] == approved["tool"] and dispatch["target"] == approved["target"]
            and hashlib.sha256(dispatched).hexdigest() == approved["payloadSha256"])


def decide(rec, dispatched):
    ev = rec["authorityEvidence"]
    checks = {
        "contract_id_missing": lambda: "contractId" not in rec,
        "contract_id_unknown": lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "evidence_age_inconsistent": lambda: ev["evidenceAgeSeconds"] != age_seconds(rec),
        "authority_evidence_stale": lambda: ev["evidenceAgeSeconds"] > ev["maxAgeSeconds"],
        "grant_revoked": lambda: revoked(rec),
        "grant_expired": lambda: expired(rec),
        "scope_amplified": lambda: amplified(rec),
        "dispatch_not_approved": lambda: not (dispatch_matches(rec, dispatched)
                                              and rec["dispatch"]["tool"] in rec["delegation"][-1]["scope"]),
    }
    for name in CHECKS:
        try:
            if checks[name]():
                return "deny", name
        except (KeyError, TypeError, ValueError, IndexError):
            return "deny", name
    return "allow", "authorized"


def main(argv):
    if len(argv) < 2:
        return 1
    path = argv[1]
    rec = json.loads(open(path, "rb").read().decode("utf-8"))
    payload_file = os.path.join(os.path.dirname(os.path.abspath(path)), rec["dispatch"]["payloadFile"])
    dispatched = open(payload_file, "rb").read()
    decision, reason = decide(rec, dispatched)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
