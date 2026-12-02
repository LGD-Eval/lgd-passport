#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""approval-binding/v1 — independent verifier (stdlib only, no import).

An approval valid on its own can still be the wrong approval for a use: it can share
an identifier with a different approval, be consumed already, be signed under a key
that is not the approver's, belong to a different user on the same OAuth client, cover
another event/phase/tool/target/payload, or rest on a policy release not served when
it was judged. Every denied record carries an approval a signature-and-expiry check
would accept.

    python3 approvalbinding_verify.py <record.json> --json   -> allow/deny
"""
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta

CONTRACT_ID = "https://probityai.github.io/agent-evidence-vectors/contract/approval-binding/v1"
BOUND_FIELDS = ("event", "payloadSha256", "phase", "principal", "target", "tool")
REPLACEMENT = "exclusive-replacement"
CLOSED = ("CONSUMED", "UNCERTAIN_CLOSE")
CHECKS = (
    "contract_id_missing", "contract_id_unknown", "approval_not_cited",
    "approval_id_ambiguous", "approval_replayed", "approval_superseded",
    "renewal_transition_missing", "renewal_binding_invalid", "key_not_bound",
    "principal_mismatch", "event_phase_mismatch", "payload_mismatch",
    "approval_outside_validity", "effect_already_closed",
    "comparison_unavailable", "release_not_served_at_decision",
)


def when(v):
    return datetime.fromisoformat(str(v).replace("Z", "+00:00"))


def ambiguous(rec):
    a = rec["approval"]
    return any(o["approvalId"] == a["approvalId"] and o != a for o in rec.get("presentedApprovals", []))


def validity(rec):
    a, used = rec["approval"], when(rec["use"]["usedAt"])
    return when(a["issuedAt"]) <= used < when(a["expiresAt"])


def superseded(rec):
    a, used = rec["approval"], when(rec["use"]["usedAt"])
    return any(t["status"] == "accepted" and t["predecessorApprovalId"] == a["approvalId"]
               and when(t["acceptedAt"]) <= used for t in rec.get("transitions", []))


def accepted_into(rec):
    a, used = rec["approval"], when(rec["use"]["usedAt"])
    return [t for t in rec.get("transitions", []) if t["status"] == "accepted"
            and t["successorApprovalId"] == a["approvalId"] and when(t["acceptedAt"]) <= used]


def renewal_missing(rec):
    return rec["use"].get("authorityForm") == "renewed" and not accepted_into(rec)


def binds(rec, approval, t):
    candidates = []
    for p in rec.get("presentedApprovals", []):
        if p["approvalId"] == t["predecessorApprovalId"] and p not in candidates:
            candidates.append(p)
    if len(candidates) != 1 or t["mode"] != REPLACEMENT:
        return False
    pred = candidates[0]
    decision = approval.get("decisionId")
    return bool(decision is not None and t["successorDecisionId"] == decision
                and t["predecessorDecisionId"] == pred.get("decisionId")
                and decision != pred.get("decisionId")
                and all(pred.get(f) == approval.get(f) for f in BOUND_FIELDS))


def renewal_invalid(rec):
    if rec["use"].get("authorityForm") != "renewed":
        return False
    accepted = accepted_into(rec)
    return bool(accepted) and not any(binds(rec, rec["approval"], t) for t in accepted)


def effect_closed(rec):
    key = rec["use"].get("effectKey")
    return key is not None and rec.get("effectRegistry", {}).get(key) in CLOSED


def served(rec):
    rel, decided = rec["policyRelease"], when(rec["decisionTime"])
    grace = timedelta(seconds=rel["graceSeconds"])
    return when(rel["firstServedAt"]) <= decided <= when(rel["lastServedAt"]) + grace


def used_matches(rec, used):
    a, u = rec["approval"], rec["use"]
    return bool(u["tool"] == a["tool"] and u["target"] == a["target"]
                and hashlib.sha256(used).hexdigest() == a["payloadSha256"])


def decide(rec, used):
    checks = {
        "contract_id_missing": lambda: "contractId" not in rec,
        "contract_id_unknown": lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "approval_not_cited": lambda: rec["use"].get("approvalId") != rec["approval"]["approvalId"],
        "approval_id_ambiguous": lambda: ambiguous(rec),
        "approval_replayed": lambda: rec["approval"]["approvalId"] in rec.get("consumedApprovalIds", []),
        "approval_superseded": lambda: superseded(rec),
        "renewal_transition_missing": lambda: renewal_missing(rec),
        "renewal_binding_invalid": lambda: renewal_invalid(rec),
        "key_not_bound": lambda: rec["trustedKeys"].get(rec["approval"]["approver"]) != rec["approval"]["keyId"],
        "principal_mismatch": lambda: rec["use"]["principal"] != rec["approval"]["principal"],
        "event_phase_mismatch": lambda: (rec["use"]["event"], rec["use"]["phase"]) != (rec["approval"]["event"], rec["approval"]["phase"]),
        "payload_mismatch": lambda: not used_matches(rec, used),
        "approval_outside_validity": lambda: not validity(rec),
        "effect_already_closed": lambda: effect_closed(rec),
        "comparison_unavailable": lambda: rec["policyRelease"]["lookup"] != "ok",
        "release_not_served_at_decision": lambda: not served(rec),
    }
    for name in CHECKS:
        try:
            if checks[name]():
                return "deny", name
        except (KeyError, TypeError, ValueError, IndexError):
            return "deny", name
    return "allow", "bound"


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    pf = os.path.join(os.path.dirname(os.path.abspath(argv[1])), rec["use"]["payloadFile"])
    decision, reason = decide(rec, open(pf, "rb").read())
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
