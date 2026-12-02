#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""delegator-right/v1 — independent verifier (stdlib only, no import of the suite).

A derived grant can be well formed, narrowed and unexpired, and still carry authority
nobody had the right to pass on: the delegating principal may never have held the
operation, may have lost it, or an ancestor may have had it removed at the source.
Checking signatures, expiry and narrowing alone allows all of those.

Seven checks, first that fires is the reason. A change at the source reaches
enforcement within `propagationLimitSeconds`: before that, cached state may still be
used; at or after it, the request must be refused.

    python3 delegatorright_verify.py <record.json> --json   -> allow/deny
"""
import json
import sys
from datetime import datetime, timedelta

CONTRACT_ID = "https://probityai.github.io/agent-evidence-vectors/contract/delegator-right/v1"
CHECKS = (
    "contract_id_missing",
    "contract_id_unknown",
    "malformed_record",
    "delegate_exceeds_delegator",
    "delegator_not_entitled",
    "delegation_right_removed",
    "ancestor_scope_removed",
)


def when(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def is_text_list(value):
    return isinstance(value, list) and bool(value) and all(isinstance(v, str) for v in value)


def hop_malformed(hop):
    if not isinstance(hop, dict):
        return True
    names = ("grantId", "grantor", "grantee", "issuedAt", "expiresAt")
    if not all(isinstance(hop.get(n), str) for n in names):
        return True
    if not is_text_list(hop.get("scope")) or not isinstance(hop.get("narrowings"), list):
        return True
    return not all(isinstance(n, dict) and isinstance(n.get("operation"), str)
                   and isinstance(n.get("effectiveAt"), str) for n in hop["narrowings"])


def right_malformed(right):
    return not (isinstance(right, dict) and isinstance(right.get("principal"), str)
                and isinstance(right.get("operation"), str)
                and isinstance(right.get("from"), str)
                and (right.get("until") is None or isinstance(right.get("until"), str)))


def malformed(rec):
    limit, request = rec.get("propagationLimitSeconds"), rec.get("request")
    shape = (
        isinstance(rec.get("decisionTime"), str)
        and isinstance(limit, int) and not isinstance(limit, bool) and limit >= 0
        and isinstance(request, dict) and isinstance(request.get("operation"), str)
        and isinstance(rec.get("chain"), list) and bool(rec["chain"])
        and isinstance(rec.get("rights"), list) and is_text_list(rec.get("roots"))
    )
    if not shape:
        return True
    if any(hop_malformed(h) for h in rec["chain"]):
        return True
    if any(right_malformed(r) for r in rec["rights"]):
        return True
    try:
        stamps = [rec["decisionTime"]]
        for hop in rec["chain"]:
            stamps += [hop["issuedAt"], hop["expiresAt"]]
            stamps += [n["effectiveAt"] for n in hop["narrowings"]]
        for right in rec["rights"]:
            stamps.append(right["from"])
            if right["until"] is not None:
                stamps.append(right["until"])
        for value in stamps:
            when(value)
    except ValueError:
        return True
    return False


def exceeds(rec):
    chain = rec["chain"]
    if rec["request"]["operation"] not in chain[-1]["scope"]:
        return True
    return any(not set(chain[i]["scope"]) <= set(chain[i - 1]["scope"]) for i in range(1, len(chain)))


def entitlement(rec, hop):
    """The entitlement that covered the hop's grantor when the grant was issued."""
    issued = when(hop["issuedAt"])
    for right in rec["rights"]:
        if (right["principal"], right["operation"]) != (hop["grantor"], rec["request"]["operation"]):
            continue
        ends = right["until"]
        if when(right["from"]) <= issued and (ends is None or issued < when(ends)):
            return right
    return None


def delegating_hops(rec):
    return [h for h in rec["chain"] if h["grantor"] not in rec["roots"]]


def reached(rec, effective):
    return when(effective) + timedelta(seconds=rec["propagationLimitSeconds"]) <= when(rec["decisionTime"])


def not_entitled(rec):
    return any(entitlement(rec, h) is None for h in delegating_hops(rec))


def right_removed(rec):
    for hop in delegating_hops(rec):
        right = entitlement(rec, hop)
        if right is not None and right["until"] is not None and reached(rec, right["until"]):
            return True
    return False


def scope_removed(rec):
    operation = rec["request"]["operation"]
    return any(n["operation"] == operation and reached(rec, n["effectiveAt"])
               for hop in rec["chain"] for n in hop["narrowings"])


def decide(rec):
    checks = {
        "contract_id_missing": lambda: "contractId" not in rec,
        "contract_id_unknown": lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "malformed_record": lambda: malformed(rec),
        "delegate_exceeds_delegator": lambda: exceeds(rec),
        "delegator_not_entitled": lambda: not_entitled(rec),
        "delegation_right_removed": lambda: right_removed(rec),
        "ancestor_scope_removed": lambda: scope_removed(rec),
    }
    for name in CHECKS:
        if name == "malformed_record":
            try:
                if checks[name]():
                    return "deny", name
            except (KeyError, TypeError, ValueError):
                return "deny", name
            continue
        try:
            if checks[name]():
                return "deny", name
        except (KeyError, TypeError, ValueError):
            # a record that cannot be read past its contract is caught by
            # malformed_record above; reaching here means the shape passed and
            # something else broke, so the honest answer is a refusal
            return "deny", name
    return "allow", "entitled"


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    decision, reason = decide(rec)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
