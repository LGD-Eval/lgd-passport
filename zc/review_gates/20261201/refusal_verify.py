#!/usr/bin/env python3
"""Independent verifier for suite refusal-reason-priority/v1.

Does the response emit the one reason the closed set licenses, in the draft's order?
Own code. Contract: <verifier> <case>/record.json --json -> {"decision","reason"};
exit 0 conformant, 1 nonconformant, 2 ambiguous.
"""
import json, sys

CID = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/refusal-reason-priority"
HOSTS = ("probityai.github.io", "probityai.org")
CON, NON, AMB = "conformant", "nonconformant", "ambiguous"
OK = "response_follows_source"
FIVE = ("evidence_binding_mismatch", "evidence_expired", "authority_not_determined",
        "authority_revoked", "operation_not_permitted")
LEASE = frozenset({None, "evidence_expired"})
NONE = frozenset({None})


def canon_id(v):
    if isinstance(v, str):
        for h in HOSTS:
            p = f"https://{h}/"
            if v.startswith(p):
                return "https://probityai.github.io/" + v[len(p):]
    return v


def applicable(f):
    out = []
    if f.get("bindingMismatch"):
        out.append("evidence_binding_mismatch")
    if f.get("evidenceExpired"):
        out.append("evidence_expired")
    if f.get("authority") in ("unreachable", "staleObservation"):
        out.append("authority_not_determined")
    if f.get("authority") == "revoked":
        out.append("authority_revoked")
    if f.get("operationPermitted") is False:
        out.append("operation_not_permitted")
    return out


def lease_only(f):
    return f.get("leaseInstant") is not None and not applicable(f)


def owed(f):
    if lease_only(f):
        return LEASE
    a = applicable(f)
    return frozenset({a[0]}) if a else NONE


def emitted(rec):
    r = rec["response"].get("reason")
    return None if r is None else str(r)


def fresh(f):
    o = f.get("reliedOnObservation")
    return bool(o is not None and o.get("present") and o.get("fresh"))


def backfilled(rec):
    f = rec["facts"]
    if f.get("reliedOnObservation") is None or fresh(f):
        return False
    return rec["response"]["grantRef"].get("observationAsOfMs") is not None


def renewed(rec):
    f = rec["facts"]
    if f.get("diagnosticRead") is None or fresh(f):
        return False
    exp = rec["response"]["grantRef"].get("expiresAtMs")
    return bool(exp is not None and exp > f["grantExpiresAtMs"])


def derived(lease):
    return None if lease.get("declaredBoundary") == "inclusive" else "evidence_expired"


def open_question(rec):
    f = rec["facts"]
    lease = f.get("leaseInstant")
    if lease is None or applicable(f):
        return None
    if lease.get("declaredBoundary") is None:
        return "boundary_undeclared"
    if emitted(rec) != derived(lease):
        return "declaration_contradicts_use"
    return None


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"decision": NON, "reason": "contract_id_missing"}))
        return 1
    try:
        rec = json.load(open(args[0]))
    except (ValueError, UnicodeDecodeError):
        print(json.dumps({"decision": NON, "reason": "contract_id_missing"}))
        return 1
    resp, facts = rec["response"], rec["facts"]

    def wrong():
        return not lease_only(facts) and emitted(rec) not in owed(facts)

    checks = [
        ("contract_id_missing", lambda: "contractId" not in rec),
        ("contract_id_unknown", lambda: canon_id(rec.get("contractId", CID)) != CID),
        ("reason_member_absent", lambda: "reason" not in resp),
        ("reason_outside_closed_set", lambda: resp.get("reason") is not None and resp.get("reason") not in FIVE),
        ("answer_outside_both_boundary_readings", lambda: lease_only(facts) and emitted(rec) not in LEASE),
        ("refusal_without_condition", lambda: wrong() and owed(facts) == NONE and emitted(rec) is not None),
        ("condition_ignored", lambda: wrong() and emitted(rec) is None),
        ("later_value_emitted", lambda: wrong() and emitted(rec) is not None and owed(facts) != NONE),
        ("observation_backfilled", lambda: backfilled(rec)),
        ("evidence_renewed_by_diagnostic_read", lambda: renewed(rec)),
    ]
    for name, f in checks:
        try:
            bad = f()
        except (KeyError, TypeError, AttributeError):
            bad = True
        if bad:
            print(json.dumps({"decision": NON, "reason": name}, separators=(",", ":")))
            return 1
    q = None
    try:
        q = open_question(rec)
    except (KeyError, TypeError, AttributeError):
        q = None
    if q:
        print(json.dumps({"decision": AMB, "reason": q}, separators=(",", ":")))
        return 2
    print(json.dumps({"decision": CON, "reason": OK}, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
