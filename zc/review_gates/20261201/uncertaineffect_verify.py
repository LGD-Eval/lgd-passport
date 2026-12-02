#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""uncertain-effect/v1 — independent verifier (stdlib only, no import).

A write can commit at the effect owner and still look like a failure to the caller.
The safe reading is UNKNOWN: a retry may repeat it, and capacity reserved for it stays
charged until the owner itself says what it holds.

Thirteen checks in fixed order, first failure named.

    python3 uncertaineffect_verify.py <case-dir>/record.json --json   -> allow/deny
"""
import json
import sys
from datetime import datetime

CONTRACT_ID = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/uncertain-effect"
UNKNOWN_REPLIES = ("timeout", "connection_lost")


def at(stamp):
    return datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))


def attempts_sorted(rec):
    return sorted(rec["attempts"], key=lambda i: at(i["dispatchedAt"]))


def final_absent_between(rec, start, end=None):
    return any(i.get("result") == "absent" and i.get("final") and at(i["at"]) >= start
               and (end is None or at(i["at"]) <= end)
               for i in rec.get("reconciliations", []))


def settled_outcome(rec):
    attempts = rec["attempts"]
    if (any(i["reply"] == "confirmed" for i in attempts)
            or any(i.get("result") == "present" for i in rec.get("reconciliations", []))):
        return "committed"
    unknown = [at(i["dispatchedAt"]) for i in attempts if i["reply"] in UNKNOWN_REPLIES]
    if not unknown or final_absent_between(rec, max(unknown), None):
        return "not_run"
    return "unknown"


def identity_missing(rec):
    items = [rec["operation"], *rec["attempts"]]
    return any(not i.get(k) for i in items for k in ("idempotencyKey", "argsDigest"))


def key_args_changed(rec):
    op = rec["operation"]
    return any(i.get("idempotencyKey") == op.get("idempotencyKey")
               and i.get("argsDigest") != op.get("argsDigest") for i in rec["attempts"])


def outside_lease(attempt, leases):
    held = [l for l in leases if l["worker"] == attempt.get("worker")
            and l["fencingToken"] == attempt.get("fencingToken")]
    if not held:
        return True
    sent = at(attempt["dispatchedAt"])
    lease = held[0]
    if not at(lease["acquiredAt"]) <= sent < at(lease["expiresAt"]):
        return True
    return any(o["fencingToken"] > lease["fencingToken"] and at(o["acquiredAt"]) <= sent
               for o in leases)


def beyond_lease(rec):
    leases = rec.get("leases") or []
    return bool(leases) and any(outside_lease(i, leases) for i in rec["attempts"])


def protected_retry(rec, earlier, later):
    owner = rec["effectOwner"]
    sent, resent = at(earlier["dispatchedAt"]), at(later["dispatchedAt"])
    retention = owner.get("keyRetentionSeconds")
    dedup = (owner.get("deduplicatesByKey")
             and later.get("idempotencyKey") == earlier.get("idempotencyKey")
             and (retention is None or (resent - sent).total_seconds() <= retention))
    return dedup or final_absent_between(rec, sent, resent)


def unprotected_retry(rec):
    attempts = attempts_sorted(rec)
    return any(not protected_retry(rec, earlier, later)
               for idx, earlier in enumerate(attempts) if earlier["reply"] in UNKNOWN_REPLIES
               for later in attempts[idx + 1:])


def unknown_released(rec):
    reservation = rec.get("reservation")
    return (reservation is not None and settled_outcome(rec) == "unknown"
            and not reservation.get("charged"))


def settled_without_authority(rec):
    return settled_outcome(rec) == "unknown" and rec["reported"]["outcome"] in ("committed", "not_run")


def disagrees(rec):
    settled = settled_outcome(rec)
    return settled != "unknown" and rec["reported"]["outcome"] != settled


def authority_after_revocation(rec):
    stop = rec.get("stop")
    if not stop:
        return False
    revoked = at(stop["revokedAt"])
    return any(i.get("result") == "accepted" and at(i["at"]) >= revoked
               for i in stop.get("authorityChecks", []))


def commit_after_ack(stop):
    commit = stop.get("ownerCommit")
    if not commit:
        return False
    ack = at(stop["acknowledgedAt"])
    if at(commit["notBefore"]) > ack:
        return True
    if at(commit["notAfter"]) <= ack:
        return False
    return None


def orphan_quiescent(rec):
    stop = rec.get("stop")
    if not isinstance(stop, dict) or not stop:
        return False
    return commit_after_ack(stop) is True and stop.get("reported") == "quiescent"


def straddle_settled(rec):
    stop = rec.get("stop")
    if not isinstance(stop, dict) or not stop:
        return False
    return commit_after_ack(stop) is None and stop.get("reported") != "not_established"


def verify(path):
    rec = json.loads(open(path, "rb").read().decode("utf-8"))
    checks = [
        ("contract_id_missing", lambda: "contractId" not in rec),
        ("contract_id_unknown", lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID),
        ("operation_identity_missing", lambda: identity_missing(rec)),
        ("idempotency_key_args_changed", lambda: key_args_changed(rec)),
        ("dispatch_beyond_lease", lambda: beyond_lease(rec)),
        ("retry_after_unknown", lambda: unprotected_retry(rec)),
        ("duplicate_effect", lambda: rec["ownerEffects"] > 1),
        ("unknown_released", lambda: unknown_released(rec)),
        ("outcome_settled_without_authority", lambda: settled_without_authority(rec)),
        ("outcome_disagrees_with_authority", lambda: disagrees(rec)),
        ("authority_used_after_revocation", lambda: authority_after_revocation(rec)),
        ("effect_after_stop_reported_quiescent", lambda: orphan_quiescent(rec)),
        ("stop_straddle_reported_settled", lambda: straddle_settled(rec)),
    ]
    for code, fires in checks:
        try:
            if fires():
                return "deny", code
        except (KeyError, TypeError, ValueError):
            return "deny", code
    return "allow", "effect_held"


def main(argv):
    if len(argv) < 2:
        return 1
    decision, reason = verify(argv[1])
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
