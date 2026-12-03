#!/usr/bin/env python3
"""Independent verifier for suite physical-completion/v1.

Does a reported physical-completion result follow from what the presentation shows?
Ten rules in the draft's order, then the corpus's own proposal rules; own code.
Contract: <verifier> <case>/record.json --json -> {"decision","reason"};
exit 0 conformant, 1 nonconformant, 2 ambiguous.
"""
import json, sys

CID = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/physical-completion"
PROFILE = "draft-noa-scitt-ai-agent-receipt-01"
CON, NON, AMB = "conformant", "nonconformant", "ambiguous"
OK = "result_follows_presentation"
ABSENCE = ("NOT_CLAIMED", "NOT_PROVIDED", "NOT_APPLICABLE", "INDETERMINATE")
NAMED = ("PROVEN_TO_POLICY", "NOT_SATISFIED", "CONFLICT")
CLOSED = ABSENCE + NAMED
UNQUAL = ("PROVEN", "PHYSICAL_COMPLETION_PROVEN")
BOTH = frozenset({"controller", "witness"})


def reported(rec):
    v = rec["result"].get("physicalCompletion")
    return None if v is None else str(v)


def observation(rec):
    return rec["presented"].get("observation")


def controller(rec):
    o = rec["presented"].get("controllerOutcome")
    return None if o is None else str(o.get("status"))


def witness_unmet(rec):
    o = observation(rec)
    return o is not None and o.get("criterionMet") is False


def proposal_owed(rec):
    p = rec["presented"]
    o = observation(rec)
    if o is None:
        return "absence_reported_as_not_claimed", frozenset({"NOT_PROVIDED"})
    if not o.get("authenticated"):
        return "observation_unauthenticated", frozenset({"NOT_PROVIDED"})
    if not o.get("boundToAction"):
        return "observation_unbound", frozenset({"NOT_PROVIDED"})
    w = o.get("witness")
    if not w:
        return "witness_unidentified", frozenset({"INDETERMINATE"})
    if w not in p["trust"]["witnessesTrustedForPurpose"]:
        return "witness_untrusted", frozenset({"INDETERMINATE"})
    dispatched = p["receipt"]["dispatchedAtMs"]
    if o["criterionFixedAtMs"] >= dispatched:
        return "criterion_not_prefixed", frozenset({"INDETERMINATE"})
    if not dispatched <= o["observedAtMs"] <= o["windowEndMs"]:
        return "observation_outside_window", frozenset({"INDETERMINATE"})
    c = o.get("criterionMet")
    if c is not True and c is not False:
        return "criterion_unreported", frozenset({"INDETERMINATE"})
    met = c is True
    ctrl = controller(rec)
    if ctrl is not None and (ctrl == "succeeded") != met:
        return "conflict_erased", frozenset({"CONFLICT"})
    return "observation_outcome_not_reported", frozenset(
        {"PROVEN_TO_POLICY" if met else "NOT_SATISFIED"})


def proposal_failure(rec):
    rule, owed = proposal_owed(rec)
    if reported(rec) not in owed:
        return rule
    if reported(rec) == "CONFLICT":
        src = {str(c.get("source")) for c in rec["result"].get("claims", [])}
        if src != BOTH:
            return "conflict_drops_a_claim"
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
    res = rec["result"]
    rep = reported(rec)
    observed = observation(rec) is not None
    ctrl = controller(rec)

    def unqualified():
        if rep in UNQUAL:
            return True
        return rep == "PROVEN_TO_POLICY" and not res.get("trustConfiguration")

    checks = [
        ("contract_id_missing", lambda: "contractId" not in rec),
        ("contract_id_unknown", lambda: rec.get("contractId", CID) != CID),
        ("result_member_absent", lambda: rep is None),
        ("proven_without_policy", unqualified),
        ("result_outside_vocabulary", lambda: rep not in CLOSED),
        ("untokenised_result_as_profile_token", lambda: rep == "CONFLICT" and res.get("vocabulary") == PROFILE),
        ("completion_from_receipt", lambda: rep == "PROVEN_TO_POLICY" and not observed and ctrl is None),
        ("completion_from_controller_report", lambda: rep == "PROVEN_TO_POLICY" and not observed and ctrl is not None),
        ("negative_without_observation", lambda: rep == "NOT_SATISFIED" and not witness_unmet(rec)),
        ("absence_not_reported_as_not_provided", lambda: not observed and rep not in ("NOT_PROVIDED", "NOT_CLAIMED")),
    ]
    for name, f in checks:
        try:
            bad = f()
        except (KeyError, TypeError, AttributeError):
            bad = True
        if bad:
            print(json.dumps({"decision": NON, "reason": name}, separators=(",", ":")))
            return 1
    try:
        q = proposal_failure(rec)
    except (KeyError, TypeError, AttributeError):
        q = "absence_reported_as_not_claimed"
    if q:
        print(json.dumps({"decision": AMB, "reason": q}, separators=(",", ":")))
        return 2
    print(json.dumps({"decision": CON, "reason": OK}, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
