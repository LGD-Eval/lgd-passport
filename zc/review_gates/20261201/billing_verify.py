#!/usr/bin/env python3
"""Independent verifier for suite execution-billing-finality/v1.

One attempt: execution outcome and bill are two axes settled separately. Own code;
fifteen checks in the order the contract states them.
Contract: <verifier> <case>/record.json --json -> {"decision","reason"}; exit 0 allow, 1 deny.
"""
import json, sys
from itertools import pairwise

CID = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/execution-billing-finality"
HOSTS = ("probityai.github.io", "probityai.org")
ALLOW, DENY = "allow", "deny"
EXEC = ("UNKNOWN", "SUCCEEDED", "FAILED", "NOT_DISPATCHED")
BILL = ("UNKNOWN", "FINAL", "CONFLICT")
DISP = ("RESERVED", "POSSIBLE", "NOT_DISPATCHED")
MONEY = ("availableMicroUsd", "heldMicroUsd", "knownSpendMicroUsd")
FLAGS = ("frozen", "unbounded")
STATE_KEYS = frozenset({*MONEY, *FLAGS, "billingFinality", "executionOutcome", "dispatchState"})
RETURN_KEYS = frozenset({"dispatchAllowed", "newEvent", "newlyFinalized", "newlyReserved",
                         "stateChanged"})
EXCEPTIONS = ("AdmissionDenied", "ConfigurationConflict", "EvidenceConflict",
              "EvidenceValidationError", "UnknownAttempt")
COMMANDS = ("cost", "dispatch", "invoice", "non_dispatch", "outcome", "reserve", "unknown")
BOUNDARIES = ("external_effect_established", "invoice_authenticity", "production_durability",
              "upstream_acceptance")
STATES = ("initial", "observed", "reopened", "end", "endReopened")


def canon_id(v):
    if isinstance(v, str):
        for h in HOSTS:
            p = f"https://{h}/"
            if v.startswith(p):
                return "https://probityai.github.io/" + v[len(p):]
    return v


def money(v):
    return type(v) is int and v >= 0


def state_ok(st):
    if not isinstance(st, dict) or not set(st) <= STATE_KEYS:
        return False
    return (all(money(st.get(k)) for k in MONEY)
            and all(type(st.get(k)) is bool for k in FLAGS)
            and st.get("executionOutcome") in EXEC and st.get("billingFinality") in BILL)


def step_ok(s):
    return (isinstance(s, dict) and s.get("cmd") in COMMANDS
            and not set(s) & {"expected", "expect_return", "raises"})


def action_ok(a):
    if not isinstance(a, dict) or set(a) != {"exception", "return", "state"}:
        return False
    r = a["return"]
    return ((a["exception"] is None or a["exception"] in EXCEPTIONS)
            and isinstance(r, dict) and set(r) <= RETURN_KEYS
            and all(type(v) is bool for v in r.values())
            and state_ok(a["state"]))


def scenario_ok(rec):
    sc = rec.get("scenario")
    if not isinstance(sc, dict) or set(sc) != {"budget", "id", "probes", "steps"}:
        return False
    return (money(sc["budget"]) and isinstance(sc["id"], str)
            and all(isinstance(sc[k], list) and all(step_ok(s) for s in sc[k])
                    for k in ("probes", "steps")))


def malformed(rec):
    if not isinstance(rec, dict) or not scenario_ok(rec):
        return True
    sc = rec["scenario"]
    for k in ("steps", "probes"):
        items = rec.get(k)
        if (not isinstance(items, list) or len(items) != len(sc[k])
                or not all(action_ok(a) for a in items)):
            return True
    return not all(state_ok(rec.get(k)) for k in STATES)


def states(rec):
    yield rec["initial"]
    for a in rec["steps"]:
        yield a["state"]
    yield rec["observed"]
    yield rec["reopened"]
    for a in rec["probes"]:
        yield a["state"]
    yield rec["end"]
    yield rec["endReopened"]


def actions(rec):
    before = rec["initial"]
    for step, a in zip(rec["scenario"]["steps"], rec["steps"]):
        yield step, a, before
        before = a["state"]
    before = rec["reopened"]
    for step, a in zip(rec["scenario"]["probes"], rec["probes"]):
        yield step, a, before
        before = a["state"]


def dispatch_missing(rec):
    return any(s.get("dispatchState") not in DISP for s in states(rec))


def boundary_dropped(rec):
    claims = rec.get("mustNotClaim")
    return (rec.get("externalEffect") != "NOT_EVALUATED" or not isinstance(claims, list)
            or len(claims) != len({json.dumps(c) for c in claims})
            or set(map(json.dumps, claims)) != set(map(json.dumps, BOUNDARIES)))


def reopen_changed(rec):
    return bool(rec["reopened"] != rec["observed"] or rec["endReopened"] != rec["end"])


def outcome_unobserved(rec):
    if rec["initial"]["executionOutcome"] != "UNKNOWN":
        return True
    seen = {"UNKNOWN"}
    for step, a, _ in actions(rec):
        if a["exception"] is None and step["cmd"] == "outcome":
            seen.add(str(step.get("value")))
        if a["exception"] is None and step["cmd"] == "non_dispatch":
            seen.add("NOT_DISPATCHED")
        if a["state"]["executionOutcome"] not in seen:
            return True
    return any(s["executionOutcome"] not in seen for s in states(rec))


def held_released(rec):
    reserved = rec["initial"]["heldMicroUsd"]
    return any(s["billingFinality"] == "UNKNOWN"
               and s["heldMicroUsd"] != max(0, reserved - s["knownSpendMicroUsd"])
               for s in states(rec))


def held_after_final(rec):
    return any(s["billingFinality"] == "FINAL" and s["heldMicroUsd"] != 0 for s in states(rec))


def redispatched(rec):
    return any(step["cmd"] == "dispatch" and step.get("attempt", "A") == "A"
               and a["return"].get("dispatchAllowed") is True
               and (before.get("dispatchState") != "RESERVED" or before["billingFinality"] != "UNKNOWN")
               for step, a, before in actions(rec))


def reserved_after_billing(rec):
    return any(s["billingFinality"] != "UNKNOWN" and s.get("dispatchState") == "RESERVED"
               for s in states(rec))


def replay_refinalized(rec):
    accepted = set()
    for step, a, _ in actions(rec):
        if step["cmd"] != "invoice" or "event" not in step:
            continue
        ev = json.dumps([step["event"], step.get("amount")])
        if ev in accepted and (a["return"].get("newEvent") is not False
                               or a["return"].get("newlyFinalized") is not False):
            return True
        if a["exception"] is None:
            accepted.add(ev)
    return False


def transitions(rec):
    return pairwise(states(rec))


def known_decreased(rec):
    return any(b["knownSpendMicroUsd"] < a["knownSpendMicroUsd"] for a, b in transitions(rec))


def billing_reversed(rec):
    for a, b in transitions(rec):
        if a["frozen"] and not b["frozen"]:
            return True
        if a["billingFinality"] == "CONFLICT" and b["billingFinality"] != "CONFLICT":
            return True
        if a["billingFinality"] == "FINAL" and not (
                b["billingFinality"] == "CONFLICT"
                or (b["billingFinality"] == "FINAL" and b["knownSpendMicroUsd"] == a["knownSpendMicroUsd"])):
            return True
    return False


def outcome_overwritten(rec):
    for a, b in transitions(rec):
        was, now = a["executionOutcome"], b["executionOutcome"]
        if was in {"SUCCEEDED", "FAILED"} and now != was:
            return True
        contradicted = now == "UNKNOWN" and b["billingFinality"] == "CONFLICT"
        if was == "NOT_DISPATCHED" and now != was and not contradicted:
            return True
    return False


CHECKS = (
    ("contract_id_missing", lambda r: "contractId" not in r),
    ("contract_id_unknown", lambda r: canon_id(r.get("contractId", CID)) != CID),
    ("record_malformed", malformed),
    ("dispatch_state_missing", dispatch_missing),
    ("claim_boundary_dropped", boundary_dropped),
    ("reopen_changed_state", reopen_changed),
    ("execution_outcome_without_observation", outcome_unobserved),
    ("held_released_before_final_billing", held_released),
    ("same_attempt_redispatched", redispatched),
    ("dispatch_state_reserved_after_billing", reserved_after_billing),
    ("invoice_replay_refinalized", replay_refinalized),
    ("known_spend_decreased", known_decreased),
    ("final_billing_reversed", billing_reversed),
    ("terminal_outcome_overwritten", outcome_overwritten),
    ("held_after_final_billing", held_after_final),
)


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"decision": DENY, "reason": "record_malformed"}))
        return 1
    try:
        rec = json.load(open(args[0]))
    except (ValueError, UnicodeDecodeError):
        print(json.dumps({"decision": DENY, "reason": "record_malformed"}))
        return 1
    if not isinstance(rec, dict):
        print(json.dumps({"decision": DENY, "reason": "record_malformed"}))
        return 1
    for name, f in CHECKS:
        try:
            bad = f(rec)
        except (KeyError, TypeError, ValueError, AttributeError):
            bad = True
        if bad:
            print(json.dumps({"decision": DENY, "reason": name}, separators=(",", ":")))
            return 1
    print(json.dumps({"decision": ALLOW, "reason": "finality_held"}, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
