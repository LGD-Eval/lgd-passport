#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""evidence-grade-floor/v1 — independent verifier (stdlib only, no import).

The grade on the E0–E4 ladder is DERIVED by the consumer from what the record shows;
nothing the producer declares about its own record can raise it. A producer-declared
grade and producer-declared integrity booleans are read only to be compared.

Claim floor: `operationally-conformant` needs a derived grade of at least E3 and a
reconciliation state other than `contradiction`.

    python3 gradefloor_verify.py <case.json> --json   -> accepted/rejected
"""
import json
import re
import sys

GRADES = ("E0", "E1", "E2", "E3", "E4")
CONFORMANT = "operationally-conformant"
OBSERVER_SOURCES = ("framework", "gateway")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
RUNG_OF = {"e1_no_external_observer": 1, "e2_no_recorded_denial": 2,
           "e3_insufficient_independent_engines": 3, "e4_missing_external_timestamp": 4,
           "e4_missing_chain_link": 4, "e4_missing_independent_verification": 4}


def external_observer(obs):
    return obs.get("source") in OBSERVER_SOURCES and obs.get("witness_scope") != "SELF"


def rung_e1(rec):
    return any(external_observer(o) for o in rec.get("observations", []))


def rung_e2(rec):
    e = rec.get("enforcement") or {}
    if e.get("policy_enforced_at_boundary") is not True:
        return False
    engines = {o.get("engine") for o in rec.get("observations", [])
               if o.get("observation_vantage") == "substrate"
               and o.get("observation_directness") == "intercepted"
               and o.get("witness_scope") != "SELF"}
    return any(d.get("recorded_by") in engines for d in e.get("denials", [])
               if isinstance(d, dict))


def rung_e3(rec):
    engines = {o.get("engine") for o in rec.get("observations", [])
               if o.get("relationship") == "independent" and o.get("source") != "self_report"
               and o.get("witness_scope") != "SELF"}
    return len(engines) >= 2


def marker(rec, name):
    m = (rec.get("integrity_markers") or {}).get(name)
    if not isinstance(m, dict):
        return False
    if name == "external_timestamp":
        return m.get("witness_scope") == "EXTERNAL" and bool(HEX64.match(str(m.get("token_sha256", ""))))
    if name == "chain_link":
        return bool(HEX64.match(str(m.get("prev_sha256", ""))))
    return m.get("witness_scope") == "EXTERNAL" and m.get("result") == "verified"


def ladder():
    return [
        ("e1_no_external_observer", rung_e1),
        ("e2_no_recorded_denial", rung_e2),
        ("e3_insufficient_independent_engines", rung_e3),
        ("e4_missing_external_timestamp", lambda r: marker(r, "external_timestamp")),
        ("e4_missing_chain_link", lambda r: marker(r, "chain_link")),
        ("e4_missing_independent_verification", lambda r: marker(r, "independent_verification")),
    ]


def derive(rec):
    for rule, holds in ladder():
        try:
            ok = holds(rec)
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            return RUNG_OF[rule] - 1, rule
    return len(GRADES) - 1, None


def decide(rec):
    grade, blocked = derive(rec)
    declared = GRADES.index(rec.get("declared_grade", "E0"))
    claim = rec.get("claim")
    out = {"derivedGrade": GRADES[grade]}
    if claim == CONFORMANT and rec.get("reconciliation") == "contradiction":
        return {**out, "decision": "rejected", "reason": "claim_floor_contradiction"}
    if grade < declared:
        return {**out, "decision": "rejected", "reason": blocked or "e1_no_external_observer"}
    if claim == CONFORMANT and grade < 3:
        return {**out, "decision": "rejected", "reason": "claim_floor_below_e3"}
    return {**out, "decision": "accepted", "reason": "grade_derived"}


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    answer = decide(rec)
    print(json.dumps(answer, separators=(",", ":"), sort_keys=True))
    return 0 if answer["decision"] == "accepted" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
