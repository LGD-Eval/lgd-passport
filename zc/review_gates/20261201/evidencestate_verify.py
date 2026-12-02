#!/usr/bin/env python3
"""evidencestate_verify.py — an external verifier for evidence-state/v1.

Contract: evidencestate_verify.py <record.json> --json
stdout: one JSON object with ``decision`` and ``reason`` (plus the derived code);
exit 0 allow / 1 deny / 2 cannot judge.

The vocabulary orders nine codes from silence (ES0) to a requested restart (ES8).
Each code has an observable entry condition and a record's state is the **highest**
code whose condition its observations meet. A declared code is checked against that
derivation in a fixed order, and the first failing check is the answer.

No corpus code is imported; the ladder and the eight checks are implemented here.
"""
import json, sys

CONTRACT_ID = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/evidence-state"
STATES = ("ES0", "ES1", "ES2", "ES3", "ES4", "ES5", "ES6", "ES7", "ES8")
TOP = ("assessedAt", "contractId", "evidenceState", "observations", "recordId", "system")
FLAGS = ("containmentRecorded", "containmentVerified", "coverageMeasured",
         "externalEffectsConfirmed", "pathwayIdentified", "propagationObserved",
         "restartRequested", "scopeBounded")
OBSERVATIONS = ("anomaliesRecorded", "changeThreshold") + FLAGS


def count(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def malformed(rec):
    if set(rec) != set(TOP):
        return True
    if not all(isinstance(rec.get(k), str) and rec.get(k)
               for k in ("assessedAt", "evidenceState", "recordId", "system")):
        return True
    seen = rec.get("observations")
    if not isinstance(seen, dict) or set(seen) != set(OBSERVATIONS):
        return True
    threshold = seen["changeThreshold"]
    return (not count(seen["anomaliesRecorded"])
            or not (threshold is None or (count(threshold) and threshold >= 1))
            or not all(isinstance(seen[f], bool) for f in FLAGS))


def inconsistent(seen):
    return bool((seen["pathwayIdentified"] and not seen["propagationObserved"])
                or (seen["propagationObserved"] and seen["anomaliesRecorded"] == 0)
                or (seen["containmentVerified"] and not seen["containmentRecorded"]))


def derive(seen):
    threshold = seen["changeThreshold"]
    ladder = (
        ("ES8", seen["containmentRecorded"] and seen["restartRequested"]),
        ("ES7", seen["externalEffectsConfirmed"]),
        ("ES6", seen["scopeBounded"] and seen["containmentVerified"]),
        ("ES5", seen["pathwayIdentified"]),
        ("ES4", seen["propagationObserved"]),
        ("ES3", threshold is not None and seen["anomaliesRecorded"] >= threshold),
        ("ES2", seen["anomaliesRecorded"] >= 1),
        ("ES1", seen["coverageMeasured"]),
    )
    for code, holds in ladder:
        if holds:
            return code
    return "ES0"


def rank(code):
    return STATES.index(code) if code in STATES else -1


def judge(path):
    try:
        with open(path, "rb") as f:
            rec = json.loads(f.read().decode("utf-8"))
    except Exception:
        return "deny", "record_malformed", {}
    if not isinstance(rec, dict):
        return "deny", "record_malformed", {}
    if "contractId" not in rec:
        return "deny", "contract_id_missing", {}
    if not isinstance(rec["contractId"], str):
        return "deny", "record_malformed", {}
    if rec["contractId"] != CONTRACT_ID:
        return "deny", "contract_id_unknown", {}
    if malformed(rec):
        return "deny", "record_malformed", {}
    declared = rec["evidenceState"]
    seen = rec["observations"]
    derived_code = derive(seen)
    extra = {"declaredState": declared, "derivedState": derived_code, "system": rec["system"]}
    if declared not in STATES:
        return "deny", "evidence_state_unregistered", extra
    if inconsistent(seen):
        return "deny", "observations_inconsistent", extra
    if declared == "ES1" and derived_code == "ES0":
        return "deny", "clean_without_coverage", extra
    if rank(declared) > rank(derived_code):
        return "deny", "evidence_state_unsupported", extra
    if rank(declared) < rank(derived_code):
        return "deny", "evidence_state_understated", extra
    return "allow", "state_supported", extra


def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"error": "usage: evidencestate_verify.py <record.json> --json"}))
        return 2
    decision, reason, extra = judge(args[0])
    out = {"decision": decision, "reason": reason}
    out.update(extra)
    print(json.dumps(out, ensure_ascii=False))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
