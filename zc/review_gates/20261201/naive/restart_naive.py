#!/usr/bin/env python3
"""Baseline reader: an in-toto Statement v1 with a predicate and a subject is
treated as a well-formed record. It never reads a clock, a role, a population,
an evidence slot, a count or a predecessor."""
import argparse, json, os, sys
p = argparse.ArgumentParser(); p.add_argument("--record"); p.add_argument("--bundle"); p.add_argument("--json", action="store_true")
a = p.parse_args()
ok = True
if a.record:
    try:
        s = json.load(open(a.record))
        ok = s.get("_type") == "https://in-toto.io/Statement/v1" and isinstance(s.get("predicate"), dict) and bool(s.get("subject"))
    except Exception:
        ok = False
else:
    ok = any(n.endswith(".json") for n in os.listdir(a.bundle))
FAMILY = {"incident-action-authorization": "authorization-recorded",
          "revocation-sweep": "sweep-recorded", "re-enable-decision": "decision-recorded",
          "joint-authority": "assignment-recorded",
          "revocation-boundary": "boundary-recorded"}
reason = "statement-malformed"
if ok:
    reason = "bundle-consistent" if a.bundle else FAMILY.get(
        json.load(open(a.record))["predicateType"].rsplit("/", 1)[-1], "statement-malformed")
print(json.dumps({"verdict": "accept" if ok else "reject", "reason": reason}))
