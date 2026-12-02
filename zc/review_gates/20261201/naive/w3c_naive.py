#!/usr/bin/env python3
"""w3c-report shallow baseline: a document that declares the format, carries a
checks array whose states are in the five-state vocabulary and has a roll-up is
accepted; no row, no recompute, no digest."""
import json, sys


def main():
    doc = json.load(open(sys.argv[1]))
    subject = doc.get("subject") or {}
    st = doc.get("subjectType")
    out = {"verdict": "accept", "rejects": [], "cause": None}
    if st == "report":
        ok = subject.get("format") == "public-agent-conformance/report/v0.1" \
            and isinstance(subject.get("checks"), list) \
            and isinstance(subject.get("roll-up"), dict)
        states = {"pass", "fail", "inconclusive", "not-exercised", "void"}
        ok = ok and all(c.get("state") in states for c in subject["checks"] if isinstance(c, dict))
    else:
        ok = isinstance(subject, dict) and bool(subject)
    if not ok:
        out["verdict"] = "reject"
    print(json.dumps(out))


if __name__ == "__main__":
    main()
