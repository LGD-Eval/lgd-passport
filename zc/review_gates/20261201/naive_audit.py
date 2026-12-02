#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A shallow audit-record verifier, kept to show what the full one adds.

It checks the envelope parses, the payload is an in-toto Statement, and the
seventeen members are present. It does not recompute one digest, does not derive
one field, and does not check one date.
"""
import base64, json, sys

TOP = ("recordId", "tier", "hashAlgorithm", "agent", "delegation", "resource", "decision",
       "effect", "agreement", "correlation", "posture", "remediation", "observation",
       "fieldEvidence", "doesNotAssert", "issuedAt", "evaluation")
PT = "application/vnd.in-toto+json"


def main(argv):
    member = argv[0]
    with open(member, "rb") as f:
        raw = f.read()
    try:
        env = json.loads(raw)
        if not isinstance(env, dict) or env.get("payloadType") != PT:
            raise ValueError
        st = json.loads(base64.b64decode(env["payload"], validate=True))
        if not isinstance(st, dict) or not isinstance(st.get("predicate"), dict):
            raise ValueError
    except Exception:
        print(json.dumps({"decision": "malformed", "codes": ["envelope-unreadable"]}))
        return 0
    pred = st["predicate"]
    missing = [m for m in TOP if m not in pred]
    if missing:
        print(json.dumps({"decision": "malformed", "codes": ["member-missing"]}))
        return 0
    print(json.dumps({"decision": "valid", "codes": [], "tier": pred.get("tier")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
