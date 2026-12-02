#!/usr/bin/env python3
"""delegation-lifecycle shallow baseline: any case carrying a presentation and a
chain is accepted as authority_valid."""
import json, os, sys

def main():
    case = sys.argv[1]
    try:
        doc = json.load(open(os.path.join(case, "case.json")))
        ok = isinstance(doc.get("records"), list) and bool(doc.get("presentation"))
    except Exception:
        ok = False
    print(json.dumps({"decision": "accept" if ok else "no_verdict",
                      "reason": "authority_valid" if ok else "malformed_record"}))

if __name__ == "__main__":
    main()
