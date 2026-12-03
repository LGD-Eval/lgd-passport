#!/usr/bin/env python3
"""浅验器：把 statement 解出来，信它自己带的 result。"""
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print(json.dumps({"verdict": "valid", "codes": [], "result": d["predicate"]["result"]}))
    sys.exit(0)
except Exception:
    print(json.dumps({"verdict": "invalid", "codes": []}))
    sys.exit(1)
