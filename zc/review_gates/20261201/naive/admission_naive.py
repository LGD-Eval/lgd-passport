#!/usr/bin/env python3
"""浅验器：只要 statement 能解出 predicate 就准入。"""
import json, sys
try:
    json.load(open(sys.argv[1]))
    print(json.dumps({"admitted": True, "policyCodes": []}))
    sys.exit(0)
except Exception:
    print(json.dumps({"admitted": False, "policyCodes": []}))
    sys.exit(1)
