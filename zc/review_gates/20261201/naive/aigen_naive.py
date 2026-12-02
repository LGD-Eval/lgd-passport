#!/usr/bin/env python3
"""浅验器：信封形状对就收，不算一个摘要、不验一个签名。"""
import json, sys
a = sys.argv[1:]
doc = json.load(open(a[0], "rb"))
ok = isinstance(doc, dict) and doc.get("payload_type") == "application/vnd.in-toto+json" and isinstance(doc.get("statement"), dict)
print(json.dumps({"verdict": "valid" if ok else "invalid", "mode": "attest-only"}))
sys.exit(0 if ok else 1)
