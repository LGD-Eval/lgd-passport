#!/usr/bin/env python3
"""浅验器：读格式与记录自己声明的 state，不重算任何判据。

一个只看"记录说自己是 pass"的读器能对上的比例，就是本套件把它挡回去的份额。
"""
import json, sys
a = sys.argv[1:]
doc = json.load(open(a[0], "rb"))
rec = doc.get("record") or {}
ok = rec.get("format") == "public-agent-conformance/intake-record/v2" and rec.get("state") == "pass"
print(json.dumps({"verdict": "accept" if ok else "reject", "rejects": []}))
sys.exit(0 if ok else 1)
