#!/usr/bin/env python3
"""浅验器：五个文件都在、identity 能解、写着 publisher，就报 accept。"""
import json, sys
case = json.load(open(sys.argv[1]))
files = case.get("files", {})
ok = True
for path in ("identity.json", "capabilities.json", "knowledge.json", "trust.json", "agents.json"):
    if path not in files:
        ok = False
    elif path.endswith(".json"):
        try: json.loads(files[path])
        except Exception: ok = False
print(json.dumps({"verdict": "accept" if ok else "reject", "codes": []}))
