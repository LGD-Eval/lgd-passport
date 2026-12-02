#!/usr/bin/env python3
"""浅验器：解得出 COSE_Sign1 就判有效，签名、链、时钟、编码一概不查。"""
import json, sys
sys.path.insert(0, __file__.rsplit('/', 2)[0])
import cbor
case = json.load(open(sys.argv[1]))
hexes = []
for k in ("candidate", "checkpoint"):
    if k in case:
        hexes = [case[k]]
if "candidates" in case:
    hexes = case["candidates"]
ok = False
for h in hexes:
    try:
        t = cbor.loads(bytes.fromhex(h))
        ok = ok or (isinstance(t, cbor.Tag) and t.tag == 18)
    except Exception:
        pass
print(json.dumps({"verdict": "valid" if ok else "malformed", "codes": []}))
