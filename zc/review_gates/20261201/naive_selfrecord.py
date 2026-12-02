#!/usr/bin/env python3
"""A verifier that reads the record's own assertions and requires no signature any
observation would carry: required members present and signature strings spelled
right is treated as verified. Five attacks landed exactly here."""
import json, re, sys
args=[a for a in sys.argv[1:] if not a.startswith("--")]
body=open(args[-1],"rb").read()
HEX=re.compile(r"[0-9a-fA-F]{64}")
try:
    st=json.loads(body)
except ValueError:
    print(json.dumps({"decision":"malformed","reason":"record-malformed","reasons":["record-malformed"]})); sys.exit(2)
p=st.get("predicate") or {}
need=("recordId","sessionId","hashAlgorithm","attestingKey","selfSigners","turns","memoryReads","ledgers","fields","doesNotAssert","issuedAt")
ok=all(k in p for k in need) and all(HEX.fullmatch(str((t.get("attestedBy") or {}).get("keyid",""))) is not None for t in p.get("turns") or [])
print(json.dumps({"decision":"valid" if ok else "invalid","reason":None,"reasons":[]}))
sys.exit(0 if ok else 1)
