#!/usr/bin/env python3
"""A verifier that stops at "the envelope looks like a receipt": required fields
present, signature object well formed, sig is 64 hex. No key set read for the
signature, no window, no revocation, no chain, no commitment."""
import json, os, sys
body = open(sys.argv[-1], "rb").read()
try:
    top = json.loads(body)
except ValueError:
    print(json.dumps({"verdict": "undecidable", "code": "not_envelope_shape"})); sys.exit(2)
if not isinstance(top, dict) or set(top) != {"payload", "signature"}:
    print(json.dumps({"verdict": "undecidable", "code": "not_envelope_shape"})); sys.exit(2)
p, s = top["payload"], top["signature"]
if not all(k in p for k in ("type", "issued_at", "issuer_id")) or not isinstance(s, dict):
    print(json.dumps({"verdict": "undecidable", "code": "missing_required_field"})); sys.exit(2)
sig = s.get("sig") or ""
try:
    good = len(bytes.fromhex(sig)) == 64
except ValueError:
    good = False
print(json.dumps({"verdict": "valid" if good else "invalid", "code": None}))
sys.exit(0 if good else 1)
