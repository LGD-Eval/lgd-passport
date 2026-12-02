#!/usr/bin/env python3
"""浅验器：行摘要对得上就说全绿，不查边界、不查前缀、不查平台。"""
import hashlib, json, sys
a = sys.argv[1:]
kw = dict(zip([x.lstrip('-') for x in a[::2]], a[1::2]))
raw = open(kw['stream'], 'rb').read()
side = json.load(open(kw['sidecar']))['line_sha256']
lines = raw.split(b'\n')
if raw.endswith(b'\n'):
    lines = lines[:-1]
lines = [l if i == len(lines) - 1 and not raw.endswith(b'\n') else l + (b'' if raw.endswith(b'\n') else b'\n') if False else (l + b'\n' if i < len(lines) - 1 or raw.endswith(b'\n') else l) for i, l in enumerate(lines)]
ok = len(side) == len(lines) and all(hashlib.sha256(l).hexdigest() == side[i] for i, l in enumerate(lines))
print(json.dumps({"outcome": "VERIFY OK" if ok else "VERIFY FAILED", "exit": 0 if ok else 1, "stopReason": None if ok else "digest-mismatch"}))
sys.exit(0 if ok else 1)
