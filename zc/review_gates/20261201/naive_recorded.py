#!/usr/bin/env python3
"""A verifier that checks the digest list against the files and stops there: no
pin on the list itself, no unlisted file, no OpenTimestamps binding, no block header."""
import hashlib, json, re, sys, os
LINE=re.compile(rb"^([0-9a-f]{64}) [ *](.+)$")
d=os.path.join(*[a for a in sys.argv[1:] if not a.startswith("--")][-1:])
sums=os.path.join(d,"SHA256SUMS")
if not os.path.isfile(sums):
    print(json.dumps({"decision":"failed","reason":"sums-missing","reasons":["sums-missing"]})); sys.exit(1)
data=open(sums,"rb").read(); codes=set()
if not data.endswith(b"\n"):
    print(json.dumps({"decision":"failed","reason":"sums-malformed","reasons":["sums-malformed"]})); sys.exit(1)
for line in data[:-1].split(b"\n"):
    m=LINE.match(line)
    if m is None:
        print(json.dumps({"decision":"failed","reason":"sums-malformed","reasons":["sums-malformed"]})); sys.exit(1)
    path=m.group(2).decode(); f=os.path.join(d,path)
    if not os.path.isfile(f): codes.add("file-missing")
    elif hashlib.sha256(open(f,"rb").read()).hexdigest()!=m.group(1).decode(): codes.add("digest-mismatch")
cs=sorted(codes)
print(json.dumps({"decision":"verified" if not cs else "failed","reason":cs[0] if cs else None,"reasons":cs}))
sys.exit(0 if not cs else 1)
