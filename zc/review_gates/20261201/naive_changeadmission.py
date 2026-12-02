import base64,json,os,sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
case=json.load(open(sys.argv[1],"rb")); b=os.path.dirname(sys.argv[1])
env=json.load(open(os.path.join(b,case["envelope"]),"rb"))
pol=case["policy"]
pt=env["payloadType"]; body=base64.b64decode(env["payload"])
msg=b"DSSEv1 %d %s %d %s"%(len(pt.encode()),pt.encode(),len(body),body)
ok=False
for s in env["signatures"]:
  k=pol["trusted_keys"].get(s["keyid"])
  if not k: continue
  try:
    Ed25519PublicKey.from_public_bytes(base64.b64decode(k)).verify(base64.b64decode(s["sig"]),msg); ok=True; break
  except (InvalidSignature,ValueError): pass
if not ok: d,w="contradicted","signature_invalid"
else:
  p=json.loads(body); dec=p["predicate"] if case["carriage"]=="dsse-intoto" else p
  d,w=("supported","admitted_receipt_verified" if dec.get("admitted") else "rejection_receipt_verified")
print(json.dumps({"decision":d,"reason":w},separators=(",",":")));sys.exit({"supported":0}.get(d,1))
