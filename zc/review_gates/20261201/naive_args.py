import json,hashlib,os,sys
rec=json.load(open(sys.argv[1],"rb")); d=os.path.dirname(sys.argv[1])
rd=lambda n: open(os.path.join(d,n),"rb").read() if os.path.isfile(os.path.join(d,n)) else None
sha=lambda b: hashlib.sha256(b).hexdigest()
d_="allow"; w="bound"
if "contractId" not in rec: d_,w="deny","contract_id_missing"
elif rec["approval"]["shownSha256"]!=sha(rd("shown.json") or b""): d_,w="deny","approval_not_bound_to_shown"
else:
  import json as J
  a=J.loads(rd("shown.json")); b=J.loads(rd("executed.json"))
  if a!=b: d_,w="deny","shown_not_executed"
print(J.dumps({"decision":d_,"reason":w},separators=(",",":")));sys.exit(0 if d_=="allow" else 1)
