import json,sys,re
HEX=re.compile(r"^[0-9a-f]{64}$")
g=lambda r,p: (lambda n: n)(__import__("functools").reduce(lambda n,k:(n or {}).get(k) if isinstance(n,dict) else None,p.split("."),r))
r=json.load(open(sys.argv[1],"rb"))
sig=g(r,"mandate.signature")
d="accepted"; why="mandate_chain_holds"
if not (isinstance(sig,dict) and sig.get("key_id")): d,why="rejected","mandate_unsigned"
elif str(g(r,"execution.executed_at"))>str(g(r,"mandate.terms.expires_at")): d,why="rejected","mandate_expired"
elif int(g(r,"execution.amount_minor") or 0)>int(g(r,"mandate.terms.max_amount_minor") or 0): d,why="rejected","amount_over_limit"
print(json.dumps({"decision":d,"reason":why},separators=(",",":")));sys.exit(0 if d=="accepted" else 1)
