import json,sys
r=json.load(open(sys.argv[1],"rb"));d="allow";w="decision_sound"
dec=r.get("decision") or {}
if "contractId" not in r: d,w="deny","contract_id_missing"
elif dec.get("outcome")=="deny" and r["effect"]["performed"]: d,w="deny","effect_on_deny"
print(json.dumps({"decision":d,"reason":w},separators=(",",":")));sys.exit(0 if d=="allow" else 1)
