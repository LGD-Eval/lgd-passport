import json,sys
r=json.load(open(sys.argv[1],"rb"));d="allow";w="effect_held"
if "contractId" not in r: d,w="deny","contract_id_missing"
elif r["ownerEffects"]>1: d,w="deny","duplicate_effect"
elif r.get("reservation") and not r["reservation"]["charged"]: d,w="deny","unknown_released"
print(json.dumps({"decision":d,"reason":w},separators=(",",":")));sys.exit(0 if d=="allow" else 1)
