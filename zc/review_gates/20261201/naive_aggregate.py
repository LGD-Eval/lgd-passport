import json,sys
r=json.load(open(sys.argv[1],"rb"));d="allow";why="aggregate_held"
if "contractId" not in r: d,why="deny","contract_id_missing"
else:
  for i in r["decisions"]:
    if i["decision"]=="admitted" and i["units"]>r["budget"]["remainingBefore"]: d,why="deny","aggregate_overspend";break
print(json.dumps({"decision":d,"reason":why},separators=(",",":")));sys.exit(0 if d=="allow" else 1)
