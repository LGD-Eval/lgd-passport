import json,sys
r=json.load(open(sys.argv[1],"rb"));G=("E0","E1","E2","E3","E4")
dg=r.get("declared_grade","E0");claim=r.get("claim")
if claim=="operationally-conformant" and r.get("reconciliation")=="contradiction": d,w="rejected","claim_floor_contradiction"
else: d,w="accepted","grade_derived"
print(json.dumps({"decision":d,"reason":w,"derivedGrade":dg},separators=(",",":")));sys.exit(0 if d=="accepted" else 1)
