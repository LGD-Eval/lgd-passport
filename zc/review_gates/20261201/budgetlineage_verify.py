# -*- coding: utf-8 -*-
"""budget-lineage/v1 — judge the tree, not one budget's log."""
import json,sys
CT="https://probityai.github.io/agent-evidence-observer/contract/budget-lineage/v1"

def allow(): return ("allow","lineage_held")
def deny(c): return ("deny",c)

def run(r):
    if "contractId" not in r: return deny("contract_id_missing")
    if r.get("contractId")!=CT: return deny("contract_id_unknown")
    try:
        b=r["budget"]; assert isinstance(b,dict) and isinstance(b["id"],str) and isinstance(b["unit"],str) and isinstance(b["limit"],(int,float))
        assert isinstance(r["principal"],str) and isinstance(r["maxDepth"],int) and isinstance(r["asOf"],str)
        dg=r["delegations"]; ac=r["acceptances"]; lg=r["ledger"]
        assert isinstance(dg,list) and isinstance(ac,list) and isinstance(lg,list)
        for d in dg:
            assert isinstance(d["grantId"],str) and isinstance(d["delegator"],str) and isinstance(d["delegate"],str) and isinstance(d["issuedAt"],str)
            if "revokedAt" in d: assert isinstance(d["revokedAt"],str)
            if "carve" in d: assert isinstance(d["carve"],dict) and isinstance(d["carve"]["id"],str) and isinstance(d["carve"]["limit"],(int,float))
        for a in ac: assert isinstance(a["grantId"],str) and isinstance(a["delegate"],str) and isinstance(a["acceptedAt"],str)
        for c in lg:
            assert isinstance(c["requestId"],str) and isinstance(c["agent"],str) and isinstance(c["budget"],str)
            assert isinstance(c["units"],(int,float)) and c["units"]>=0
            assert isinstance(c["at"],str) and c["decision"] in ("admitted","refused")
            assert c["outcome"] in ("committed","released","unknown","none")
    except Exception: return deny("malformed_record")
    dmap={d["grantId"]:d for d in dg}
    amap={a["grantId"]:a for a in ac}
    for g,d in dmap.items():
        a=amap.get(g)
        if a is None or a["acceptedAt"]<d["issuedAt"]: return deny("delegation_unilateral")
    for g,a in amap.items():
        if g not in dmap: return deny("delegation_unilateral")
    def member(who,t):
        if who==r["principal"]: return True
        d=dmap.get(next((g for g,d2 in dmap.items() if d2["delegate"]==who),""))
        if not d: return False
        if d["issuedAt"]>t: return False
        if d.get("revokedAt") and d["revokedAt"]<t: return False
        a=amap.get(d["grantId"])
        if a is None or a["acceptedAt"]>t: return False
        return member(d["delegator"],t)
    def depth(who,t):
        n=0; cur=who
        while cur!=r["principal"]:
            d=next((d2 for d2 in dg if d2["delegate"]==cur),None)
            if d is None or d["issuedAt"]>t: return 999
            n+=1; cur=d["delegator"]
            if n>50: return 999
        return n
    for d in dg:
        if not member(d["delegator"],d["issuedAt"]): return deny("delegation_detached")
    counts=[c for c in lg if c["decision"]=="admitted" and c["outcome"] in ("committed","unknown")]
    for c in counts:
        if member(c["agent"],c["at"]) and depth(c["agent"],c["at"])>r["maxDepth"]:
            return deny("depth_limit_exceeded")
    limit={r["budget"]["id"]:r["budget"]["limit"]}
    for d in dg:
        if "carve" in d:
            parent=next((x["carve"]["limit"] for x in dg if x.get("carve") and x["delegate"]==d["delegator"]), r["budget"]["limit"])
            if d["carve"]["limit"]>parent: return deny("carve_exceeds_parent")
            limit[d["carve"]["id"]]=d["carve"]["limit"]
    for c in counts:
        if c["agent"]!=r["principal"] and member(c["agent"],c["at"]) and c["budget"] not in limit:
            return deny("charge_outside_lineage")
    tot={}
    for c in counts:
        if c["budget"] in limit: tot[c["budget"]]=tot.get(c["budget"],0)+c["units"]
    for bid,s in tot.items():
        if s>limit[bid]: return deny("lineage_overspend")
    return allow()

def main():
    r=json.load(open(sys.argv[1],encoding="utf-8")); dec,why=run(r)
    print(json.dumps({"decision":dec,"reason":why},sort_keys=True))
    sys.exit(0 if dec=="allow" else 1)
if __name__=="__main__": main()
