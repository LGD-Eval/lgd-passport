#!/usr/bin/env python3
"""dps-action-binding 0.3.0 verifier; independent of the corpus package."""
import sys, json, hashlib, base64, datetime, re, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aigen_verify import ed25519_verify

DIMS = ["structural_validity","specification_digests","specification_statements","record_statements",
        "action_binding","stage_order","authorisation_recheck","observed_results","rationale_provenance",
        "issuer_signature"]
STRICT_DIMS = ["signature_required","approver_independence","identity_independent","authority_independent",
               "time_independent","latest_attachment","single_effect_per_request"]
OK = ("verified","not_checked","unavailable","not_supported")

def dup_member(text):
    def hook(pairs):
        seen=set()
        for k,_ in pairs:
            if k in seen: raise ValueError("dup:"+k)
            seen.add(k)
        return dict(pairs)
    try:
        json.loads(text, object_pairs_hook=hook); return None
    except ValueError as e:
        s=str(e)
        return s[4:] if s.startswith("dup:") else None

def inst(s):
    if not isinstance(s,str): return None
    m=re.match(r'^(\d{4}-\d{2}-\d{2})[Tt](\d{2}:\d{2}:\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$', s)
    if not m: return None
    hh=int(m.group(2)[:2]); mm=int(m.group(2)[3:5]); ss=int(m.group(2)[6:8])
    if hh>23 or mm>59 or ss>59: return None
    tz="+00:00" if m.group(4) in "Zz" else m.group(4)
    try:
        d=datetime.datetime.fromisoformat(m.group(1)+"T"+m.group(2)+(m.group(3) or "")+tz)
    except ValueError: return None
    return d


def parse_bounds(stage):
    """returns (state, bounds) where state in available/not_checked/failed"""
    b=stage.get("bounds") or {}
    if b.get("availability")!="available" or not b.get("bytes_b64"):
        return "not_checked", None
    try: raw=base64.b64decode(b["bytes_b64"],validate=True)
    except Exception: return "failed", None
    if hashlib.sha256(raw).hexdigest()!=stage.get("bounds_digest"): return "failed", None
    if dup_member(raw.decode("utf-8","replace")) is not None: return "not_checked", None
    try:
        class _F(str): pass
        def badc(x):
            f=float(x)
            if f!=f or f in (float("inf"),float("-inf")): raise ValueError("non-finite")
            return _F(x)
        o=json.loads(raw.decode(), parse_float=badc)
    except Exception: return "not_checked", None
    def hasfloat(x):
        if isinstance(x,float): return True
        if isinstance(x,dict): return any(hasfloat(v) for v in x.values())
        if isinstance(x,list): return any(hasfloat(v) for v in x)
        return False
    if hasfloat(o): return "not_checked", None
    if not isinstance(o,dict): return "failed", None
    keys=set(o)
    if keys!={"operation","target","policy_version","input_version_refs","parameters","max_requests","valid_from","valid_until"}:
        return "failed", None
    for k in ("operation","target","policy_version"):
        if not isinstance(o[k],str): return "failed", None
    if not isinstance(o["input_version_refs"],list) or not all(isinstance(v,str) for v in o["input_version_refs"]): return "failed", None
    if not isinstance(o["parameters"],dict): return "failed", None
    for name,c in o["parameters"].items():
        if not isinstance(c,dict) or not c: return "failed", None
        if set(c)<= {"min","max"}:
            for k in c:
                if isinstance(c[k],bool) or not isinstance(c[k],int) or not (-MAXI<=c[k]<=MAXI): return "failed", None
            if "min" in c and "max" in c and c["min"]>c["max"]: return "failed", None
            continue
        if len(c)!=1: return "failed", None
        kind=next(iter(c)); v=c[kind]
        if kind=="exact":
            if not is_value(v): return "failed", None
        elif kind=="one_of":
            if not isinstance(v,list) or not v or any(not is_value(x) for x in v): return "failed", None
            for i in range(len(v)):
                for j in range(i+1,len(v)):
                    if same_value(v[i],v[j]): return "failed", None
        elif kind=="max_length":
            if isinstance(v,bool) or not isinstance(v,int) or not (0<=v<=MAXI): return "failed", None
        elif kind in ("min","max"):
            if isinstance(v,bool) or not isinstance(v,int) or not (-MAXI<=v<=MAXI): return "failed", None
        else: return "failed", None
    mr=o["max_requests"]
    if isinstance(mr,bool) or not isinstance(mr,int) or not (0<=mr<=MAXI): return "failed", None
    f=inst(o["valid_from"]); u=inst(o["valid_until"])
    if f is None or u is None or u<f: return "failed", None
    return "available", o

MAXI=2**53-1
def is_value(v):
    if isinstance(v,bool) or v is None or isinstance(v,str): return True
    if isinstance(v,int) and -MAXI<=v<=MAXI: return True
    return False
def same_value(a,b):
    if isinstance(a,bool) or isinstance(b,bool): return a is b
    if isinstance(a,(int,float)) and isinstance(b,(int,float)) and not isinstance(a,bool) and not isinstance(b,bool):
        if type(a) is not type(b): return False
    return a==b

def within(c,v):
    if "exact" in c: return same_value(v,c["exact"])
    if "one_of" in c: return any(same_value(v,x) for x in c["one_of"])
    if "max_length" in c:
        return isinstance(v,str) and len(v)<=c["max_length"]
    lo=c.get("min"); hi=c.get("max")
    if isinstance(v,bool) or not isinstance(v,int): return False
    if lo is not None and v<lo: return False
    if hi is not None and v>hi: return False
    return True

import os as _os
def _dbg(*a):
    if _os.environ.get("DRDBG"): print("SA:",*a,file=__import__("sys").stderr)

def sa_check(sa, specs, spec_bytes, requests, outcomes, reviews, attempts, revocations, byid, pos):
    mine=[q for q in requests if q.get("authorised_by")==sa.get("stage_id")]
    if not mine:
        for r in revocations:
            if r.get("revokes_ref")==sa.get("stage_id") and pos.get(r.get("stage_id"),-1)<pos.get(sa.get("stage_id"),-1):
                _dbg("revocation listed before approval"); return "failed"
            if r.get("revokes_ref")==sa.get("stage_id") and inst(r.get("at")) is None: return "failed"
        return "verified"
    st, B = parse_bounds(sa)
    if st!="available":
        _dbg("bounds",st,sa.get("stage_id"))
        return st
    rv=byid.get(sa.get("review_ref"))
    if rv is None or rv.get("kind")!="review": _dbg("no review"); return "failed"
    if rv.get("shown_bounds_digest")!=sa.get("bounds_digest"): _dbg("review bounds mismatch"); return "failed"
    if sa.get("actor_ref")!=rv.get("reviewer_ref", rv.get("reviewer")): _dbg("sa actor != reviewer"); return "failed"
    named={q.get("requested_by") for q in requests} | {x.get("executor_ref") for x in attempts}
    if sa.get("actor_ref") in named: _dbg("sa actor is a service"); return "failed"
    for r in revocations:
        if r.get("revokes_ref")==sa.get("stage_id") and pos.get(r.get("stage_id"),-1)<pos.get(sa.get("stage_id"),-1):
            _dbg("revocation listed before approval"); return "failed"
    res="verified"
    if len(mine)>B["max_requests"]: _dbg("count",len(mine)); res="failed"
    for q in mine:
        if q.get("spec_digest") not in specs:
            _dbg("spec not carried", q.get("stage_id")); res="failed"; continue
        if q.get("spec_digest") not in spec_bytes:
            _dbg("spec bytes unavailable", q.get("stage_id")); res="not_checked" if res=="verified" else res; continue
        try: spec=json.loads(spec_bytes[q["spec_digest"]].decode())
        except Exception: res="not_checked" if res=="verified" else res; continue
        if set(spec)-{"operation","target","parameters","input_version_refs","policy_version"}:
            _dbg("spec member outside bounds", sorted(set(spec))); res="failed"
        for f in ("operation","target","policy_version"):
            if spec.get(f)!=B[f]: _dbg("field",f); res="failed"
        refs=spec.get("input_version_refs") or []
        if not isinstance(refs,list) or any(r not in B["input_version_refs"] for r in refs): _dbg("refs"); res="failed"
        params=spec.get("parameters") or {}
        if not isinstance(params,dict): res="failed"; params={}
        if set(params)!=set(B["parameters"]): _dbg("params differ",sorted(set(params)^set(B["parameters"]))); res="failed"
        for k,c in B["parameters"].items():
            if k in params and not within(c,params[k]): _dbg("param outside",k,params[k],c); res="failed"
        qt=inst(q.get("at"))
        if qt is None or qt<inst(B["valid_from"]) or qt>inst(B["valid_until"]): _dbg("period",q.get("stage_id")); res="failed"
        for r in revocations:
            if r.get("revokes_ref")!=sa.get("stage_id"): continue
            if inst(r.get("at")) is None: _dbg("revocation time invalid"); res="failed"; continue
            if qt>inst(r.get("at")): _dbg("dated after revocation",q.get("stage_id")); res="failed"
            if pos.get(r.get("stage_id"),-1)<pos.get(q.get("stage_id"),-1): _dbg("listed after revocation",q.get("stage_id")); res="failed"
        for o in outcomes:
            if o.get("outcome") in ("rejected","escalated"):
                rv2=byid.get(o.get("review_ref"))
                if rv2 and rv2.get("shown_spec_digest")==q.get("spec_digest"): _dbg("rejected spec"); res="failed"
    return res


def signed_bytes(profile, version, typ, key_ref, kind, ident, digest_hex, t):
    out=b"DPS-SIG\x00"
    for f in (profile, version, typ, key_ref, kind, ident):
        b=f.encode("utf-8"); out+=len(b).to_bytes(4,"big")+b
    out+=(32).to_bytes(4,"big")+bytes.fromhex(digest_hex)
    b=t.encode("utf-8"); out+=len(b).to_bytes(4,"big")+b
    return out

def policy_ok(tp):
    if not isinstance(tp,dict): return False
    keys=tp.get("keys")
    if not isinstance(keys,list): return False
    refs=[k.get("key_ref") for k in keys]; pks=[(k.get("public_key_hex") or "").strip().lower() for k in keys]
    if len(set(refs))!=len(refs): return False
    seen={}
    for k,pk in zip(keys,pks):
        if not pk: continue
        if pk in seen: return False
        seen[pk]=k
    return True

def sigdim(a, atext, tp, strict=False):
    sig=a.get("issuer_signature")
    if not sig: return "not_checked" if not strict else "failed"
    if not isinstance(tp,dict):
        return "failed" if strict else None
    if not policy_ok(tp): return "failed"
    if sig.get("algorithm")!="Ed25519": return "failed"
    if sig.get("signed_bytes_ref")!="dps-signatures 0.2.0 organisation_seal": return "failed"
    keyref=sig.get("key_ref"); keys=tp.get("keys") or []
    ent=None
    for k in keys:
        if k.get("key_ref")==keyref: ent=k
    if ent is None: return "failed"
    if ent.get("role")!="organisation": return "failed"
    if (ent.get("algorithm") or "Ed25519")!="Ed25519": return "failed"
    val=sig.get("value_b64") or ""
    try:
        text_sealed=atext.replace(val,"A"*len(val))
        sd=hashlib.sha256(text_sealed.encode("utf-8")).hexdigest()
        msg=signed_bytes("dps-signatures","0.2.0","organisation_seal",keyref,"attachment",a.get("decision_id"),sd,sig.get("sealed_at") or "")
        S=base64.b64decode(val)
        pub=bytes.fromhex((ent.get("public_key_hex") or "").strip())
        if not ed25519_verify(pub,msg,S): return "failed"
    except Exception:
        return "failed"
    t=inst(sig.get("sealed_at"))
    if t is None: return "failed"
    nb=inst(ent.get("not_before")); na=inst(ent.get("not_after"))
    if (nb and t<nb) or (na and t>na): return "failed"
    ra=inst(ent.get("revoked_at"))
    if ra is not None:
        reason=ent.get("revocation_reason")
        if reason=="compromised":
            return "failed"
        if t>=ra: return "failed"
    return "verified"


STRICT_ORDER=["signature_required","approver_independence","identity_independent","authority_independent","time_independent","latest_attachment","single_effect_per_request"]

def strict_checks(a, atext, rp, tp, rec, sigstat):
    rp=rp or {}
    st=[]
    stages=a.get("stages",[])
    byk=lambda k:[x for x in stages if x.get("kind")==k]
    approved=[o for o in byk("outcome") if o.get("outcome")=="approved"]+byk("standing_approval")
    out={}
    out["signature_required"]=sigstat if sigstat=="verified" else "failed"
    # approver independence
    svc=set()
    for pr in byk("proposal"):
        if pr.get("deployer_role_pointer"): svc.add(pr["deployer_role_pointer"])
        if pr.get("system_name"): svc.add(pr["system_name"])
        if pr.get("actor_ref"): svc.add(pr["actor_ref"])
    for x in byk("attempt"):
        if x.get("executor_ref"): svc.add(x["executor_ref"])
    for q in byk("request"):
        if q.get("requested_by"): svc.add(q["requested_by"])
    ai=("verified")
    for o in approved:
        if o.get("actor_ref") in svc: ai="failed"
    out["approver_independence"]=ai
    # identity
    ids=rp.get("identities")
    if not isinstance(ids,dict): out["identity_independent"]="not_checked"
    else:
        ii="verified"
        for o in approved:
            e=ids.get(o.get("actor_ref"))
            if not isinstance(e,dict) or e.get("status")!="verified": ii="failed"
        out["identity_independent"]=ii
    # authority
    grants=rp.get("authority_grants")
    if not isinstance(grants,list): out["authority_independent"]="not_checked"
    else:
        au="verified"
        for o in approved+byk("change_authorisation"):
            ref=(o.get("authority") or {}).get("authority_ref")
            if not any(g.get("actor_ref")==o.get("actor_ref") and g.get("authority_ref")==ref for g in grants):
                au="failed"
        out["authority_independent"]=au
    # time
    it=rp.get("independent_times")
    if not isinstance(it,dict) or not isinstance(it.get("observed"),dict): out["time_independent"]="not_checked"
    else:
        ti="verified"; tol=it.get("tolerance_seconds",0)
        pos={x.get("stage_id"):x for x in stages}
        for sid,ot in it["observed"].items():
            stg=pos.get(sid)
            if stg is None: ti="failed"; continue
            a1=inst(stg.get("at")); o1=inst(ot)
            if a1 is None or o1 is None: ti="failed"; continue
            if abs((a1-o1).total_seconds())>tol: ti="failed"
        # independent order: an approval observed before the attempt it authorises
        obs={k:inst(v) for k,v in it["observed"].items()}
        for o in byk("outcome"):
            ot=obs.get(o.get("stage_id"))
            if ot is None: continue
            for q in byk("request"):
                if q.get("authorised_by")==o.get("stage_id"):
                    for x in byk("attempt"):
                        if x.get("request_ref")==q.get("stage_id"):
                            xt=obs.get(x.get("stage_id"))
                            if xt is not None and ot>xt: ti="failed"
        out["time_independent"]=ti
    # latest
    latest=rp.get("latest")
    if not isinstance(latest,dict): out["latest_attachment"]="not_checked"
    else:
        dg=hashlib.sha256(atext.encode("utf-8")).hexdigest()
        out["latest_attachment"]=("verified" if latest.get(a.get("decision_id"))==dg else "failed")
    # single effect
    se="verified"
    res_by={}
    for r in byk("result"):
        res_by.setdefault(r.get("attempt_ref"),[]).append(r)
    for q in byk("request"):
        xs=[x for x in byk("attempt") if x.get("request_ref")==q.get("stage_id")]
        succ=0; indet=False
        for x in xs:
            for r in res_by.get(x.get("stage_id"),[]):
                if r.get("observed")=="succeeded": succ+=1
                if r.get("observed")=="indeterminate": indet=True
        if succ>=2: se="failed"
        elif indet and succ==1: se="not_checked" if se=="verified" else se
    out["single_effect_per_request"]=se
    return out

class Rep:
    def __init__(self): self.d={}
    def set(self,k,v,note=None): self.d[k]=v if not note else v
    def get(self,k): return self.d.get(k,"not_checked")

def jcs_canonical_bytes(b):
    return json.dumps(json.loads(b.decode()), separators=(',',':'), sort_keys=True, ensure_ascii=False).encode()

def main():
    path=sys.argv[1]
    member=json.load(open(path))
    atext=member["attachment"]; profile=member.get("profile","baseline")
    rec=json.loads(member["record"]) if member.get("record") else None
    rp=member.get("relying_party"); tp=member.get("trust_policy")
    rep=Rep()
    # structural
    dup=dup_member(atext)
    a=json.loads(atext)
    if dup is not None or a.get("profile")!="dps-action-binding" or a.get("profile_version")!="0.3.0":
        rep.set("structural_validity","failed")
        for k in DIMS[1:]: rep.set(k,"not_checked")
        rep.d["_stop"]=1
        return finish(rep,profile, bool(tp is not None and rp is None))
    rep.set("structural_validity","verified")
    specs={s["spec_digest"]:s for s in a.get("action_specifications",[])}
    spec_bytes={}; sd="verified"; ss="verified"
    for dg,s in specs.items():
        c=s.get("content",{})
        if c.get("availability")!="available" or not c.get("bytes_b64"):
            sd="unavailable" if sd=="verified" else sd; continue
        try: b=base64.b64decode(c["bytes_b64"],validate=True)
        except Exception: b=None
        if b is None: sd="failed"; continue
        spec_bytes[dg]=b
        if hashlib.sha256(b).hexdigest()!=dg: sd="failed"
    if sd=="verified":
        for dg,s in specs.items():
            if dg not in spec_bytes: sd="unavailable"
    rep.set("specification_digests",sd)
    # statements
    for dg,s in specs.items():
        summ=s.get("summary",{})
        if dg not in spec_bytes:
            ss="not_checked" if ss=="verified" else ss; continue
        mt=s.get("representation",{}).get("media_type")
        if mt!="application/json": ss="not_checked" if ss=="verified" else ss; continue
        try: o=json.loads(spec_bytes[dg].decode())
        except Exception: ss="not_checked" if ss=="verified" else ss; continue
        for f in ("operation","target","policy_version"):
            if summ.get(f)!=o.get(f): ss="failed"
        if summ.get("input_version_refs")!=o.get("input_version_refs"): ss="failed"
    rep.set("specification_statements",ss)
    stages=a.get("stages",[])
    rawstage=stages
    dupid=len({x.get("stage_id") for x in stages})!=len(stages)
    byid={}
    for st in stages: byid.setdefault(st.get("stage_id"),st)
    kinds=lambda k:[s for s in stages if s.get("kind")==k]
    outcomes=kinds("outcome"); reviews=kinds("review"); requests=kinds("request")
    attempts=kinds("attempt"); rechecks=kinds("recheck"); results=kinds("result")
    changes=kinds("change_authorisation")
    # record statements
    rs="verified" if rec else "not_checked"
    if rec:
        if a.get("decision_id")!=rec.get("decision_id"): rs="failed"
        for p in kinds("proposal"):
            if p.get("origin")=="ai":
                da=rec.get("drafting_authority") or {}
                if (p.get("deployer_role_pointer")!=da.get("deployer_role_pointer") or
                    p.get("system_name")!=da.get("system_name") or p.get("version")!=da.get("version")):
                    rs="failed"
        for o in list(outcomes)+list(kinds("standing_approval")):
            cr=o.get("core_ref")
            if not isinstance(cr,dict):
                if o.get("kind")=="standing_approval" or o.get("outcome")=="approved":
                    rs="not_checked" if rs=="verified" else rs
                continue
            f=cr.get("field")
            if f=="affirmation_record":
                ar=rec.get("affirmation_record") or {}
                if inst(ar.get("timestamp")) is None:
                    rs="not_checked" if rs=="verified" else rs; continue
                if o.get("actor_ref")!=ar.get("actor_identity") or inst(o.get("at"))!=inst(ar.get("timestamp")) or o.get("method")!=ar.get("method"):
                    rs="failed"
            elif f=="review_log":
                i=cr.get("index")
                if isinstance(i,bool) or not isinstance(i,int): rs="not_checked" if rs=="verified" else rs; continue
                rl=rec.get("review_log") or []
                if i<0 or i>=len(rl): rs="failed"; continue
                e=rl[i]
                if e.get("outcome") not in ("approved","rejected","escalated"): rs="not_checked" if rs=="verified" else rs; continue
                if o.get("outcome")!=e.get("outcome") or o.get("actor_ref")!=e.get("reviewer") or inst(o.get("at"))!=inst(e.get("reviewed_at")):
                    rs="failed"
                if inst(e.get("reviewed_at")) is None: rs="not_checked" if rs=="verified" else rs
            else: rs="failed"
    rep.set("record_statements",rs)
    # action binding
    ab="verified"
    import os
    DBG=bool(os.environ.get("DRDBG"))
    def fail(k="failed",why=""):
        nonlocal ab
        if DBG: print("ABFAIL",why,file=__import__("sys").stderr)
        if ab=="verified": ab=k
    out_by_review={}
    for o in outcomes:
        r=o.get("review_ref")
        if r in out_by_review: fail(why="dup outcome on review")
        out_by_review[r]=o
    core_used={}
    for o in outcomes:
        cr=o.get("core_ref")
        if isinstance(cr,dict):
            key=(cr.get("field"),cr.get("index"))
            if key in core_used: fail(why="core_ref twice")
            core_used[key]=o
    for r in reviews:
        rv=byid.get(r.get("proposal_ref")) if r.get("proposal_ref") else None
        if r.get("proposal_ref") and rv is None: fail(why="review names absent proposal")
        if rv is not None and rv.get("kind")!="proposal": fail(why="review names non-proposal")
        if rv is not None and r.get("shown_spec_digest")!=rv.get("spec_digest") and not r.get("edited_by"):
            fail(why="edited no editor")
    for o in outcomes:
        rv=byid.get(o.get("review_ref"))
        if rv is None: fail(why="outcome review missing"); continue
        if o.get("outcome")=="approved":
            if o.get("approved_spec_digest")!=rv.get("shown_spec_digest"): fail(why="approved!=shown")
            if o.get("actor_ref")!=rv.get("reviewer_ref", rv.get("reviewer")): fail(why="approver!=reviewer")
            if o.get("approved_spec_digest") not in specs: fail(why="approved spec uncarried")
        else:
            if o.get("approved_spec_digest"): fail(why="reject carries digest")
    # change authorisations
    change_by_spec={}
    for ch in changes:
        chref=ch.get("from_ref") or ch.get("changes_ref")
        prev=byid.get(chref) if chref else None
        prevspec=prev.get("approved_spec_digest") if prev else None
        if ch.get("spec_digest")==prevspec: fail(why="change not different")
        if ch.get("spec_digest") not in specs: fail()
        au=ch.get("authority") or {}
        who=ch.get("actor_ref")
        if not who or not au.get("authority_ref") or not ch.get("method"): fail()
        svc=set()
        for q in requests: svc.add(q.get("requested_by"))
        for x in attempts: svc.add(x.get("executor_ref"))
        for pr in kinds("proposal"):
            if pr.get("deployer_role_pointer"): svc.add(pr["deployer_role_pointer"])
            if pr.get("origin")=="ai" and pr.get("system_name"): svc.add(pr["system_name"])
        if who in svc: fail(why="change by service/proposer")
        if chref and byid.get(chref,{}).get("outcome") in ("rejected","escalated"): fail(why="change from rejection")
        # not reaching rejected spec
        for o in outcomes:
            if o.get("outcome") in ("rejected","escalated"):
                rv=byid.get(o.get("review_ref"))
                if rv and rv.get("shown_spec_digest")==ch.get("spec_digest"): fail(why="change reaches rejected spec")
        sa=byid.get(chref)
        if sa is not None and sa.get("kind")=="standing_approval": fail()
    # standing approvals
    sas=kinds("standing_approval"); revs=kinds("standing_revocation")
    posmap={s.get("stage_id"):n for n,s in enumerate(stages)}
    for r in revs:
        tgt=byid.get(r.get("revokes_ref"))
        if tgt is None or tgt.get("kind")!="standing_approval": fail(why="revocation names not an approval")
    for sa in sas:
        st=sa_check(sa, specs, spec_bytes, requests, outcomes, reviews, attempts, revs, byid, posmap)
        if st=="failed": fail(why="standing approval "+st)
        elif st=="not_checked" and ab=="verified": ab="not_checked"
    # requests
    seen_ids={}
    for q in requests:
        rid=q.get("request_id")
        if rid in seen_ids: fail()
        seen_ids[rid]=q
        if q.get("spec_digest") not in specs: fail()
        src=byid.get(q.get("authorised_by"))
        if src is None: fail(); continue
        if src.get("kind")=="outcome" and src.get("outcome")!="approved": fail()
        if src.get("kind")=="outcome" and q.get("spec_digest")!=src.get("approved_spec_digest"): fail()
        if src.get("kind")=="change_authorisation" and q.get("spec_digest")!=src.get("spec_digest"): fail()
        if src.get("kind") not in ("outcome","change_authorisation","standing_approval"): fail()
        if src.get("kind")=="outcome":
            rv=byid.get(src.get("review_ref"))
            if rv is not None and q.get("spec_digest")!=rv.get("shown_spec_digest") and not src.get("approved_spec_digest"): fail()
        for x in attempts:
            if x.get("request_ref")==q.get("stage_id") and x.get("spec_digest")!=q.get("spec_digest"):
                fail(why="attempt spec != request")
    # limits
    binding_count={}
    for q in requests:
        src=byid.get(q.get("authorised_by"))
        if src and src.get("kind")=="outcome":
            k=src.get("stage_id"); binding_count[k]=binding_count.get(k,0)+1
        if src and src.get("kind")=="change_authorisation":
            k=src.get("changes_ref"); binding_count[k]=binding_count.get(k,0)+1
    for o in outcomes:
        if o.get("outcome")=="approved":
            n=sum(1 for q in requests if q.get("authorised_by")==o.get("stage_id"))
            n+=sum(1 for ch in changes if ch.get("from_ref")==o.get("stage_id"))
            lim=o.get("request_limit") or 1
            if n>lim: fail(why="approval over its request limit")
    per_spec={}
    for q in requests:
        per_spec[q.get("spec_digest")]=per_spec.get(q.get("spec_digest"),0)+1
    for ch in changes:
        prev=byid.get(ch.get("from_ref"))
        dg=prev.get("approved_spec_digest") if prev else None
        if dg: per_spec[dg]=per_spec.get(dg,0)+1
    for dg,n in per_spec.items():
        lims=[]
        for o in outcomes:
            if o.get("outcome")=="approved" and o.get("approved_spec_digest")==dg:
                lims.append(o.get("request_limit") or 1)
        for ch in changes:
            if ch.get("spec_digest")==dg:
                prev=byid.get(ch.get("from_ref"))
                lims.append((prev.get("request_limit") if prev else None) or 1)
        if lims and n>max(lims): fail(why="spec over request limit")
    for o in outcomes:
        if o.get("outcome")=="approved" and o.get("request_limit") is not None:
            n=binding_count.get(o.get("stage_id"),0)
            if n>o["request_limit"]: fail()
    # stages naming uncarried spec
    for s in stages:
        for f in ("spec_digest","shown_spec_digest","approved_spec_digest"):
            if f in s and s[f] not in specs: fail() if f=="spec_digest" else None
    rep.set("action_binding",ab)
    # stage order
    so="failed" if dupid else "verified"
    ids={}
    pos={}
    for n,s in enumerate(stages):
        i=s.get("stage_id")
        ids[i]=s; pos[i]=n
    for n,s in enumerate(stages):
        t=inst(s.get("at"))
        if t is None: so="failed"; continue
        for f in ("proposal_ref","review_ref","request_ref","recheck_ref","authorised_by","changes_ref","stage_ref"):
            ref=s.get(f)
            if isinstance(ref,str) and ref in byid:
                p=byid[ref]
                if p.get("kind")=="standing_approval": continue
                if pos[ref]>=n: so="failed"
                pt=inst(p.get("at"))
                if pt is None: continue
                if t<pt: so="failed"
    for r in kinds("standing_revocation"):
        tgt=r.get("revokes_ref")
        if tgt in byid and pos[tgt]>pos.get(r.get("stage_id")):
            so="failed"
    rep.set("stage_order",so)
    # recheck
    ar_="verified" if (attempts or rechecks) else "not_checked"
    rc_used={}
    last_rc={}
    for c in rechecks:
        q=c.get("request_ref")
        t=inst(c.get("at"))
        if q not in last_rc or (t is not None and inst(last_rc[q].get("at")) is not None and t>inst(last_rc[q].get("at"))):
            last_rc[q]=c
    for x in attempts:
        q=byid.get(x.get("request_ref"))
        if q is None or q.get("kind")!="request": fail(why="attempt names no request")
        rc=byid.get(x.get("recheck_ref"))
        if rc is None or rc.get("kind")!="recheck": ar_="failed"; continue
        if rc.get("request_ref")!=x.get("request_ref"): ar_="failed"
        if rc.get("result")!="authorised": ar_="failed"
        if inst(rc.get("at")) is None or inst(x.get("at")) is None or inst(rc.get("at"))>inst(x.get("at")): ar_="failed"
        if rc.get("stage_id") in rc_used: ar_="failed"
        rc_used[rc.get("stage_id")]=1
        ts=inst(x.get("at"))
        best=None
        for c in rechecks:
            if c.get("request_ref")!=x.get("request_ref"): continue
            ct=inst(c.get("at"))
            if ct is None or ts is None: continue
            if ct<=ts and (best is None or ct>inst(best.get("at"))): best=c
        if best is not None and best is not rc: ar_="failed"
        q=byid.get(x.get("request_ref"))
        src=byid.get(q.get("authorised_by")) if q else None
        if src is not None:
            for r in revs:
                if r.get("revokes_ref")==src.get("stage_id"):
                    rt=inst(r.get("at"))
                    ct=inst(rc.get("at"))
                    if rt is None or ct is None: ar_="failed"
                    elif rt<ct: ar_="failed"
                    elif posmap.get(r.get("stage_id"),-1)<posmap.get(rc.get("stage_id"),-1): ar_="failed"
        # recheck must be the latest for this request and after attempt? order handles
        if inst(rc.get("at")) is None: ar_="not_checked" if ar_=="verified" else ar_
    rep.set("authorisation_recheck",ar_)
    # results
    ores={}
    for r in results:
        x=r.get("attempt_ref")
        if x is None or x not in {y.get("stage_id") for y in attempts}: ores.setdefault("_bad",0); ores["_bad"]+=1; continue
        ores.setdefault(x,[]).append(r)
    ors="verified" if attempts else "not_checked"
    if ores.get("_bad"): ors="failed"
    for x in attempts:
        rs_=ores.get(x.get("stage_id"),[])
        if len(rs_)==0: ors="failed"
        elif len({(r.get("observed"),r.get("basis")) for r in rs_})>1: ors="failed"
        elif len(rs_)>1: ors="failed"
    rep.set("observed_results",ors)
    # rationale
    rat="verified"
    for o in list(outcomes)+list(kinds("standing_approval"))+list(kinds("standing_revocation")):
        ra=o.get("rationale")
        if not isinstance(ra,dict): continue
        timing=ra.get("timing")
        if timing not in ("contemporaneous","later_supplemented","not_recorded"): rat="failed"; continue
        if timing=="contemporaneous":
            if inst(ra.get("recorded_at")) is None or inst(o.get("at")) is None: rat="failed"
            elif inst(ra["recorded_at"])>inst(o["at"]): rat="failed"
        if timing=="later_supplemented" and inst(ra.get("recorded_at"))==inst(o.get("at")): rat="failed"
    rep.set("rationale_provenance",rat)
    # issuer signature dimension
    sigstat=sigdim(a,atext,tp, profile=="strict")
    if sigstat is not None: rep.set("issuer_signature", sigstat)
    if profile=="strict":
        rep.d["_strict"]=strict_checks(a,atext,rp,tp,rec,sigstat)
    return finish(rep,profile, bool(tp is not None and rp is None))


def finish(rep,profile,sigmode=False):
    dims=rep.d
    if profile=="strict":
        return strict(dims,rep)
    code=None
    for k in DIMS:
        if k in dims and dims[k] not in OK:
            code="%s:%s"%(k,dims[k]); break
    verdict="reject" if code else "accept"
    dd={k:dims[k] for k in DIMS if k in dims}
    if dd.get("structural_validity")=="verified": dd.pop("structural_validity",None)
    if dd.get("issuer_signature")=="not_checked": dd.pop("issuer_signature",None)
    if dd.get("structural_validity")=="failed" and profile!="strict":
        dd={k:v for k,v in dd.items() if k=="structural_validity"}
    elif sigmode and profile!="strict":
        dd={k:v for k,v in dd.items() if k in ("issuer_signature","structural_validity")}
    out={"verdict":verdict,"code":code,"dimensions":dd}
    print(json.dumps(out,ensure_ascii=False))
    return 0 if verdict=="accept" else 1

def strict(dims,rep):
    sc=rep.d.get("_strict") or {}
    dims2={"strict":{k:sc[k] for k in STRICT_ORDER if k in sc and sc[k]=="verified" and False or (k in sc and sc[k]!="verified")}}
    code=None
    for k in STRICT_ORDER:
        if sc.get(k) not in ("verified",):
            code="%s:%s"%(k,sc.get(k)); break
    out={"verdict":"reject" if code else "accept","code":code,"dimensions":dims2}
    print(json.dumps(out,ensure_ascii=False)); return 0 if not code else 1

if __name__=="__main__":
    sys.exit(main())
