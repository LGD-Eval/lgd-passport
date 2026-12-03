# -*- coding: utf-8 -*-
"""empty-interval-statement/v1 — the ledger decides, never the statement."""
import json,sys,os,base64,hashlib
from aigen_verify import ed25519_verify

def jcs(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def dec(s): return base64.b64decode(s)

def run(case,base):
    q=case.get("query") or {}
    if (case.get("response") or {}).get("status")!="ok":
        return {"decision":"query_failed","reason":"ledger_query_failed"}
    fed=case.get("federation") or {}
    lf=(fed.get("ledger") or ""); vf=fed.get("verifier")
    if lf!=vf and lf not in (fed.get("synchronisedWith") or []):
        return {"decision":"cross_federation_unsynchronised","reason":"federation_not_synchronised"}
    keys={k:bytes.fromhex(v) for k,v in (case.get("keys") or {}).items()}
    st=json.load(open(os.path.join(base,case["statement"]),encoding="utf-8"))
    body=st.get("statement") or {}
    try: ok=ed25519_verify(keys[st["kid"]],jcs(body),dec(st["sig"]))
    except Exception: ok=False
    if not ok: return {"decision":"undetermined","reason":"statement_signature_invalid"}
    if (body.get("credential")!=q.get("credential") or body.get("fromIndex")!=q.get("fromIndex")
        or body.get("toIndex")!=q.get("toIndex") or body.get("ledger")!=q.get("ledger")):
        return {"decision":"undetermined","reason":"statement_for_other_interval"}
    cp=body.get("checkpoint") or {}; cpb=cp.get("checkpoint") or {}
    try: okcp=ed25519_verify(keys[cp["kid"]],jcs(cpb),dec(cp["sig"]))
    except Exception: okcp=False
    if not okcp: return {"decision":"undetermined","reason":"checkpoint_signature_invalid"}
    if not cpb.get("signedAt"): return {"decision":"undetermined","reason":"checkpoint_not_timestamped"}
    to=q.get("toIndex")
    if cpb.get("index") is None or cpb["index"]<to: return {"decision":"undetermined","reason":"checkpoint_does_not_cover_range"}
    lines=[json.loads(l) for l in open(os.path.join(base,case["ledger"]),encoding="utf-8") if l.strip()]
    for ln in lines:
        try:
            if not ed25519_verify(keys[ln["kid"]],jcs(ln["record"]),dec(ln["sig"])):
                return {"decision":"undetermined","reason":"ledger_event_invalid"}
        except Exception:
            return {"decision":"undetermined","reason":"ledger_event_invalid"}
    prev="0"*64; prevline=None
    for ln in lines:
        if ln["record"].get("prev")!=prev: return {"decision":"undetermined","reason":"chain_link_broken"}
        prev=hashlib.sha256(jcs(ln)).hexdigest(); prevline=ln
    if prevline is None or cpb.get("head")!=prev: return {"decision":"undetermined","reason":"checkpoint_head_mismatch"}
    lista=body.get("listed") or []
    hits=[ln["record"] for ln in lines if ln["record"].get("kind")=="revoked"
          and ln["record"].get("credential")==q.get("credential")
          and q.get("fromIndex",0)<=ln["record"].get("index",-1)<=q.get("toIndex",0)]
    if hits:
        listed=set(x for x in lista if isinstance(x,int))
        if any(h.get("index") not in listed for h in hits):
            return {"decision":"recorded","reason":"statement_omits_recorded_event"}
        return {"decision":"recorded","reason":"revocation_recorded"}
    return {"decision":"not_recorded","reason":"no_revocation_in_covered_interval"}

def main():
    p=sys.argv[1]; r=run(json.load(open(p,encoding="utf-8")),os.path.dirname(os.path.abspath(p)))
    print(json.dumps(r,sort_keys=True))
    sys.exit({"recorded":0,"not_recorded":1,"query_failed":2,"cross_federation_unsynchronised":3}.get(r["decision"],4))

if __name__=="__main__": main()
