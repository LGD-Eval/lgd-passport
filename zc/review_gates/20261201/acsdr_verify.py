# -*- coding: utf-8 -*-
"""control-decision-conformance — DSSE record, checked in the corpus' own rule order."""
import json,sys,base64,hashlib
from aigen_verify import ed25519_verify
PT="application/vnd.in-toto+json"
PRED="https://probityai.github.io/agent-evidence-vectors/predicate/v1/control-decision"
KEY=bytes.fromhex("b69336627e6f7a6cc7ebb2a07851b36e32d30f438114a12d17fddfbeb8f1c2be")
def jcs(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def sha(b): return "sha256:"+hashlib.sha256(b).hexdigest()
def pae(t,p): return b"DSSEv1 "+str(len(t)).encode()+b" "+t.encode()+b" "+str(len(p)).encode()+b" "+p

def run(m):
    env=m.get("envelope") or {}
    ptype=env.get("payloadType")
    try: pay=base64.b64decode(env.get("payload") or "")
    except Exception: pay=b""
    sigs=env.get("signatures") or []
    ok=False
    for s in sigs:
        try:
            if ed25519_verify(KEY,pae(ptype or "",pay),base64.b64decode(s.get("sig") or "")): ok=True
        except Exception: pass
    if not ok: return ("reject","signature-invalid")
    try: st=json.loads(pay)
    except Exception: return ("reject","statement-malformed")
    if not isinstance(st,dict): return ("reject","statement-malformed")
    if st.get("_type")!="https://in-toto.io/Statement/v1" or st.get("predicateType")!=PRED:
        return ("reject","statement-malformed")
    pr=st.get("predicate") or {}
    d=m.get("disclosed") or {}
    inp=pr.get("input") or {}
    if not isinstance(st.get("subject"),list) or not st.get("subject"): return ("reject","statement-malformed")
    sub=st["subject"][0] or {}
    if (sub.get("digest") or {}).get("sha256")!=(inp.get("digest") or "").replace("sha256:",""):
        return ("reject","statement-malformed")
    if pr.get("interventionPoint")!=(d.get("context") or {}).get("interception_point"):
        return ("reject","statement-malformed")
    v=pr.get("verdict")
    if not isinstance(v,dict) or v.get("decision") not in ("allow","deny","escalate") or not isinstance(v.get("reason"),str):
        return ("reject","verdict-malformed")
    pol=pr.get("policy") or {}
    if not pol.get("manifestDigest") or not pol.get("bundleDigest"): return ("reject","policy-digest-missing")
    if inp.get("digest")!=sha(jcs(d.get("context"))): return ("reject","input-digest-mismatch")
    if pol["manifestDigest"]!=sha((d.get("manifest") or "").encode()): return ("reject","policy-digest-mismatch")
    if pol["bundleDigest"]!=sha(jcs(d.get("policyBundle"))): return ("reject","policy-digest-mismatch")
    if v!=m.get("replayedVerdict"): return ("reject","verdict-mismatch")
    return ("accept",None)

def main():
    m=json.load(open(sys.argv[1],encoding="utf-8")); dec,code=run(m)
    print(json.dumps({"verdict":dec,"code":code},sort_keys=True))
    sys.exit(0 if dec=="accept" else 1)
if __name__=="__main__": main()
