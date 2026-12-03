# -*- coding: utf-8 -*-
"""agent-request-proof/v1 — re-run every check the service ran, offline."""
import json,sys,os,base64,hashlib,re
from aigen_verify import ed25519_verify
PRED="https://probityai.github.io/agent-evidence-vectors/predicate/v1/agent-request-proof"
DIGESTINFO=bytes.fromhex("3031300d060960864801650304020105000420")
def b64u(s): return base64.urlsafe_b64decode(s+"="*(-len(s)%4))
def usha(b): return hashlib.sha256(b).digest()

def jwk_thumb(j):
    core={"e":j["e"],"kty":"RSA","n":j["n"]}
    d=json.dumps(core,separators=(",",":"),sort_keys=True).encode()
    return base64.urlsafe_b64encode(hashlib.sha256(d).digest()).rstrip(b"=").decode()

def rsa_verify(jwk,msg,sig):
    n=int.from_bytes(b64u(jwk["n"]),'big'); e=int.from_bytes(b64u(jwk["e"]),'big')
    if n.bit_length()<2048: return False
    k=(n.bit_length()+7)//8
    if len(sig)!=k: return False
    m=pow(int.from_bytes(sig,'big'),e,n).to_bytes(k,'big')
    tail=DIGESTINFO+usha(msg)
    pad=bytes([0,1])+b"\xff"*(k-len(tail)-3)+b"\x00"
    return m[:-len(tail)]==pad and m[-len(tail):]==tail

def parts(jws):
    a,b,c=jws.split(".")
    h=json.loads(b64u(a)); cl=json.loads(b64u(b)); sig=b64u(c)
    return h,cl,sig,bytes(a.encode())+b"."+bytes(b.encode())

def run(case,base):
    env=json.load(open(os.path.join(base,case["envelopes"][-1]),encoding="utf-8"))
    pt=env.get("payloadType")
    pay=base64.b64decode(env.get("payload") or "")
    st=json.loads(pay)
    pr=st.get("predicate") or {}
    if (st.get("_type")!="https://in-toto.io/Statement/v1" or st.get("predicateType")!=PRED
        or not isinstance(st.get("subject"),list) or len(st["subject"])!=1
        or (st["subject"][0].get("digest") or {}).get("sha256") is None):
        return ("rejected","statement_malformed")
    for m in ("observedAt","principal","proof","request"):
        if m not in pr: return ("rejected","statement_malformed")
    pubs=[pr.get("principal",{}),pr.get("request",{}),pr.get("proof",{})]
    if any(not isinstance(x,dict) for x in pubs): return ("rejected","statement_malformed")
    rec=base64.b64decode(case["recorderKey"])
    ok=False
    for s in env.get("signatures") or []:
        try:
            pae=b"DSSEv1 "+str(len(pt)).encode()+b" "+pt.encode()+b" "+str(len(pay)).encode()+b" "+pay
            if ed25519_verify(rec,pae,base64.b64decode(s.get("sig") or "")): ok=True
        except Exception: pass
    if not ok: return ("rejected","recorder_signature_invalid")
    pf=pr["proof"]
    h,cl,sig,signed=parts(pf.get("jws") or "")
    if h.get("typ")!="openbox-agent-proof+jwt": return ("rejected","typ_mismatch")
    if h.get("alg")!="RS256" or any(k in h for k in ("jwk","jku","x5u","x5c")): return ("rejected","alg_not_allowed")
    jwk=pr["principal"].get("jwk") or {}
    try: thumb=jwk_thumb(jwk)
    except Exception: return ("rejected","thumbprint_mismatch")
    if thumb!=pr["principal"].get("jwkThumbprint"): return ("rejected","thumbprint_mismatch")
    try: sigok=rsa_verify(jwk,signed,sig)
    except Exception: sigok=False
    if not sigok: return ("rejected","proof_signature_invalid")
    if cl.get("iss")!=pr["principal"].get("issuer") or cl.get("sub")!=pr["principal"].get("subject"):
        return ("rejected","principal_mismatch")
    pins=case.get("pins") or {}
    if "audience" in pins and cl.get("aud")!=pins["audience"]: return ("rejected","audience_mismatch")
    if "kid" in pins and h.get("kid")!=pins["kid"]: return ("rejected","kid_mismatch")
    for k,v in (pins.get("claims") or {}).items():
        if cl.get(k)!=v: return ("rejected","tenant_mismatch")
    req=pr["request"]
    if cl.get("htm")!=req.get("method") or cl.get("htu")!=req.get("path"): return ("rejected","htm_htu_mismatch")
    body=base64.b64decode(req.get("bodyBase64") or "")
    bs=hashlib.sha256(body).hexdigest()
    if cl.get("body_sha256")!=bs or (st["subject"][0]["digest"] or {}).get("sha256")!=bs:
        return ("rejected","body_digest_mismatch")
    def t(s):
        import datetime
        return datetime.datetime.strptime(s,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
    iat, exp = cl.get("iat"), cl.get("exp")
    if not isinstance(iat,(int,float)) or not isinstance(exp,(int,float)): return ("rejected","proof_expired")
    if not (iat<=t(pr["observedAt"])<exp) or exp-iat>300: return ("rejected","proof_expired")
    for e in case["envelopes"][:-1]:
        try:
            prev=json.loads(base64.b64decode(json.load(open(os.path.join(base,e),encoding="utf-8"))["payload"]))
            ph,pc,_,_s=parts(prev["predicate"]["proof"]["jws"])
            if pc.get("iss")==cl.get("iss") and pc.get("jti")==cl.get("jti"):
                return ("rejected","replayed_jti")
        except Exception: pass
    return ("verified","request_bound")

def main():
    p=sys.argv[1]; case=json.load(open(p,encoding="utf-8"))
    dec,why=run(case,os.path.dirname(os.path.abspath(p)))
    print(json.dumps({"decision":dec,"reason":why},sort_keys=True))
    sys.exit(0 if dec=="verified" else 1)
if __name__=="__main__": main()
