# -*- coding: utf-8 -*-
"""web-bot-auth-key-directory-observation/v1 — one fetch, one decision, one cache."""
import json,sys,os,base64,hashlib

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def thumb(j):
    k=j.get("kty")
    if k=="OKP": core={"crv":j["crv"],"kty":k,"x":j["x"]}
    elif k=="EC": core={"crv":j["crv"],"kty":k,"x":j["x"],"y":j["y"]}
    else: core={"e":j["e"],"kty":k,"n":j["n"]}
    return b64u(hashlib.sha256(json.dumps(core,separators=(",",":"),sort_keys=True).encode()).digest())

def run(case,base):
    exp_cache=list(case.get("cached") or [])
    f=case.get("fetch") or {}
    def out(dec,reason,cache,after): return {"decision":dec,"reason":reason,"cache":cache,"cacheAfter":after}
    kept=out("not_attributed","discovery_failed","kept",exp_cache)
    if f.get("outcome")!="response": return kept
    st=f.get("status") or 0
    if 300<=st<400: return out("not_attributed","redirect_not_followed","kept",exp_cache)
    if st!=200: return out("not_attributed","discovery_failed","kept",exp_cache)
    wk="/.well-known/http-message-signatures-directory" in (case.get("directoryUrl") or "")
    if wk and f.get("mediaType")!="application/http-message-signatures-directory+json":
        return out("not_attributed","not_a_directory","kept",exp_cache)
    b=f.get("body")
    try:
        raw=open(os.path.join(base,b),"rb").read() if b else b""
    except OSError: raw=b""
    if not raw.strip(): return out("not_attributed","not_a_directory","kept",exp_cache)
    try: doc=json.loads(raw)
    except Exception: return out("not_attributed","not_a_directory","kept",exp_cache)
    keys=doc.get("keys") if isinstance(doc,dict) else None
    if not isinstance(keys,list): return out("not_attributed","not_a_directory","kept",exp_cache)
    ids=[]
    for k in keys:
        try: t=thumb(k)
        except Exception: return out("not_attributed","not_a_directory","kept",exp_cache)
        kid=k.get("kid")
        if wk and kid is not None and kid!=t:
            return out("not_attributed","kid_not_thumbprint","replaced",[])
        ids.append(t)
    hit=case.get("keyid") in ids
    return out("attributed" if hit else "not_attributed","key_in_directory" if hit else "key_absent_from_directory","replaced",ids)

def main():
    p=sys.argv[1]; case=json.load(open(p,encoding="utf-8"))
    r=run(case,os.path.dirname(os.path.abspath(p)))
    print(json.dumps(r,sort_keys=True))
    sys.exit(0 if r["decision"]=="attributed" else 1)

if __name__=="__main__": main()
