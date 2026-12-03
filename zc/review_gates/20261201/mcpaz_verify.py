# -*- coding: utf-8 -*-
"""mcp-authz-observation/v1 — verifier. Prints {verdict, codes} on the last stdout line."""
import json,sys,base64,hashlib,re

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def thumb(jwk):
    if jwk.get("kty")=="EC": core={"crv":jwk["crv"],"kty":"EC","x":jwk["x"],"y":jwk["y"]}
    else: core={"e":jwk["e"],"kty":"RSA","n":jwk["n"]}
    return b64u(hashlib.sha256(json.dumps(core,separators=(",",":"),sort_keys=True).encode()).digest())
def chal(s):
    if not s: return (None,{})
    p=s.strip().split(None,1); sch=p[0] if p else None
    prm=dict(re.findall(r'([A-Za-z_]+)="([^"]*)"',p[1] if len(p)>1 else ""))
    return (sch,prm)
def clean_url(u):
    if not isinstance(u,str) or not u.startswith("https://"): return False
    rest=u[8:]
    if any(c in u for c in "#") or "@" in rest or "?" in u: return False
    host=rest.split("/")[0]
    if not host or "." not in host: return False
    segs=rest.split("/")[1:]
    if any(x in (".","..") for x in segs): return False
    return True

def run(o):
    c=set(); now=o.get("evaluated_at")
    srv=o.get("server") or {}
    obs=o.get("observed") or {}
    prm=obs.get("prm"); prmb=(prm or {}).get("body") or {}
    asm=obs.get("as_metadata") or {}; asb=asm.get("body") if isinstance(asm.get("body"),dict) else None
    if prm is not None:
        served=(prm.get("status") or 0)==200 and prmb!={}
        if not served: c.add("prm-not-served")
        if served:
            if "resource" in prmb and prmb.get("resource")!=srv.get("resource"): c.add("prm-resource-not-identical")
            if not prmb.get("authorization_servers"): c.add("prm-authorization-servers-missing")
            if "header" not in (prmb.get("bearer_methods_supported") or []): c.add("prm-bearer-header-missing")
            if "offline_access" in (prmb.get("scopes_supported") or []): c.add("prm-scope-offline-access")
    if asm:
        if asb is None: c.add("as-metadata-not-json")
        else:
            if asb.get("issuer")!=srv.get("issuer"): c.add("as-issuer-mismatch")
            servers=prmb.get("authorization_servers") or []
            if servers and asb.get("issuer") not in servers: c.add("as-issuer-not-in-prm")
            if "S256" not in (asb.get("code_challenge_methods_supported") or []): c.add("as-pkce-s256-missing")
            if "code" not in (asb.get("response_types_supported") or []): c.add("as-response-type-code-missing")
            if not asb.get("registration_endpoint"): c.add("as-registration-endpoint-missing")
            if not asb.get("token_endpoint"): c.add("as-required-field-missing")
    u=obs.get("unauthenticated") or {}
    if u:
        sch,pr=chal(u.get("www_authenticate"))
        if u.get("status")!=401: c.add("unauthenticated-request-accepted")
        elif sch is None: c.add("challenge-missing")
        elif sch.lower()!="bearer": c.add("challenge-scheme-not-bearer")
        else:
            if not pr.get("resource_metadata"): c.add("challenge-resource-metadata-missing")
            if "offline_access" in (pr.get("scope") or "").split(): c.add("challenge-scope-offline-access")
    us=obs.get("under_scoped") or {}
    if us:
        if us.get("status")==200: c.add("required-scope-not-enforced")
        elif us.get("status")!=403: c.add("challenge-insufficient-scope-not-403")
        elif 'insufficient_scope' not in (us.get("www_authenticate") or ""): c.add("challenge-insufficient-scope-not-403")
    if not srv.get("resource"): c.add("config-resource-url-missing")
    valid=((srv.get("registration") or {}).get("valid_scopes") or [])
    if any(s not in valid for s in (srv.get("required_scopes") or [])): c.add("config-scopes-not-obtainable")
    dp=obs.get("dpop")
    if dp:
        pr=(dp.get("proof") or {}); h=pr.get("header") or {}; cl=pr.get("claims") or {}; jwk=h.get("jwk") or {}
        if h.get("typ")!="dpop+jwt": c.add("dpop-proof-typ-invalid")
        if h.get("alg") not in ("ES256","ES384","ES512","RS256","RS384","RS512","PS256","EdDSA"): c.add("dpop-proof-alg-not-asymmetric")
        if any(k in jwk for k in ("d","p","q","dp","dq","qi","k")): c.add("dpop-proof-key-private")
        if cl.get("htm")!=dp.get("request_method"): c.add("dpop-htm-mismatch")
        if cl.get("htu")!=dp.get("request_url"): c.add("dpop-htu-mismatch")
        want=b64u(hashlib.sha256((dp.get("access_token") or "").encode()).digest())
        if cl.get("ath")!=want: c.add("dpop-ath-mismatch")
        if jwk and ((dp.get("token_claims") or {}).get("cnf") or {}).get("jkt")!=thumb(jwk): c.add("dpop-key-binding-mismatch")
        if cl.get("jti") in (dp.get("seen_jtis") or []): c.add("dpop-proof-replayed")
    wf=obs.get("workload_federation")
    if wf:
        t=((wf.get("subject_token") or {}).get("claims") or {})
        if t.get("iss") not in (wf.get("trusted_issuers") or []): c.add("wif-issuer-untrusted")
        if t.get("aud")!=wf.get("expected_audience"): c.add("wif-audience-mismatch")
        if t.get("exp") is not None and now is not None and t["exp"]<=now: c.add("wif-token-expired")
        binds=wf.get("bindings") or {}
        if t.get("sub") not in binds: c.add("wif-subject-unbound")
        if any(s not in binds.get(t.get("sub"),[]) for s in (wf.get("granted_scopes") or [])): c.add("wif-scope-widened")
    cm=obs.get("client_metadata")
    if cm:
        if not clean_url(cm.get("client_id")): c.add("cimd-client-id-not-a-clean-https-url")
        if (cm.get("document") or {}).get("client_id")!=cm.get("client_id"): c.add("cimd-document-client-id-mismatch")
        if cm.get("redirect_uri") not in ((cm.get("document") or {}).get("redirect_uris") or []): c.add("cimd-redirect-uri-unregistered")
        if (cm.get("as_metadata") or {}).get("client_id_metadata_document_supported") is not True: c.add("cimd-support-not-advertised")
        if (cm.get("document") or {}).get("token_endpoint_auth_method") not in (None,"none"): c.add("cimd-symmetric-authentication")
    ij=obs.get("id_jag")
    if ij:
        a=ij.get("assertion") or {}; h=a.get("header") or {}; cl=a.get("claims") or {}
        if h.get("typ")!="oauth-id-jag+jwt": c.add("id-jag-typ-invalid")
        if cl.get("aud")!=ij.get("resource_as_issuer"): c.add("id-jag-audience-mismatch")
        if cl.get("client_id")!=ij.get("requesting_client_id"): c.add("id-jag-client-mismatch")
        if cl.get("exp") is not None and now is not None and cl["exp"]<=now: c.add("id-jag-expired")
        if not cl.get("jti"): c.add("id-jag-jti-missing")
    return sorted(c)

def main():
    o=json.load(open(sys.argv[1],encoding="utf-8"))
    codes=run(o)
    print(json.dumps({"verdict":"invalid" if codes else "valid","codes":codes},sort_keys=True))
    sys.exit(0 if not codes else 1)

if __name__=="__main__": main()
