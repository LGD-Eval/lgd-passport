#!/usr/bin/env python3
"""agent-principal-binding/v1 — one binding, two native forms, judged in a fixed order.

Contract: verifier case.json --json; prints {"decision","reason"};
exit 0 for verified, 1 for rejected.

The suite states the check order and makes it part of the contract, because a
case that fails two checks still has one expected reason:

    signature under the trusted key → echo of the template → terms not
    weakened → grant active → scope strings backed by access → agent →
    principal → scope

Forms:
  uma-for-agents  compact EdDSA JWS, agent echoes the proffered template
  hcp-grant       {"grant","kid","sig"} over the grant's RFC 8785 form

No import of the corpus package. Ed25519 is our own RFC 8032 code.
"""
import base64
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aigen_verify import ed25519_verify, canon, parse  # our own, not the package

UMA_ECHO = ("nonce", "family", "template_id", "terms_uri", "purpose", "scope")


def _b64u(s):
    s = s.strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _jws(path):
    raw = open(path, encoding="utf-8").read().strip()
    h, p, s = raw.split(".")
    header = json.loads(_b64u(h))
    claims = json.loads(_b64u(p))
    return header, claims, _b64u(s), (h + "." + p).encode()


def _pub_from_jwk(jwk):
    return _b64u(jwk["x"]) if jwk.get("kty") == "OKP" else None


def judge(case_path):
    case = json.load(open(case_path, encoding="utf-8"))
    d = os.path.dirname(os.path.abspath(case_path))
    req = case.get("request") or {}
    keys = case.get("keys") or {}

    if case.get("profile") == "uma-for-agents":
        header, claims, sig, signing_input = _jws(os.path.join(d, case["binding"]))
        pub = _pub_from_jwk(header.get("jwk") or {})
        trusted = bytes.fromhex(keys["agent"])
        if pub is None or pub != trusted or header.get("alg") != "EdDSA":
            return {"decision": "rejected", "reason": "signature_invalid"}
        if not ed25519_verify(pub, signing_input, sig):
            return {"decision": "rejected", "reason": "signature_invalid"}

        tpl = case.get("template") or {}
        for f in UMA_ECHO:
            if f not in claims or claims[f] != tpl.get(f):
                return {"decision": "rejected", "reason": "echo_mismatch"}
        if set(claims.get("prohibited") or []) != set(tpl.get("prohibited") or []):
            return {"decision": "rejected", "reason": "terms_weakened"}
        if (claims.get("expires_in") or 0) > (tpl.get("expires_in") or 0):
            return {"decision": "rejected", "reason": "terms_weakened"}

        if claims.get("iss") != req.get("agent"):
            return {"decision": "rejected", "reason": "agent_mismatch"}
        if claims.get("aud") != req.get("principal"):
            return {"decision": "rejected", "reason": "principal_mismatch"}
        granted = set(claims.get("scope") or [])
    else:  # hcp-grant
        env = json.load(open(os.path.join(d, case["binding"]), encoding="utf-8"))
        grant = env.get("grant") or {}
        pub = bytes.fromhex(keys[env.get("kid") or "authorization-service"])
        sig = base64.b64decode(env["sig"])
        if not ed25519_verify(pub, canon(parse(json.dumps(grant))).encode(), sig):
            return {"decision": "rejected", "reason": "signature_invalid"}

        if grant.get("status") != "active":
            return {"decision": "rejected", "reason": "grant_inactive"}

        backed = set()
        for acc in grant.get("access") or []:
            for cat in acc.get("categories") or []:
                for act in acc.get("actions") or []:
                    backed.add("hcp:%s:%s" % (cat, act))
        for s in grant.get("scopes") or []:
            if s not in backed:
                return {"decision": "rejected", "reason": "scope_not_backed"}

        if (grant.get("client") or {}).get("id") != req.get("agent"):
            return {"decision": "rejected", "reason": "agent_mismatch"}
        ap = (grant.get("authorizingPrincipal") or {}).get("id")
        sub = (grant.get("subject") or {}).get("id")
        if ap != req.get("principal"):
            return {"decision": "rejected", "reason": "principal_mismatch"}
        if ap != sub and not grant.get("delegation"):
            return {"decision": "rejected", "reason": "principal_mismatch"}
        granted = set(grant.get("scopes") or [])

    if not set(req.get("scope") or []) <= granted:
        return {"decision": "rejected", "reason": "scope_exceeded"}
    return {"decision": "verified", "reason": "agent_bound"}


def main(argv):
    out = judge(argv[1])
    print(json.dumps(out, sort_keys=True))
    return 0 if out["decision"] == "verified" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
