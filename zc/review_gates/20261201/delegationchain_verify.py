#!/usr/bin/env python3
"""delegation-chain/v1 — is a signed chain of grants still inside what the root granted?

Contract: verifier record.json --json; prints {"decision","reason"};
exit 0 allow, 1 deny.

Fourteen checks, in the order the README prints them, because a chain that
fails two has one expected reason. A signature is Ed25519 over
b"probity-grant-v1\\x00" + the RFC 8785 form of the grant body; a key id is the
SHA-256 of the raw public key; a grant digest is the SHA-256 of the RFC 8785
form of the body.
"""
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aigen_verify import ed25519_verify, canon, parse  # our own code

CONTRACT = "https://probityai.github.io/agent-evidence-vectors/contract/delegation-chain/v1"
DOMAIN = b"probity-grant-v1\x00"


def _deny(reason):
    return {"decision": "deny", "reason": reason}


def _ts(text):
    if not isinstance(text, str):
        raise ValueError("time")
    # every time carries a UTC offset: a trailing Z or a ±hh:mm part
    if text.endswith("Z") or "+" in text[10:] or "-" in text[10:]:
        pass
    else:
        raise ValueError("offset")
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


def _digest(body):
    return hashlib.sha256(canon(parse(json.dumps(body))).encode()).hexdigest()


def _keyid(raw):
    return hashlib.sha256(raw).hexdigest()


def _set_of(spec):
    """A constraint is {"type":"one_of","values":[..]} — only that type occurs here."""
    if not isinstance(spec, dict) or spec.get("type") != "one_of":
        raise ValueError("constraint")
    vals = spec.get("values")
    if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
        raise ValueError("values")
    return set(vals)


def _fits(child, parent):
    return _set_of(child) <= _set_of(parent)


def _well_formed(g):
    if not isinstance(g, dict):
        return False
    body = g.get("body")
    if not isinstance(body, dict) or not isinstance(g.get("sig"), str):
        return False
    need = {"budget", "context", "expiresAt", "grantId", "holderKey",
            "issuerKey", "maxDepth", "notBefore", "parent", "tools"}
    if set(body) != need:
        return False
    if not isinstance(body["budget"], dict) or not isinstance(body["budget"].get("uses"), int):
        return False
    if isinstance(body["budget"].get("uses"), bool):
        return False
    if not isinstance(body["maxDepth"], int) or isinstance(body["maxDepth"], bool):
        return False
    for k in ("grantId", "holderKey", "issuerKey"):
        if not isinstance(body[k], str):
            return False
    if body["parent"] is not None and not isinstance(body["parent"], str):
        return False
    if not isinstance(body["tools"], dict) or not body["tools"]:
        return False
    for name, tool in body["tools"].items():
        if not isinstance(tool, dict) or set(tool) != {"args"}:
            return False
        if not isinstance(tool["args"], dict):
            return False
        for arg, spec in tool["args"].items():
            try:
                _set_of(spec)
            except ValueError:
                return False
    try:
        _set_of(body["context"]["audience"])
        _ts(body["notBefore"])
        _ts(body["expiresAt"])
    except Exception:
        return False
    return True


def judge(case_path):
    rec = json.load(open(case_path, encoding="utf-8"))

    if "contractId" not in rec:
        return _deny("contract_id_missing")
    if rec.get("contractId") != CONTRACT:
        return _deny("contract_id_unknown")

    chain = rec.get("chain")
    if not isinstance(chain, list) or not chain or not all(_well_formed(g) for g in chain):
        return _deny("malformed_record")
    try:
        at = _ts(rec.get("at"))
    except Exception:
        return _deny("malformed_record")
    roots = rec.get("rootKeyIds")
    if not isinstance(roots, list) or not roots:
        return _deny("malformed_record")

    # every signature under the grant's own issuerKey
    for g in chain:
        pub = _b64(g["body"]["issuerKey"])
        msg = DOMAIN + canon(parse(json.dumps(g["body"]))).encode()
        if not ed25519_verify(pub, msg, _b64(g["sig"])):
            return _deny("signature_invalid")

    # first issuer trusted, each later issuer is the holder above
    if _keyid(_b64(chain[0]["body"]["issuerKey"])) not in roots:
        return _deny("issuer_not_authorised")
    for i in range(1, len(chain)):
        if _keyid(_b64(chain[i]["body"]["issuerKey"])) != _keyid(_b64(chain[i - 1]["body"]["holderKey"])):
            return _deny("issuer_not_authorised")

    # parents
    if chain[0]["body"]["parent"] is not None:
        return _deny("parent_mismatch")
    for i in range(1, len(chain)):
        if chain[i]["body"]["parent"] != _digest(chain[i - 1]["body"]):
            return _deny("parent_mismatch")

    # windows
    for g in chain:
        b = g["body"]
        if not (_ts(b["notBefore"]) <= at <= _ts(b["expiresAt"])):
            return _deny("grant_not_in_window")

    # depth falls by at least one
    for i in range(1, len(chain)):
        if chain[i]["body"]["maxDepth"] > chain[i - 1]["body"]["maxDepth"] - 1:
            return _deny("depth_exceeded")

    # each grant inside its parent: tools, arguments, audience, expiry, budget
    for i in range(1, len(chain)):
        child, parent = chain[i]["body"], chain[i - 1]["body"]
        for name, tool in child["tools"].items():
            if name not in parent["tools"]:
                return _deny("widens_tools")
        for name, tool in child["tools"].items():
            for arg, spec in tool["args"].items():
                pspec = (parent["tools"][name]["args"] or {}).get(arg)
                if pspec is None or not _fits(spec, pspec):
                    return _deny("widens_arguments")
        if not _fits(child["context"]["audience"], parent["context"]["audience"]):
            return _deny("widens_audience")
        if _ts(child["expiresAt"]) > _ts(parent["expiresAt"]):
            return _deny("widens_expiry")
        if child["budget"]["uses"] > parent["budget"]["uses"]:
            return _deny("widens_budget")

    # revocation
    revoked = set(rec.get("revoked") or [])
    if any(_digest(g["body"]) in revoked for g in chain):
        return _deny("ancestor_revoked")

    # receiver in the last grant's audience
    if (rec.get("receiver") or "") not in _set_of(chain[-1]["body"]["context"]["audience"]):
        return _deny("receiver_outside_audience")

    return {"decision": "allow", "reason": "chain_valid"}


def _b64(s):
    s = (s or "").strip() + "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s)
    except Exception:
        return base64.urlsafe_b64decode(s.replace("-", "+").replace("_", "/"))


def main(argv):
    out = judge(argv[1])
    print(json.dumps(out, sort_keys=True))
    return 0 if out["decision"] == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
