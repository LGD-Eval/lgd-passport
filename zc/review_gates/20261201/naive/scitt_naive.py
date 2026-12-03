#!/usr/bin/env python3
"""Shallow reader: the COSE_Sign1 envelope and its signature, nothing inside it.

Parses the Transparent Statement, checks that the statement's own signature
verifies under a trusted issuer key. It does not reattach a detached payload's
subject, does not read the CWT claims, does not look at crit, and never opens a
receipt, so every fault that lives in the carriage rather than in the envelope
is invisible to it. Kept to show what the deep verifier buys.
"""
import json
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import cbor


def b64(s):
    import base64
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def key(jwk):
    x = jwk.get("x") or ""
    raw = bytes.fromhex(x) if len(x) == 64 else b64(x)
    return Ed25519PublicKey.from_public_bytes(raw)


def main(argv):
    v = json.load(open(argv[1], encoding="utf-8"))
    try:
        raw = bytes.fromhex(v["transparentStatement"])
        value = cbor.loads_strict(raw)
        protected, unprotected, payload, signature = value.value
        if payload is None:
            payload = bytes.fromhex(v["detachedPayload"])
        message = cbor.canonical(["Signature1", protected, b"", payload])
        ok = any(_verify(i.get("key") or {}, signature, message) for i in v["trust"]["issuers"])
        print(json.dumps({"verdict": "valid" if ok else "invalid"}))
        return 0 if ok else 1
    except Exception:
        print(json.dumps({"verdict": "invalid"}))
        return 1


def _verify(jwk, sig, message):
    try:
        key(jwk).verify(sig, message)
        return True
    except Exception:
        return False


if __name__ == "__main__":
    sys.exit(main(sys.argv))
