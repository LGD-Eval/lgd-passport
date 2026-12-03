#!/usr/bin/env python3
"""status-receipt-binding/v1 — a credential and an authority's status receipt.

Contract: verifier case.json --json; prints {"decision","reason"};
exit 0 accept, 1 reject.

The point of the corpus: a receipt that names the credential by identifier, or
signs the status and nothing else, vouches for every credential carrying that
identifier. So the digest of the credential's payload bytes is what binds the
capabilities and every key to the authority.

Check order is part of the contract (README, "The checks, in order"):
receipt malformed → receipt signature → bound (digest present) → credential
malformed → credential signatures → id → digest → window → status.
"""
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aigen_verify import ed25519_verify, canon, parse  # our own code

CRED_PT = "application/vnd.agent-evidence.agent-credential+json"
RCPT_PT = "application/vnd.agent-evidence.credential-status-receipt+json"
RCPT_MEMBERS = {"credential", "issuedAt", "status", "validUntil"}
CRED_MEMBERS = {"capabilities", "id", "keys", "name"}
STATUSES = {"active", "suspended", "revoked"}


def _pae(pt, payload):
    return (b"DSSEv1 %d %b %d %b" % (len(pt), pt.encode(), len(payload), payload))


def _b64(s):
    """Base64 or base64url; JWK `x` values are url-safe, DSSE `sig` values are standard."""
    s = (s or "").strip()
    s = s.replace("\n", "").replace("\r", "").replace(" ", "")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s)
    except Exception:
        return base64.urlsafe_b64decode(s.replace("-", "+").replace("_", "/"))


def _ts(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _keys_of(pk):
    if pk.get("kty") != "OKP" or pk.get("crv") != "Ed25519":
        return None
    return _b64(pk.get("x", ""))


def _reject(reason):
    return {"decision": "reject", "reason": reason}


def judge(case_path):
    d = os.path.dirname(os.path.abspath(case_path))
    case = json.load(open(case_path, encoding="utf-8"))
    receipt = json.load(open(os.path.join(d, case["receipt"]), encoding="utf-8"))
    credential = json.load(open(os.path.join(d, case["credential"]), encoding="utf-8"))
    authority = _b64(case["authorityKey"])

    # 1 — receipt shape
    try:
        r_payload = _b64(receipt["payload"])
        r_obj = json.loads(r_payload)
    except Exception:
        return _reject("receipt_malformed")
    if receipt.get("payloadType") != RCPT_PT:
        return _reject("receipt_malformed")
    sigs = receipt.get("signatures")
    if not isinstance(sigs, list) or len(sigs) != 1:
        return _reject("receipt_malformed")
    if not isinstance(r_obj, dict) or set(r_obj) != RCPT_MEMBERS:
        return _reject("receipt_malformed")
    if r_obj.get("status") not in STATUSES:
        return _reject("receipt_malformed")
    try:
        if not (_ts(r_obj["issuedAt"]) < _ts(r_obj["validUntil"])):
            return _reject("receipt_malformed")
    except Exception:
        return _reject("receipt_malformed")

    # 2 — receipt signature
    rsig = _b64(sigs[0].get("sig", ""))
    if not ed25519_verify(authority, _pae(RCPT_PT, r_payload), rsig):
        return _reject("receipt_signature_invalid")

    # 3 — bound by digest
    cred_ref = r_obj.get("credential") or {}
    digest = (cred_ref.get("digest") or {}).get("sha256")
    if not digest:
        return _reject("receipt_unbound")

    # 4 — credential shape
    try:
        c_payload = _b64(credential["payload"])
        c_obj = json.loads(c_payload)
    except Exception:
        return _reject("credential_malformed")
    if credential.get("payloadType") != CRED_PT:
        return _reject("credential_malformed")
    if not isinstance(c_obj, dict) or set(c_obj) != CRED_MEMBERS:
        return _reject("credential_malformed")
    caps = c_obj.get("capabilities")
    if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
        return _reject("credential_malformed")
    if caps != sorted(caps) or len(set(caps)) != len(caps):
        return _reject("credential_malformed")
    keys = c_obj.get("keys")
    if not isinstance(keys, list) or not keys:
        return _reject("credential_malformed")
    kids = []
    for k in keys:
        if not isinstance(k, dict) or _keys_of(k) is None or not isinstance(k.get("kid"), str):
            return _reject("credential_malformed")
        kids.append(k["kid"])
    if len(set(kids)) != len(kids):
        return _reject("credential_malformed")

    # 5 — credential signatures, each under the key its keyid names
    csigs = credential.get("signatures")
    if not isinstance(csigs, list) or not csigs:
        return _reject("credential_malformed")
    for entry in csigs:
        kid = entry.get("keyid") if isinstance(entry, dict) else None
        idx = kids.index(kid) if kid in kids else None
        if idx is None:
            return _reject("credential_signature_invalid")
        pub = _keys_of(keys[idx])
        if not ed25519_verify(pub, _pae(CRED_PT, c_payload), _b64(entry.get("sig", ""))):
            return _reject("credential_signature_invalid")

    # 6 — identifier
    if cred_ref.get("id") != c_obj.get("id"):
        return _reject("credential_id_mismatch")

    # 7 — digest of the credential's payload bytes
    if digest != hashlib.sha256(c_payload).hexdigest():
        return _reject("credential_digest_mismatch")

    # 8 — window: issuedAt inclusive, validUntil exclusive
    now = _ts(case["now"])
    if now < _ts(r_obj["issuedAt"]):
        return _reject("receipt_not_yet_valid")
    if not (now < _ts(r_obj["validUntil"])):
        return _reject("receipt_expired")

    # 9 — status
    if r_obj.get("status") != "active":
        return _reject("credential_not_active")

    return {"decision": "accept", "reason": "credential_bound"}


def main(argv):
    out = judge(argv[1])
    print(json.dumps(out, sort_keys=True))
    return 0 if out["decision"] == "accept" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
