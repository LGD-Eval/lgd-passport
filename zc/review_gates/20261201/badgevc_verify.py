#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""badge-vc-verify/v1 — independent verifier (stdlib + `cryptography` for Ed25519).

A verifier that accepts an agent badge as a compact JWS has to decide five separate
things; one that decides fewer accepts a badge it should refuse: header shape, issuer
trusted AND the kid belongs to that same issuer, signature over the exact bytes
`header.payload`, validity window, and revocation in the issuer's own store (the copy
the holder presents is the holder's claim).

    python3 badgevc_verify.py <case.json> --json   -> allow/deny
"""
import base64
import binascii
import hashlib
import json
import re
import sys
from datetime import datetime

CONTRACT_ID = "https://probityai.github.io/agent-evidence-vectors/contract/badge-vc-verify/v1"
B64URL = re.compile(r"[A-Za-z0-9_-]*")
KID = re.compile(r"(did:[a-z0-9]+:[^#\s]+)#([^#\s]+)")
RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})")
CHECKS = (
    "contract_id_missing", "contract_id_unknown", "malformed_case", "jws_malformed",
    "credential_malformed", "issuer_not_trusted", "issuer_key_binding",
    "signature_invalid", "not_yet_valid", "expired", "revoked",
)


class Malformed(ValueError):
    pass


def b64url_decode(text):
    if not isinstance(text, str) or not B64URL.fullmatch(text) or len(text) % 4 == 1:
        raise Malformed("not base64url")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise Malformed("not base64url") from exc
    if base64.urlsafe_b64encode(data).decode().rstrip("=") != text:
        raise Malformed("not canonical base64url")
    return data


def _no_dup(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Malformed("duplicate member")
        out[k] = v
    return out


def _no_const(name):
    raise Malformed("not JSON")


def strict_json(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_dup, parse_constant=_no_const)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Malformed(str(exc)) from exc


def parse_time(text):
    if not (isinstance(text, str) and RFC3339.fullmatch(text)):
        raise Malformed("not RFC 3339")
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Malformed(str(exc)) from exc


def text(v):
    return isinstance(v, str) and bool(v)


def issuers_malformed(issuers):
    for entry in issuers.values():
        keys = entry.get("keys") if isinstance(entry, dict) else None
        if not isinstance(keys, dict):
            return True
        for fragment, key in keys.items():
            if not (text(fragment) and isinstance(key, str)):
                return True
            try:
                if len(b64url_decode(key)) != 32:
                    return True
            except Malformed:
                return True
    return False


def case_malformed(case):
    if not (text(case.get("credential")) and isinstance(case.get("issuers"), dict)):
        return True
    try:
        parse_time(case.get("verificationTime"))
    except Malformed:
        return True
    trusted = case.get("trustedIssuers")
    if not (isinstance(trusted, list) and all(text(t) for t in trusted)):
        return True
    status = case.get("status")
    if not (isinstance(status, dict) and isinstance(status.get("revoked"), list)
            and all(text(r) for r in status["revoked"])):
        return True
    return issuers_malformed(case["issuers"])


def split_token(token):
    parts = token.split(".")
    if len(parts) != 3:
        raise Malformed("not three parts")
    for p in parts:
        b64url_decode(p)
    return parts[0], parts[1], parts[2]


def header_of(token):
    hp, _, _ = split_token(token)
    h = strict_json(b64url_decode(hp))
    if not isinstance(h, dict) or h.get("alg") != "EdDSA":
        raise Malformed("alg is not EdDSA")
    kid = h.get("kid")
    if not (isinstance(kid, str) and KID.fullmatch(kid)):
        raise Malformed("kid is not <did>#<fragment>")
    return h


def payload_of(token):
    _, pp, _ = split_token(token)
    return strict_json(b64url_decode(pp))


def credential_malformed(case):
    try:
        payload = payload_of(case["credential"])
    except Malformed:
        return True
    if not isinstance(payload, dict):
        return True
    if not (text(payload.get("id")) and text(payload.get("issuer"))):
        return True
    kinds = payload.get("type")
    kinds = [kinds] if isinstance(kinds, str) else kinds
    if not (isinstance(kinds, list) and "VerifiableCredential" in kinds):
        return True
    subject = payload.get("credentialSubject")
    if not (isinstance(subject, dict) and text(subject.get("id"))):
        return True
    try:
        parse_time(payload.get("issuanceDate"))
        if "expirationDate" in payload:
            parse_time(payload["expirationDate"])
    except Malformed:
        return True
    return False


def kid_of(case):
    m = KID.fullmatch(header_of(case["credential"])["kid"])
    return m.group(1), m.group(2)


def binding_fails(case):
    payload = payload_of(case["credential"])
    did, fragment = kid_of(case)
    keys = case["issuers"].get(did, {}).get("keys", {})
    return bool(did != payload["issuer"] or fragment not in keys)


def ed25519_verify(pub, message, sig):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def signature_fails(case):
    did, fragment = kid_of(case)
    encoded = case["issuers"].get(did, {}).get("keys", {}).get(fragment)
    if encoded is None:
        return True
    hp, pp, sp = split_token(case["credential"])
    return not ed25519_verify(b64url_decode(encoded), f"{hp}.{pp}".encode("ascii"), b64url_decode(sp))


def time_after(payload, member, at, strict):
    try:
        moment = parse_time(payload.get(member))
    except Malformed:
        return False
    return moment > at if strict else moment <= at


def jws_bad(case):
    try:
        header_of(case["credential"])
    except Malformed:
        return True
    return False


def decide(case):
    def at():
        return parse_time(case["verificationTime"])

    def payload():
        return payload_of(case["credential"])

    checks = {
        "contract_id_missing": lambda: "contractId" not in case,
        "contract_id_unknown": lambda: case.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "malformed_case": lambda: case_malformed(case),
        "jws_malformed": lambda: jws_bad(case),
        "credential_malformed": lambda: credential_malformed(case),
        "issuer_not_trusted": lambda: payload()["issuer"] not in case["trustedIssuers"],
        "issuer_key_binding": lambda: binding_fails(case),
        "signature_invalid": lambda: signature_fails(case),
        "not_yet_valid": lambda: time_after(payload(), "issuanceDate", at(), True),
        "expired": lambda: "expirationDate" in payload() and time_after(payload(), "expirationDate", at(), False),
        "revoked": lambda: payload()["id"] in case["status"]["revoked"],
    }
    for name in CHECKS:
        try:
            if checks[name]():
                return "deny", name
        except (Malformed, KeyError, TypeError, ValueError, AttributeError, AssertionError):
            return "deny", name
    return "allow", "verified"



def main(argv):
    if len(argv) < 2:
        return 1
    case = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    decision, reason = decide(case)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
