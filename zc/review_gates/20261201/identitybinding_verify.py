#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent-did-identity-binding/v1 — independent verifier (stdlib + `cryptography`).

A record signed by an agent names its subject by DID. A verifier that checks the DSSE
signature and nothing else learns that some key signed the bytes; it does not learn
that the key belongs to the DID the record is about. Five rejected records here carry
a signature that verifies under the key the envelope names — and are still wrong.

Seven checks in order: DID shape → signer is subject → resolution exists →
did:wba e1_ fingerprint is the RFC 7638 thumbprint of an authorised Ed25519 Multikey →
the version in effect at signing time still carries the key and is not deactivated →
the key is under authentication/assertionMethod → DSSE signature over PAE.

    python3 identitybinding_verify.py <case.json> --json   -> verified/rejected
"""
import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime

CHECKS = ("did_malformed", "signer_not_subject", "did_unresolvable",
          "binding_fingerprint_mismatch", "key_rotated_out", "key_not_authorized",
          "signature_invalid")
AUTHORISING = ("authentication", "assertionMethod")
MULTIKEY_ED25519 = b"\xed\x01"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_HOST = (r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
         r"[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:%3A[0-9]{1,5})?")
_SEGMENT = r"[A-Za-z0-9._-]+"
DID_WEB = re.compile(rf"did:web:{_HOST}(?::{_SEGMENT})*")
DID_WBA = re.compile(rf"did:wba:{_HOST}(?:(?::{_SEGMENT})*:e1_[A-Za-z0-9_-]{{43}})?")


def well_formed(did):
    return bool(DID_WEB.fullmatch(did) or DID_WBA.fullmatch(did))


def b58decode(text):
    n = 0
    for ch in text:
        i = B58.find(ch)
        if i < 0:
            raise ValueError("not base58-btc")
        n = n * 58 + i
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + body


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwk_thumbprint(public):
    member = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": b64url(public)},
                        separators=(",", ":"), sort_keys=True)
    return b64url(hashlib.sha256(member.encode()).digest())


def public_key(method):
    if not isinstance(method, dict):
        return None
    mb = method.get("publicKeyMultibase")
    if isinstance(mb, str) and mb.startswith("z"):
        try:
            raw = b58decode(mb[1:])
        except ValueError:
            return None
        return raw[2:] if raw[:2] == MULTIKEY_ED25519 and len(raw) == 34 else None
    jwk = method.get("publicKeyJwk")
    if isinstance(jwk, dict) and jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
        try:
            raw = base64.urlsafe_b64decode(str(jwk.get("x", "")) + "==")
        except (ValueError, base64.binascii.Error):
            return None
        return raw if len(raw) == 32 else None
    return None


def when(v):
    return datetime.fromisoformat(str(v).replace("Z", "+00:00"))


def absolute(doc, ref):
    return f"{doc.get('id', '')}{ref}" if ref.startswith("#") else ref


def methods(doc):
    found = {}
    for rel in ("verificationMethod", *AUTHORISING):
        for entry in doc.get(rel, []):
            if isinstance(entry, dict):
                found[absolute(doc, str(entry.get("id", "")))] = entry
    return found


def authorised(doc, keyid):
    for rel in AUTHORISING:
        for entry in doc.get(rel, []):
            ref = entry.get("id", "") if isinstance(entry, dict) else entry
            if absolute(doc, str(ref)) == keyid:
                return True
    return False


def ed25519_verify(pub, message, sig):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def pae(payload_type, payload):
    return (b"DSSEv1 " + str(len(payload_type)).encode() + b" " + payload_type.encode()
            + b" " + str(len(payload)).encode() + b" " + payload)


class Case:
    def __init__(self, case_path):
        case = json.loads(open(case_path, "rb").read().decode("utf-8"))
        base = os.path.dirname(os.path.abspath(case_path))
        env = json.loads(open(os.path.join(base, case["envelope"]), "rb").read().decode("utf-8"))
        record = json.loads(base64.b64decode(env["payload"]))
        self.envelope = env
        self.subject = str(record["subject"]["id"])
        self.signed_at = when(record["signedAt"])
        self.keyid = str(env["signatures"][0]["keyid"])
        self.signer = self.keyid.split("#", 1)[0]
        name = case.get("resolutions", {}).get(self.signer)
        self.resolution = None
        if name is not None and os.path.isfile(os.path.join(base, name)):
            self.resolution = json.loads(open(os.path.join(base, name), "rb").read().decode("utf-8"))

    def versions(self):
        return list(self.resolution["versions"]) if self.resolution else []

    def in_effect(self):
        current = None
        for v in self.versions():
            if when(v["didDocumentMetadata"]["updated"]) <= self.signed_at:
                current = v
        return current

    def method(self):
        for v in reversed(self.versions()):
            m = methods(v["didDocument"]).get(self.keyid)
            if m is not None:
                return m
        return None


def fingerprint_mismatch(c):
    if not c.signer.startswith("did:wba:") or ":e1_" not in c.signer:
        return False
    version = c.in_effect()
    if version is None:
        return False
    doc = version["didDocument"]
    segment = c.signer.rsplit(":", 1)[1]
    table = methods(doc)
    for entry in doc.get("authentication", []):
        ref = entry.get("id", "") if isinstance(entry, dict) else entry
        m = table.get(absolute(doc, str(ref)))
        key = public_key(m) if m and m.get("type") == "Multikey" else None
        if key is not None and segment == "e1_" + jwk_thumbprint(key):
            return False
    return True


def rotated_out(c):
    version = c.in_effect()
    reached = [v for v in c.versions() if when(v["didDocumentMetadata"]["updated"]) <= c.signed_at]
    if version is None or not any(authorised(v["didDocument"], c.keyid) for v in reached):
        return False
    doc, meta = version["didDocument"], version["didDocumentMetadata"]
    if doc.get("deactivated") is True or meta.get("deactivated") is True:
        return True
    return not authorised(doc, c.keyid)


def not_authorised(c):
    version = c.in_effect()
    return version is None or not authorised(version["didDocument"], c.keyid)


def signature_verifies(c):
    method = c.method()
    key = public_key(method) if method else None
    if key is None:
        return False
    try:
        sig = base64.b64decode(str(c.envelope["signatures"][0]["sig"]), validate=True)
        payload = base64.b64decode(str(c.envelope["payload"]), validate=True)
    except (ValueError, base64.binascii.Error):
        return False
    return ed25519_verify(key, pae(str(c.envelope["payloadType"]), payload), sig)


def decide(case_path):
    c = Case(case_path)
    checks = {
        "did_malformed": lambda: not (well_formed(c.subject) and well_formed(c.signer)),
        "signer_not_subject": lambda: c.signer != c.subject,
        "did_unresolvable": lambda: c.resolution is None,
        "binding_fingerprint_mismatch": lambda: fingerprint_mismatch(c),
        "key_rotated_out": lambda: rotated_out(c),
        "key_not_authorized": lambda: not_authorised(c),
        "signature_invalid": lambda: not signature_verifies(c),
    }
    for name in CHECKS:
        try:
            if checks[name]():
                return "rejected", name
        except (KeyError, TypeError, ValueError, AttributeError, IndexError):
            return "rejected", name
    return "verified", "subject_bound"


def main(argv):
    if len(argv) < 2:
        return 1
    decision, reason = decide(argv[1])
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "verified" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
