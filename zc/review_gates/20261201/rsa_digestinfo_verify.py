#!/usr/bin/env python3
"""rsa-digestinfo/v1 — RSASSA-PKCS1-v1_5 SHA-256 judged by the whole block.

Contract: verifier <case-dir>/record.json --json
prints {"decision","reason"}; exit 0 valid, 1 invalid, 2 profile-dependent.

Rule: recover the full encoded block with the public exponent and compare it
byte for byte against the exact RFC 8017 DigestInfo block for SHA-256. A
signature whose block merely *ends* in the right digest is not accepted.
"""
import base64
import hashlib
import json
import sys

# DER: SEQUENCE(30 31) { SEQUENCE(30 0d) { OID 2.16.840.1.101.3.4.2.1, NULL }, OCTET STRING 04 20 }
SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")
# the same DigestInfo with the NULL parameters omitted
SHA256_DIGESTINFO_NO_NULL = bytes.fromhex("302f300b06096086480165030402010420")


def _b64u(s):
    if isinstance(s, bytes):
        return s
    s = s.strip()
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _int(b):
    return int.from_bytes(b, "big")


def judge(record):
    key = record["key"]
    n = _int(_b64u(key["n"]))
    e = _int(_b64u(key["e"]))
    sig = _b64u(record["signature"])
    k = (n.bit_length() + 7) // 8

    if len(sig) != k:
        return {"decision": "invalid", "reason": "signature_length"}
    s = _int(sig)
    if s >= n:
        return {"decision": "invalid", "reason": "signature_length"}

    block = pow(s, e, n).to_bytes(k, "big")
    algo = (record.get("hash") or "sha-256").lower().replace("_", "-")
    if algo != "sha-256":
        return {"decision": "invalid", "reason": "block_not_exact_encoding"}
    digest = hashlib.sha256(str(record["message"]).encode("utf-8")).digest()

    exact = b"\x00\x01" + b"\xff" * (k - 3 - len(SHA256_DIGESTINFO) - 32) + b"\x00" + SHA256_DIGESTINFO + digest
    no_null = b"\x00\x01" + b"\xff" * (k - 3 - len(SHA256_DIGESTINFO_NO_NULL) - 32) + b"\x00" + SHA256_DIGESTINFO_NO_NULL + digest

    if block == exact:
        return {"decision": "valid", "reason": "rfc8017"}
    if block == no_null:
        return {"decision": "profile-dependent", "reason": "absent_null_parameters"}
    return {"decision": "invalid", "reason": "block_not_exact_encoding"}


def main(argv):
    record = json.load(open(argv[1], encoding="utf-8"))
    out = judge(record)
    print(json.dumps(out, sort_keys=True))
    return {"valid": 0, "invalid": 1, "profile-dependent": 2}.get(out["decision"], 1)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
