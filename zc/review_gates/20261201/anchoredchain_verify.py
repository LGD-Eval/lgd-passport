#!/usr/bin/env python3
"""Independent verifier for the anchored-record-chain suite (external contract).

Contract (from the suite's own README/reader docstring, reimplemented independently):
    <verifier> <case.json> --json
  -> one JSON object on stdout with keys "decision" and "reason"
  -> exit 0 for "verified", 1 for "rejected"

Nothing here imports the suite's reference reader. Canonical JSON (RFC 8785)
and Ed25519 verification are implemented locally: `cryptography` when present,
otherwise the `openssl` CLI. If neither is available the verifier REFUSES
(exit 1 with reason "no_ed25519_backend") instead of guessing.
"""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from decimal import Decimal
from pathlib import Path

GENESIS = "0" * 64
CHECKS = (
    "signature_invalid",
    "anchor_signature_invalid",
    "record_from_other_chain",
    "chain_link_broken",
    "anchored_head_missing",
    "anchored_head_mismatch",
)

# ---------------------------------------------------------------- RFC 8785


def _jcs_string(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_number(v) -> str:
    if isinstance(v, int):
        return str(v)
    d = Decimal(repr(float(v)))
    if d == d.to_integral_value() and abs(d) < 1e21:
        return str(int(d))
    txt = format(d.normalize(), "f") if abs(d) < 1e-6 or abs(d) >= 1e21 else repr(float(v))
    return txt


def jcs(value) -> bytes:
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, str):
        return _jcs_string(value).encode("utf-8")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _jcs_number(value).encode()
    if isinstance(value, list):
        return b"[" + b",".join(jcs(v) for v in value) + b"]"
    if isinstance(value, dict):
        parts = []
        for k in sorted(value.keys()):
            parts.append(_jcs_string(k).encode("utf-8") + b":" + jcs(value[k]))
        return b"{" + b",".join(parts) + b"}"
    raise TypeError(f"not a JSON value: {type(value)!r}")


# ---------------------------------------------------------------- Ed25519

def _ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except Exception:
        return _ed25519_verify_openssl(public_key, message, signature)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def _ed25519_verify_openssl(public_key: bytes, message: bytes, signature: bytes) -> bool:
    # SubjectPublicKeyInfo DER wrapper for a raw 32-byte Ed25519 key.
    der = bytes.fromhex("302a300506032b6570032100") + public_key
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        (p / "k.der").write_bytes(der)
        subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(p / "k.der"),
                        "-out", str(p / "k.pem")], capture_output=True, check=False)
        (p / "m.bin").write_bytes(message)
        (p / "s.bin").write_bytes(signature)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(p / "k.pem"),
                            "-rawin", "-in", str(p / "m.bin"), "-sigfile", str(p / "s.bin")],
                           capture_output=True, check=False)
        return r.returncode == 0


def _signed(envelope, body_key: str, key: bytes) -> bool:
    if not isinstance(envelope, dict) or not isinstance(envelope.get(body_key), dict):
        return False
    try:
        sig = base64.b64decode(str(envelope.get("sig", "")), validate=True)
    except Exception:
        return False
    if len(sig) != 64 or len(key) != 32:
        return False
    return _ed25519_verify(key, jcs(envelope[body_key]), sig)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- decision

def decide(case_path: Path) -> dict[str, str]:
    case = json.loads(case_path.read_text(encoding="utf-8"))
    base = case_path.parent
    lines = [ln for ln in (base / case["store"]).read_bytes().split(b"\n") if ln]
    anchor = json.loads((base / case["anchor"]).read_text(encoding="utf-8"))
    try:
        envelopes = [json.loads(ln) for ln in lines]
        producer = bytes.fromhex(case["keys"]["producer"])
        anchor_key = bytes.fromhex(case["keys"]["anchor"])
    except Exception:
        return {"decision": "rejected", "reason": "signature_invalid"}

    fails = {
        "signature_invalid": not all(_signed(e, "record", producer) for e in envelopes),
        "anchor_signature_invalid": not _signed(anchor, "anchor", anchor_key),
        "record_from_other_chain": any(
            not isinstance(e.get("record"), dict) or e["record"].get("chain") != case["chain"]
            for e in envelopes),
        "chain_link_broken": any(
            (not isinstance(e.get("record"), dict))
            or e["record"].get("prev") != (GENESIS if i == 0 else _sha(lines[i - 1]))
            for i, e in enumerate(envelopes)),
        "anchored_head_missing": (
            not isinstance(anchor.get("anchor"), dict)
            or not isinstance(anchor["anchor"].get("index"), int)
            or anchor["anchor"]["index"] >= len(lines)
            or anchor["anchor"]["index"] < 0),
    }
    fails["anchored_head_mismatch"] = fails["anchored_head_missing"] or (
        _sha(lines[anchor["anchor"]["index"]]) != anchor["anchor"].get("head"))

    for name in CHECKS:
        if fails.get(name):
            return {"decision": "rejected", "reason": name}
    after = len(lines) - 1 - int(anchor["anchor"]["index"])
    reason = "records_after_last_anchor" if after > 0 else "chain_anchored"
    return {"decision": "verified", "reason": reason}


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(json.dumps({"decision": "rejected", "reason": "usage: <case.json> --json"}))
        return 1
    case_path = Path(argv[1])
    try:
        out = decide(case_path)
    except Exception as exc:  # malformed case is a rejection, never a pass
        out = {"decision": "rejected", "reason": f"unreadable_case: {type(exc).__name__}"}
    print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))
    return 0 if out["decision"] == "verified" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
