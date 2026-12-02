#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""receipt-signature-conformance — independent verifier (stdlib + `cryptography`).

A signed decision receipt in the envelope shape of draft-farley-acta-signed-receipts-03,
judged from the record and an EXTERNAL key set only (the key is never read from the
receipt), then its chain position, then, with the gaps closed, the revocation rule
(RS-G-001) and the commitment-time rule (RS-G-002).

Contract: the receipt path is the last argument; AEV_RECEIPT_JWKS names the key set;
AEV_RECEIPT_CONTEXT optionally names {"chain":[paths], "commitment":path,
"commitmentLoggedAt":...}. Exit 0 valid, 1 invalid, 2 undecidable; the last stdout
line is {"verdict":..., "code":...} and agrees with the exit status.

Gap policy: this verifier CLOSES the two gaps the draft leaves open and says so —
it answers the closing rule's verdict rather than the draft's on those members.
"""
import base64
import hashlib
import json
import math
import os
import sys
from datetime import datetime
from decimal import Decimal

VALID, INVALID, UNDECIDABLE = "valid", "invalid", "undecidable"
EXIT = {VALID: 0, INVALID: 1, UNDECIDABLE: 2}
CONTROL = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r"}
LINK = None  # filled by _link_re


class Refusal(ValueError):
    pass


def number(v):
    if not math.isfinite(v):
        raise Refusal("non-finite")
    if v == 0:
        return "0"
    if v < 0:
        return "-" + number(-v)
    _, digits_t, exponent = Decimal(repr(v)).as_tuple()
    if not isinstance(exponent, int):
        raise Refusal("non-finite")
    every = "".join(str(d) for d in digits_t)
    digits = every.rstrip("0")
    exponent += len(every) - len(digits)
    k = len(digits)
    n = k + exponent
    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + digits
    e = n - 1
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    return f"{mantissa}e{'+' if e >= 0 else '-'}{abs(e)}"


def jstring(text):
    out = ['"']
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise Refusal("lone surrogate")
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code < 0x20:
            out.append(CONTROL.get(code, "\\u%04x" % code))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if abs(v) >= 1 << 64:
            raise Refusal("integer beyond double range")
        return number(float(v))
    if isinstance(v, float):
        return number(v)
    if isinstance(v, str):
        return jstring(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(i) for i in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(jstring(k) + ":" + jcs(v[k]) for k in keys) + "}"
    raise Refusal("not a JSON value")


class Obj(dict):
    repeated = False


def _pairs(pairs):
    out = Obj()
    for k, v in pairs:
        if k in out:
            out.repeated = True
        out[k] = v
    return out


def repeats(value):
    if isinstance(value, Obj) and value.repeated:
        return True
    if isinstance(value, dict):
        return any(repeats(i) for i in value.values())
    if isinstance(value, list):
        return any(repeats(i) for i in value)
    return False


def ed25519_verify(pub, message, sig):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def outcome(verdict, code=None):
    return verdict if code is None else verdict + " " + code


def split(text):
    parts = text.split(" ", 1)
    return parts[0], (parts[1] if len(parts) > 1 else None)


def parse_envelope(body):
    try:
        top = json.loads(body, object_pairs_hook=_pairs)
    except ValueError:
        return None, outcome(UNDECIDABLE, "not_envelope_shape")
    if not isinstance(top, dict) or set(top) != {"payload", "signature"}:
        return None, outcome(UNDECIDABLE, "not_envelope_shape")
    sig = top["signature"]
    if (not isinstance(sig, dict) or set(sig) != {"alg", "kid", "sig"}
            or not all(isinstance(sig[k], str) and sig[k] for k in sig)):
        return None, outcome(UNDECIDABLE, "bad_signature_object")
    if not isinstance(top["payload"], dict):
        return None, outcome(UNDECIDABLE, "payload_not_an_object")
    return top, None


def public_key(key):
    if key.get("kty") != "OKP" or key.get("crv") != "Ed25519":
        return None
    x = key.get("x")
    if not isinstance(x, str):
        return None
    try:
        raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    except ValueError:
        return None
    return raw if len(raw) == 32 else None


def instant(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def precheck(payload, signature):
    if any(f not in payload for f in ("type", "issued_at", "issuer_id")):
        return outcome(UNDECIDABLE, "missing_required_field")
    if "signature" in payload:
        return outcome(INVALID, "signature_in_signing_input")
    if signature["alg"] != "EdDSA":
        return outcome(UNDECIDABLE, "unsupported_alg")
    if payload["issuer_id"] != signature["kid"]:
        return outcome(INVALID, "issuer_kid_mismatch")
    return None


def window(issued, key):
    if "valid_from" not in key and "valid_until" not in key:
        return VALID
    at = instant(issued)
    if at is None:
        return outcome(UNDECIDABLE, "window_not_applicable")
    bounds = {m: instant(key[m]) for m in ("valid_from", "valid_until") if m in key}
    if any(b is None for b in bounds.values()):
        return outcome(UNDECIDABLE, "window_not_applicable")
    start, end = bounds.get("valid_from"), bounds.get("valid_until")
    if (start is not None and at < start) or (end is not None and at >= end):
        return outcome(INVALID, "key_outside_validity_window")
    return VALID


def revocation(issued, key):
    if "revoked_at" not in key:
        return VALID
    at, revoked = instant(issued), instant(key["revoked_at"])
    if at is None or revoked is None:
        return outcome(UNDECIDABLE, "window_not_applicable")
    return outcome(INVALID, "key_revoked") if at >= revoked else VALID


def signature_stop(payload, signature, public):
    try:
        sig = bytes.fromhex(signature["sig"])
    except ValueError:
        sig = b""
    if len(sig) != 64:
        return outcome(INVALID, "bad_signature_encoding")
    try:
        if repeats(payload):
            raise Refusal("repeated member")
        canonical = jcs(payload).encode("utf-8")
    except Refusal:
        return outcome(UNDECIDABLE, "payload_not_canonicalizable")
    if not ed25519_verify(public, canonical, sig):
        return outcome(INVALID, "signature_invalid")
    return None


import re
LINK_RE = re.compile(r"sha256:[0-9a-f]{64}|[0-9a-f]{64}")


def link_syntax(payload):
    if payload.get("previousReceiptHash", None) is None:
        return None
    value = payload["previousReceiptHash"]
    if not isinstance(value, str) or LINK_RE.fullmatch(value) is None:
        return outcome(INVALID, "malformed_chain_link")
    return None


def lifecycle(issued, key, gap_closed):
    w = window(issued, key)
    if w != VALID or not gap_closed:
        return w
    return revocation(issued, key)


def verify(body, keys, gap_closed=True):
    top, stop = parse_envelope(body)
    if top is None:
        return stop or outcome(UNDECIDABLE, "not_envelope_shape")
    payload, signature = top["payload"], top["signature"]
    stop = precheck(payload, signature)
    if stop is not None:
        return stop
    key = keys.get(signature["kid"])
    if key is None:
        return outcome(UNDECIDABLE, "unknown_kid")
    pub = public_key(key)
    if pub is None:
        return outcome(UNDECIDABLE, "bad_key")
    stop = signature_stop(payload, signature, pub)
    if stop is not None:
        return stop
    stop = link_syntax(payload)
    if stop is not None:
        return stop
    return lifecycle(payload["issued_at"], key, gap_closed)


def link_of(body):
    try:
        return "sha256:" + hashlib.sha256(jcs(json.loads(body)).encode("utf-8")).hexdigest()
    except (ValueError, Refusal):
        return None


def payload_member(body, name):
    top, _ = parse_envelope(body)
    return None if top is None else top["payload"].get(name)


def signed_by_issuer(top, keys, body):
    signature = top["signature"]
    issuer = payload_member(body, "issuer_id")
    if top["payload"].get("issuer_id") != issuer or signature["kid"] != issuer:
        return False
    pub = public_key(keys.get(signature["kid"], {}))
    try:
        sig = bytes.fromhex(signature["sig"])
        canonical = jcs(top["payload"]).encode("utf-8")
    except ValueError:
        return False
    return pub is not None and len(sig) == 64 and ed25519_verify(pub, canonical, sig)


def commitment_time(body, keys, chain, commitment, logged_at):
    na = outcome(UNDECIDABLE, "commitment_not_applicable")
    if commitment is None:
        return VALID
    top, _ = parse_envelope(commitment)
    logged = instant(logged_at)
    if top is None or logged is None or not signed_by_issuer(top, keys, body):
        return na
    count, terminal = top["payload"].get("count"), top["payload"].get("terminal_hash")
    position = len(chain) + 1
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        return na
    if count >= position:
        return VALID
    if terminal != link_of(chain[count - 1]):
        return na
    issued = instant(payload_member(body, "issued_at"))
    if issued is None:
        return na
    return outcome(INVALID, "issued_at_precedes_excluding_commitment") if issued < logged else VALID


def verify_in_context(body, keys, context, gap_closed=True):
    alone = verify(body, keys, gap_closed)
    if alone != VALID or context is None:
        return alone
    chain, commitment = context.get("chain") or [], None
    if context.get("commitment"):
        commitment = open(context["commitment"], "rb").read()
    for element in chain:
        if verify(element, keys, gap_closed) != VALID:
            return outcome(UNDECIDABLE, "chain_element_not_valid")
    receipts = [*chain, body]
    for previous, current in zip(receipts, receipts[1:]):
        expected = link_of(previous)
        if expected is None or payload_member(current, "previousReceiptHash") != expected:
            return outcome(INVALID, "chain_link_mismatch")
    if not gap_closed or commitment is None:
        return VALID
    return commitment_time(body, keys, chain, commitment, context.get("commitmentLoggedAt"))


def main(argv):
    if len(argv) < 2:
        return 2
    receipt = argv[-1]
    key_path = os.environ.get("AEV_RECEIPT_JWKS")
    if not key_path:
        print(json.dumps({"verdict": UNDECIDABLE, "code": "no_key_set"}))
        return 2
    keys = {k["kid"]: k for k in json.load(open(key_path, "rb"))["keys"]}
    body = open(receipt, "rb").read()
    ctx_path = os.environ.get("AEV_RECEIPT_CONTEXT")
    context = None
    if ctx_path and os.path.isfile(ctx_path):
        handed = json.load(open(ctx_path, "rb"))
        context = {"chain": [open(p, "rb").read() for p in handed.get("chain", [])],
                   "commitment": handed.get("commitment"),
                   "commitmentLoggedAt": handed.get("commitmentLoggedAt")}
    answer = verify_in_context(body, keys, context, gap_closed=True)
    verdict, code = split(answer)
    print(json.dumps({"verdict": verdict, "code": code}, separators=(",", ":"), sort_keys=True))
    return EXIT[verdict]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
