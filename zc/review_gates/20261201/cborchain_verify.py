#!/usr/bin/env python3
"""Independent verifier for suite cbor-receipt-chain/v1.

Judges a stream of signed CBOR receipts as one ordered chain. No dependency on
the vocabulary package; the CBOR and Ed25519 readers are local.
Contract: <verifier> <case>/case.json --json -> {"decision","reason"}, exit 0/1/3.
"""
import hashlib, json, os, sys
from aigen_verify import ed25519_verify

SUP, CON, NE = "supported", "contradicted", "not_established"
EXIT = {SUP: 0, CON: 1, NE: 3}
OUTER = ("version", "payload", "signer_key", "signature")


class Malformed(Exception):
    pass


def _take(b, pos, n):
    if n < 0 or pos + n > len(b):
        raise Malformed("truncated")
    return b[pos:pos + n], pos + n


def _item(b, pos, depth, budget):
    budget[0] -= 1
    if depth > 16 or budget[0] < 0:
        raise Malformed("too deep")
    h, pos = _take(b, pos, 1)
    major, info = h[0] >> 5, h[0] & 31
    if major == 7:
        if info in (20, 21, 22):
            return {20: False, 21: True, 22: None}[info], pos
        raise Malformed("simple")
    if major == 6 or info > 27:
        raise Malformed("tag/reserved")
    arg = info
    if info >= 24:
        raw, pos = _take(b, pos, 1 << (info - 24))
        arg = int.from_bytes(raw, "big")
    if major in (0, 1):
        return (arg if major == 0 else -1 - arg), pos
    if major in (2, 3):
        raw, pos = _take(b, pos, arg)
        if major == 2:
            return raw, pos
        try:
            return raw.decode("utf-8"), pos
        except UnicodeDecodeError:
            raise Malformed("utf8")
    if arg > len(b):
        raise Malformed("length")
    if major == 4:
        out = []
        for _ in range(arg):
            v, pos = _item(b, pos, depth + 1, budget)
            out.append(v)
        return out, pos
    if major == 5:
        out = {}
        for _ in range(arg):
            k, pos = _item(b, pos, depth + 1, budget)
            if not isinstance(k, (int, str)) or isinstance(k, bool) or k in out:
                raise Malformed("key")
            out[k], pos = _item(b, pos, depth + 1, budget)
        return out, pos
    raise Malformed("major")


def decode(b):
    v, pos = _item(b, 0, 0, [4096])
    if pos != len(b):
        raise Malformed("trailing")
    return v


def _bytes(v, form, size):
    if form == "pair":
        if not isinstance(v, list) or len(v) != 2:
            raise Malformed("pair")
        v = v[1]
    if not isinstance(v, bytes) or len(v) != size:
        raise Malformed("len")
    return v


def parse(line, prof):
    try:
        raw = bytes.fromhex(line)
    except ValueError:
        raise Malformed("hex")
    outer, names, fields = decode(raw), prof["outer"], prof["fields"]
    if not isinstance(outer, dict) or set(outer) != {names[m] for m in OUTER}:
        raise Malformed("outer")
    ver, pay = outer[names["version"]], outer[names["payload"]]
    if isinstance(ver, bool) or not isinstance(ver, int) or not 0 <= ver < 256:
        raise Malformed("version")
    if not isinstance(pay, bytes):
        raise Malformed("payload")
    key = _bytes(outer[names["signer_key"]], prof["key_form"], 32)
    sig = _bytes(outer[names["signature"]], prof["key_form"], 64)
    msg = bytes.fromhex(prof["signature_context_hex"]) + bytes([ver]) + pay
    if not ed25519_verify(key, msg, sig):
        raise ValueError("sig")
    body = decode(pay)
    inner = body.get(fields["version"]) if isinstance(body, dict) else None
    if isinstance(inner, bool) or inner != ver:
        raise Malformed("inner version")
    prev = body.get(fields["prev_hash"]) if isinstance(body, dict) else None
    if prev is not None and (not isinstance(prev, bytes) or len(prev) != 32):
        raise Malformed("prev")
    r = {"signer": key.hex(), "digest": hashlib.sha256(raw).hexdigest(),
         "prev": None if prev is None else prev.hex()}
    for role, num in fields.items():
        if role not in ("version", "prev_hash"):
            r[role] = body.get(num) if isinstance(body, dict) else None
    return r


def judge(lines, case, prof):
    parsed = []
    for ln in lines:
        try:
            parsed.append(parse(ln, prof))
        except Malformed:
            return {"decision": CON, "reason": "receipt_shape"}
        except ValueError:
            return {"decision": CON, "reason": "signature"}
    if not parsed:
        return {"decision": CON, "reason": "receipt_shape"}
    pinned = {k.lower() for k in case["signer_keys"]}
    if any(p["signer"] not in pinned for p in parsed):
        return {"decision": CON, "reason": "signer_pinned"}
    digests = [p["digest"] for p in parsed]
    if len(set(digests)) != len(digests):
        return {"decision": CON, "reason": "no_duplicate_receipt"}
    seen = set()
    for p in parsed:
        if p.get("outcome") == prof["allow_outcome"] and p.get("proof") is not None:
            tok = (repr(p.get("request_hash")), repr(p["proof"]))
            if tok in seen:
                return {"decision": CON, "reason": "single_use"}
            seen.add(tok)
    resets = False
    for i, p in enumerate(parsed):
        if i == 0 and p["prev"] != case.get("first_prev"):
            return {"decision": CON, "reason": "chain_order"}
        if i > 0 and p["prev"] is None:
            resets = True
        elif i > 0 and p["prev"] != digests[i - 1]:
            return {"decision": CON, "reason": "chain_order"}
    head = case.get("head")
    if head is not None and (digests[-1] != head or len(parsed) != case["count"]):
        return {"decision": CON, "reason": "head_anchor"}
    if resets:
        return {"decision": NE, "reason": "chain_reset"}
    if head is None:
        return {"decision": NE, "reason": "head_not_anchored"}
    if case.get("require_effect") and "effect" not in prof["fields"]:
        return {"decision": NE, "reason": "effect_not_recorded"}
    return {"decision": SUP, "reason": "receipt_chain_holds"}


def verify(path):
    case = json.load(open(path))
    prof = json.load(open(os.path.join(os.path.dirname(os.path.abspath(path)), case["profile"])))
    lines = [x.strip() for x in open(os.path.join(os.path.dirname(os.path.abspath(path)),
                 case["chain"]), encoding="ascii").read().splitlines() if x.strip()]
    return judge(lines, case, prof)


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    res = verify(args[0]) if args else {"decision": "contradicted", "reason": "no case"}
    print(json.dumps(res, separators=(",", ":")))
    return EXIT[res["decision"]]


if __name__ == "__main__":
    sys.exit(main())
