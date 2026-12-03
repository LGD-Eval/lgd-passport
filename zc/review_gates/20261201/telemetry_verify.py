#!/usr/bin/env python3
"""Independent verifier for suite telemetry-evidence/v1.

Does a digest manifest bind the copy a consumer reads, and is a session event log whole?
Own code: strict JSON, RFC 8785 bytes, deterministic CBOR, Ed25519 through aigen_verify.
Contract: <verifier> <case>/record.json --json -> {"decision","reason"};
exit 0 agrees, 1 contradicted, 2 cannot-tell.
"""
import base64, binascii, decimal, hashlib, json, sys

from aigen_verify import ed25519_verify

MS = "evidence-digest-manifest/v1"
HEAD = "probity-witness-ledger-head-v0"
H = {"sha-256": hashlib.sha256, "sha-384": hashlib.sha384, "sha-512": hashlib.sha512}
FORMS = ("rfc8785", "cbor-deterministic", "raw")
HEXSET = frozenset("0123456789abcdef")


class Refused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


# --- RFC 8785 ---
def _jstr(x):
    out = ['"']
    for ch in x:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jnum(x):
    """ECMAScript Number::toString, which is what RFC 8785 numbers are."""
    if isinstance(x, int):
        return str(x)
    if x != x or x in (float("inf"), float("-inf")):
        raise Refused("record_shape")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    t = decimal.Decimal(repr(abs(x))).as_tuple()
    s = "".join(str(d) for d in t.digits)
    k, n = len(s), len(s) + t.exponent
    s = s.rstrip("0")
    k = len(s)
    if k <= n <= 21:
        out = s + "0" * (n - k)
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + s
    else:
        e = n - 1
        out = s if k == 1 else s[0] + "." + s[1:]
        out += "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


def _jdump(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return _jnum(v)
    if isinstance(v, str):
        return _jstr(v)
    if isinstance(v, list):
        return "[" + ",".join(_jdump(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(_jstr(k) + ":" + _jdump(v[k])
                              for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise Refused("record_shape")


def jcs(v):
    return _jdump(v).encode("utf-8")


# --- strict JSON ---
def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Refused("no_duplicate_member")
        out[k] = v
    return out


def strict(text):
    try:
        return json.loads(text, object_pairs_hook=_pairs,
                          parse_constant=lambda c: (_ for _ in ()).throw(Refused("record_shape")))
    except Refused:
        raise
    except ValueError as e:
        raise Refused("record_shape") from e


def hexd(v, size):
    if not isinstance(v, str) or len(v) != size or set(v) - HEXSET:
        raise Refused("record_shape")
    return v


# --- deterministic CBOR ---
def _carg(buf, pos, info):
    if info < 24:
        return info, pos
    size = 1 << (info - 24)
    if pos + size > len(buf):
        raise Refused("canonical_form")
    return int.from_bytes(buf[pos:pos + size], "big"), pos + size


def _ccont(buf, pos, major, arg, depth):
    items = []
    for _ in range(arg * (2 if major == 5 else 1)):
        it, pos = _citem(buf, pos, depth + 1)
        items.append(it)
    if major == 4:
        return items, pos
    keys = items[0::2]
    if len({repr(k) for k in keys}) != len(keys):
        raise Refused("no_duplicate_member")
    return ("m", list(zip(keys, items[1::2]))), pos


def _citem(buf, pos, depth):
    if depth > 16 or pos >= len(buf):
        raise Refused("canonical_form")
    major, info = buf[pos] >> 5, buf[pos] & 31
    pos += 1
    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], pos
    if major in (6, 7) or info > 27:
        raise Refused("canonical_form")
    arg, pos = _carg(buf, pos, info)
    if major in (0, 1):
        return (arg if major == 0 else -1 - arg), pos
    if major in (2, 3):
        if pos + arg > len(buf):
            raise Refused("canonical_form")
        raw = buf[pos:pos + arg]
        return (raw if major == 2 else ("t", raw)), pos + arg
    return _ccont(buf, pos, major, arg, depth)


def _chead(major, arg):
    if arg < 24:
        return bytes([major << 5 | arg])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < 1 << (8 * size):
            return bytes([major << 5 | info]) + arg.to_bytes(size, "big")
    raise Refused("canonical_form")


def _cenc(v):
    if v is False or v is True or v is None:
        return {False: b"\xf4", True: b"\xf5", None: b"\xf6"}[v]
    if isinstance(v, int):
        return _chead(0, v) if v >= 0 else _chead(1, -1 - v)
    if isinstance(v, bytes):
        return _chead(2, len(v)) + v
    if isinstance(v, list):
        return _chead(4, len(v)) + b"".join(_cenc(x) for x in v)
    tag, body = v
    if tag == "t":
        return _chead(3, len(body)) + bytes(body)
    prs = sorted((_cenc(k), _cenc(x)) for k, x in body)
    return _chead(5, len(prs)) + b"".join(k + x for k, x in prs)


def canon_bytes(form, data):
    if form == "raw":
        return data
    if form == "rfc8785":
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as e:
            raise Refused("canonical_form") from e
        return jcs(strict(text))
    value, end = _citem(data, 0, 0)
    if end != len(data) or _cenc(value) != data:
        raise Refused("canonical_form")
    return data


def copy_of(entry):
    if entry is None:
        return None
    if not isinstance(entry, dict) or set(entry) not in ({"text"}, {"hex"}):
        raise Refused("record_shape")
    return entry["text"].encode("utf-8") if "text" in entry else bytes.fromhex(entry["hex"])


def pinned(key, pins):
    if pins is None:
        return "signer_not_established"
    if hashlib.sha256(key).hexdigest() not in pins:
        raise Refused("signer_pinned")
    return None


def b64(text, url):
    if not isinstance(text, str):
        raise Refused("record_shape")
    try:
        if url:
            raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
            if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != text:
                raise Refused("record_shape")
            return raw
        return base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error) as e:
        raise Refused("record_shape") from e


def manifest_of(text):
    m = strict(text)
    if (not isinstance(m, dict) or m.get("schema_version") != MS
            or not isinstance(m.get("refs"), list)
            or set(m) - {"schema_version", "refs", "signature"}):
        raise Refused("record_shape")
    return m


def manifest_signer(m, record):
    sig = m.get("signature")
    if "signature" in m and sig is None:
        raise Refused("record_shape")
    if sig is None:
        return "unsigned_manifest" if record.get("require_signature") else None
    if (not isinstance(sig, dict) or set(sig) != {"alg", "public_key", "value"}
            or sig["alg"] != "Ed25519"):
        raise Refused("record_shape")
    key = b64(sig["public_key"], True)
    body = {k: v for k, v in m.items() if k != "signature"}
    msg = MS.encode() + b"\x00" + jcs(body)
    if len(key) != 32 or not ed25519_verify(key, msg, b64(sig["value"], True)):
        raise Refused("signature")
    return pinned(key, record.get("pinned_key_sha256"))


def references(m):
    refs = {}
    for ref in m["refs"]:
        if (not isinstance(ref, dict) or set(ref) - {"id", "hash_alg", "canonicalization", "digest"}
                or ref.get("hash_alg") not in H or not isinstance(ref.get("id"), str)
                or ref.get("canonicalization", FORMS[0]) not in FORMS):
            raise Refused("record_shape")
        hexd(ref.get("digest"), H[ref["hash_alg"]]().digest_size * 2)
        if ref["id"] in refs:
            raise Refused("no_duplicate_reference")
        refs[ref["id"]] = ref
    return refs


def bind(consumed, refs):
    undeclared = unavailable = False
    for item, data in consumed.items():
        ref = refs[item]
        if "canonicalization" not in ref:
            undeclared = True
        elif data is None:
            unavailable = True
        elif H[ref["hash_alg"]](canon_bytes(ref["canonicalization"], data)).hexdigest() != ref["digest"]:
            raise Refused("consumed_copy_bound")
    if undeclared:
        return "undeclared_canonical_form"
    return "consumed_copy_unavailable" if unavailable else None


def judge_digest(rec):
    consumed = {k: copy_of(v) for k, v in rec["consumed"].items()}
    m = manifest_of(rec["manifest_text"])
    pending = manifest_signer(m, rec)
    refs = references(m)
    if not consumed:
        return "cannot-tell", "empty_denominator"
    if any(x not in refs for x in consumed):
        raise Refused("coverage")
    unbound = bind(consumed, refs)
    if unbound == "undeclared_canonical_form":
        return "cannot-tell", unbound
    if pending or unbound:
        return "cannot-tell", str(pending or unbound)
    return "agrees", "digests_bind_consumed_copy"


def event_digest(ev):
    return hashlib.sha256(jcs(ev)).hexdigest()


def events_of(text):
    out = []
    for line in text.split("\n"):
        if not line.strip(" \t\r"):
            continue
        ev = strict(line)
        seq = ev.get("seq") if isinstance(ev, dict) else None
        if isinstance(seq, bool) or not isinstance(seq, int):
            raise Refused("record_shape")
        hexd(ev.get("prev"), 64)
        out.append(ev)
    return out


def head_of(rec):
    if rec.get("head_text") is None:
        return None, None
    head = strict(rec["head_text"])
    if (not isinstance(head, dict) or set(head) != {"format", "count", "head", "keyid", "signature"}
            or head["format"] != HEAD or isinstance(head["count"], bool)
            or not isinstance(head["count"], int)):
        raise Refused("record_shape")
    key = bytes.fromhex(hexd(head["keyid"], 64))
    payload = {k: head[k] for k in ("format", "count", "head")}
    msg = HEAD.encode() + b"\x00" + jcs(payload)
    if not ed25519_verify(key, msg, b64(head["signature"], False)):
        raise Refused("signature")
    return head, pinned(key, rec.get("pinned_key_sha256"))


def judge_log(rec):
    events = events_of(rec["events_text"])
    if not events:
        return "cannot-tell", "empty_denominator"
    cov = rec["coverage"]
    if "session" in cov and any(e.get("session") != cov["session"] for e in events):
        raise Refused("coverage_boundary")
    head, pending = head_of(rec)
    digests = [event_digest(e) for e in events]
    if len(set(digests)) != len(digests):
        raise Refused("no_duplicate_event")
    first = cov["first_seq"]
    if any(e["seq"] != first + i for i, e in enumerate(events)):
        raise Refused("sequence")
    for i, e in enumerate(events):
        if e["prev"] != (rec["first_prev"] if i == 0 else digests[i - 1]):
            raise Refused("chain_order")
    if head is None:
        return "cannot-tell", "head_not_anchored"
    if head["count"] != len(events) or head["head"] != digests[-1]:
        raise Refused("head_anchor")
    if pending:
        return "cannot-tell", pending
    return "agrees", "event_log_complete"


EXIT = {"agrees": 0, "contradicted": 1, "cannot-tell": 2}


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"decision": "contradicted", "reason": "record_shape"}))
        return 1
    try:
        rec = json.load(open(args[0]))
    except (ValueError, UnicodeDecodeError):
        print(json.dumps({"decision": "contradicted", "reason": "record_shape"}))
        return 1
    try:
        d, r = (judge_digest(rec) if rec["claim"] == "evidence-digest" else judge_log(rec))
    except Refused as e:
        d, r = "contradicted", e.code
    except (KeyError, TypeError, AttributeError, IndexError):
        d, r = "contradicted", "record_shape"
    print(json.dumps({"decision": d, "reason": r}, separators=(",", ":")))
    return EXIT[d]


if __name__ == "__main__":
    sys.exit(main())
