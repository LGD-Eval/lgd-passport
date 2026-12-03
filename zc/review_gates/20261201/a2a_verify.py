#!/usr/bin/env python3
"""A2A Agent Card canonicalization: RFC 8785 plus the signatures exclusion.

    a2a_verify.py rfc8785 <input.json>
    a2a_verify.py card-signing-input <input.json>

Answers on the last nonempty stdout line with {"canonical_utf8_hex": "..."} and
exit 0, or exit 1 when the value has no canonical form.
"""
import json
import re
import sys

class Refusal(Exception):
    pass

def es_number(x):
    if x != x or x in (float("inf"), float("-inf")):
        raise Refusal("not a JSON number")
    if x == 0:
        return "0"
    neg = x < 0
    r = repr(abs(x))
    if "e" in r:
        mant, e = re.split("[eE]", r)
        e = int(e)
        s = mant.replace(".", "").rstrip("0")
        n = e + 1
    else:
        ip, _, fp = r.partition(".")
        s = (ip + fp).lstrip("0") or "0"
        n = len(ip.lstrip("0"))
        s = s.rstrip("0")
        if not s:
            return "0"
    k = len(s)
    if k <= n <= 21:
        out = s + "0" * (n - k)
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + s
    else:
        out = s[0] + ("." + s[1:] if k > 1 else "") + "e" + ("+" if n - 1 >= 0 else "-") + str(abs(n - 1))
    return ("-" if neg else "") + out

def utf16_key(k):
    return k.encode("utf-16-be", "surrogatepass")

def check_string(s):
    i, n = 0, len(s)
    while i < n:
        c = ord(s[i])
        if 0xD800 <= c <= 0xDBFF:
            if i + 1 >= n or not (0xDC00 <= ord(s[i + 1]) <= 0xDFFF):
                raise Refusal("unpaired high surrogate")
            i += 2
            continue
        if 0xDC00 <= c <= 0xDFFF:
            raise Refusal("unpaired low surrogate")
        i += 1
    return s

def escape(s):
    out = ['"']
    for ch in check_string(s):
        c = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif c < 0x20:
            out.append({8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}.get(c, "\\u%04x" % c))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)

def canon(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        return escape(v)
    if isinstance(v, float):
        return es_number(v)
    if isinstance(v, list):
        return "[" + ",".join(canon(x) for x in v) + "]"
    if isinstance(v, dict):
        for k in v:
            check_string(k)
        keys = sorted(v, key=utf16_key)
        return "{" + ",".join(escape(k) + ":" + canon(v[k]) for k in keys) + "}"
    raise Refusal("unsupported value")

def _pairs(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise Refusal("duplicate member")
        seen.add(k)
    return dict(pairs)

def _const(name):
    raise Refusal("non-JSON constant " + name)

def _num(tok):
    return float(tok)

def parse(text):
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_float=_num,
                          parse_int=_num, parse_constant=_const)
    except Refusal:
        raise
    except ValueError as e:
        raise Refusal(str(e))

def main(argv):
    target, path = argv[0], argv[1]
    try:
        v = parse(open(path, encoding="utf-8").read())
        if target == "card-signing-input":
            if not isinstance(v, dict):
                raise Refusal("a card is an object")
            v = {k: x for k, x in v.items() if k != "signatures"}
        elif target != "rfc8785":
            raise Refusal("unknown target " + target)
        b = canon(v).encode("utf-8")
    except (Refusal, ValueError, UnicodeEncodeError):
        return 1
    print(json.dumps({"canonical_utf8_hex": b.hex()}))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
