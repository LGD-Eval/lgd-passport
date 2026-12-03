"""RFC 8785 canonical JSON plus the RFC 7493 profile this predicate requires:
duplicate members rejected at any depth, integers limited to the safe range,
no floats on the canonical surface."""
import json

SAFE = 2 ** 53 - 1


class Malformed(ValueError):
    pass


def _pairs(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise Malformed("duplicate member %r" % k)
        obj[k] = v
    return obj


def _num(txt):
    try:
        n = int(txt)
    except ValueError:
        if txt.lower() in ("nan", "inf", "-inf", "infinity", "-infinity"):
            raise Malformed("non-finite number")
        raise Malformed("float on canonical surface: %s" % txt)
    if abs(n) > SAFE:
        raise Malformed("integer outside the safe range")
    return n


def _nofloat(txt):
    raise Malformed("float on canonical surface: %s" % txt)


def _noconstant(txt):
    raise Malformed("non-finite number: %s" % txt)


def loads_strict(raw):
    """Parse bytes under the profile; raw may be bytes or str."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise Malformed("not UTF-8")
    for ch in raw:
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            raise Malformed("surrogate")
    try:
        return json.loads(raw, object_pairs_hook=_pairs, parse_int=_num,
                          parse_float=_nofloat,
                          parse_constant=_noconstant)
    except json.JSONDecodeError as e:
        raise Malformed(str(e))


def utf16_key(s):
    return [ord(c) if ord(c) < 0x10000 else (ord(c) >> 16, ord(c) & 0xFFFF) for c in s]


def _dump(v):
    if isinstance(v, dict):
        for k in v:
            if not isinstance(k, str):
                raise Malformed("non-string member name")
            for c in k:
                if ord(c) >= 0x10000:
                    raise Malformed("supplementary-plane member name")
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _dump(v[k])
                              for k in sorted(v, key=utf16_key)) + "}"
    if isinstance(v, list):
        return "[" + ",".join(_dump(x) for x in v) + "]"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return "null"
    if isinstance(v, int):
        if abs(v) > SAFE:
            raise Malformed("integer outside the safe range")
        return str(v)
    raise Malformed("value not canonicalizable: %r" % (v,))


def dumps(v):
    return _dump(v)
