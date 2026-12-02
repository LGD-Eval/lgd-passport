"""Minimal CBOR (RFC 8949) reader: enough to walk a COSE_Sign1 Transparent
Statement and its receipts, strict about what the profile pins."""
import struct


class Malformed(Exception):
    pass


class Tag:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value

    def __repr__(self):
        return "Tag(%d, %r)" % (self.tag, self.value)


def _read(data, i):
    if i >= len(data):
        raise Malformed("truncated")
    first = data[i]
    i += 1
    major, ai = first >> 5, first & 0x1F
    if ai < 24:
        n = ai
    elif ai == 24:
        n = data[i]; i += 1
    elif ai == 25:
        n = struct.unpack_from(">H", data, i)[0]; i += 2
    elif ai == 26:
        n = struct.unpack_from(">I", data, i)[0]; i += 4
    elif ai == 27:
        n = struct.unpack_from(">Q", data, i)[0]; i += 8
    else:
        raise Malformed("reserved additional information %d" % ai)
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major == 2:
        return bytes(data[i:i + n]), i + n
    if major == 3:
        return data[i:i + n].decode("utf-8"), i + n
    if major == 4:
        out = []
        for _ in range(n):
            item, i = _read(data, i)
            out.append(item)
        return out, i
    if major == 5:
        out = {}
        for _ in range(n):
            k, i = _read(data, i)
            v, i = _read(data, i)
            out[k] = v
        return out, i
    if major == 6:
        v, i = _read(data, i)
        return Tag(n, v), i
    if major == 7:
        if ai == 20:
            return False, i
        if ai == 21:
            return True, i
        if ai in (22, 23):
            return None, i
        raise Malformed("simple value %d" % ai)
    raise Malformed("major %d" % major)


def loads(data):
    value, i = _read(bytes(data), 0)
    if i != len(bytes(data)):
        raise Malformed("trailing bytes")
    return value


def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 256:
        return bytes([major << 5 | 24, n])
    if n < 65536:
        return bytes([major << 5 | 25]) + struct.pack(">H", n)
    if n < 2 ** 32:
        return bytes([major << 5 | 26]) + struct.pack(">I", n)
    return bytes([major << 5 | 27]) + struct.pack(">Q", n)


def dumps(o):
    """Bytes-exact encoder for the deterministic subset the corpus uses:
    definite lengths, no tags other than a leading tag, sorted-map input."""
    if isinstance(o, bool):
        return b"\xf5" if o else b"\xf4"
    if o is None:
        return b"\xf6"
    if isinstance(o, int):
        return _head(0, o) if o >= 0 else _head(1, -1 - o)
    if isinstance(o, bytes):
        return _head(2, len(o)) + o
    if isinstance(o, str):
        b = o.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(o, list):
        return _head(4, len(o)) + b"".join(dumps(i) for i in o)
    if isinstance(o, dict):
        return _head(5, len(o)) + b"".join(dumps(k) + dumps(v) for k, v in o.items())
    raise Malformed("cannot encode %r" % type(o))


class DuplicateKey(Exception):
    pass


def loads_strict(data):
    """Decode, refusing any map that repeats a key at any depth (RFC 8949
    Section 5.6: two equal keys are not a well-formed map)."""
    value, i = _decode_pairs(bytes(data), 0)
    if i != len(bytes(data)):
        raise Malformed("trailing bytes")
    return value


def _decode_pairs(data, i):
    if i >= len(data):
        raise Malformed("truncated")
    major = data[i] >> 5
    if major == 5:
        n, i = _header(data, i)
        out = {}
        for _ in range(n):
            k, i = _decode_pairs(data, i)
            v, i = _decode_pairs(data, i)
            try:
                hash(k)
            except TypeError:
                raise Malformed("unhashable key")
            if k in out:
                raise DuplicateKey(str(k))
            out[k] = v
        return out, i
    if major == 4:
        n, i = _header(data, i)
        out = []
        for _ in range(n):
            v, i = _decode_pairs(data, i)
            out.append(v)
        return out, i
    if major == 6:
        n, i = _header(data, i)
        v, i = _decode_pairs(data, i)
        return Tag(n, v), i
    return _read(data, i)


def _header(data, i):
    first = data[i]
    major, ai = first >> 5, first & 0x1F
    i += 1
    if ai < 24:
        return ai, i
    if ai == 24:
        return data[i], i + 1
    if ai == 25:
        return struct.unpack_from(">H", data, i)[0], i + 2
    if ai == 26:
        return struct.unpack_from(">I", data, i)[0], i + 4
    if ai == 27:
        return struct.unpack_from(">Q", data, i)[0], i + 8
    raise Malformed("reserved additional information")


def canonical(o):
    """RFC 8949 Section 4.2.1 deterministic encoding: definite lengths, keys
    sorted bytewise by their own encoding."""
    if isinstance(o, bool):
        return b"\xf5" if o else b"\xf4"
    if o is None:
        return b"\xf6"
    if isinstance(o, int):
        return _head(0, o) if o >= 0 else _head(1, -1 - o)
    if isinstance(o, bytes):
        return _head(2, len(o)) + o
    if isinstance(o, str):
        b = o.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(o, Tag):
        return _head(6, o.tag) + canonical(o.value)
    if isinstance(o, list):
        return _head(4, len(o)) + b"".join(canonical(i) for i in o)
    if isinstance(o, dict):
        enc = [(canonical(k), canonical(v)) for k, v in o.items()]
        enc.sort(key=lambda kv: kv[0])
        return _head(5, len(enc)) + b"".join(k + v for k, v in enc)
    raise Malformed("cannot encode %r" % type(o))
