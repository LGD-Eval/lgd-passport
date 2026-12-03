#!/usr/bin/env python3
"""Independent verifier for suite dns-aid-sig-binding/v1.

Does the compact JWS carried beside a DNS-AID SVCB record bind that record, under a key a
key authority ties to the zone owner? Own code: strict base64url, I-JSON, the svcb1 digest,
a JWKS fingerprint, and ES256 verified with arithmetic written here (no crypto library).
Contract: <verifier> <case>.json --json -> {"verdict","codes","decision"}; exit 0 valid, 1 invalid.
"""
import base64, binascii, hashlib, json, re, sys
from urllib.parse import urlsplit

SKEW = 300
B64U = re.compile(r"^[A-Za-z0-9_-]*$")
REG = {"alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit"}
CT = {"key-unusable", "zone-absent", "key-authority-absent", "key-authority-kind-unread",
      "iat-in-future", "svcb-claim-absent"}

# --- NIST P-256 ---
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def inv(a, m):
    return pow(a, m - 2, m)


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def mul(k, pt):
    out = None
    addend = pt
    while k:
        if k & 1:
            out = add(out, addend)
        addend = add(addend, addend)
        k >>= 1
    return out


def es256(pub_xy, msg, sig):
    if len(sig) != 64:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = inv(s, N)
    pt = add(mul(e * w % N, (GX, GY)), mul(r * w % N, pub_xy))
    return pt is not None and pt[0] % N == r


class F(Exception):
    def __init__(self, code, detail=""):
        super().__init__(detail or code)
        self.code = code


def ub64(t, what="text"):
    if not isinstance(t, str) or not B64U.match(t) or len(t) % 4 == 1:
        raise F("jws-malformed", f"{what} not base64url")
    try:
        raw = base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))
    except (binascii.Error, ValueError):
        raise F("jws-malformed", what) from None
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != t:
        raise F("base64url-non-canonical", what)
    return raw


def pairs_hook(code):
    def hook(items):
        out = {}
        for k, v in items:
            if k in out:
                raise F(code, "duplicate member")
            out[k] = v
        return out
    return hook


def strict_obj(raw, what, dup_code):
    try:
        v = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs_hook(dup_code),
                       parse_constant=lambda c: (_ for _ in ()).throw(F(
                           "jws-malformed" if what == "header" else "payload-not-object", c)))
    except (UnicodeDecodeError, ValueError) as e:
        if isinstance(e, F):
            raise
        raise F("jws-malformed" if what == "header" else "payload-not-object", str(e)) from None
    if not isinstance(v, dict):
        raise F("jws-malformed" if what == "header" else "payload-not-object", f"{what} not object")
    return v


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def norm(n):
    return n.rstrip(".").lower() if isinstance(n, str) else None


def within(name, zone):
    n, z = norm(name), norm(zone)
    return n is not None and z is not None and (n == z or n.endswith("." + z))


def svcb1(params):
    covered = {k: v for k, v in params.items() if v is not None}
    raw = b"svcb1:" + json.dumps(covered, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False).encode()
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def jwks_fp(ks):
    lines = sorted(":".join(str(k.get(f, "")) for f in ("kty", "crv", "x", "y", "n", "e"))
                   for k in ks.get("keys", []) if isinstance(k, dict))
    return base64.urlsafe_b64encode(hashlib.sha256("\n".join(lines).encode()).digest()).decode().rstrip("=")


def ec_keys(ks, kid):
    if not isinstance(ks, dict):
        return []
    usable = [k for k in ks.get("keys", []) if isinstance(k, dict) and k.get("kty") == "EC"
              and k.get("crv") == "P-256"]
    if kid is not None:
        usable = [k for k in usable if k.get("kid") == kid] or usable
    out = []
    for k in usable:
        try:
            x = int.from_bytes(ub64(k.get("x"), "jwk x"), "big")
            y = int.from_bytes(ub64(k.get("y"), "jwk y"), "big")
        except (F, ValueError):
            continue
        if 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0:
            out.append((x, y))
    return out


def check_crit(h):
    if "crit" not in h:
        return
    c = h["crit"]
    if not isinstance(c, list) or not c:
        raise F("crit-refused", "crit must be a non-empty list")
    raise F("crit-refused", "crit names an extension this reader does not support")


def check_authority(case, record):
    zone = record.get("zone")
    if zone is None or not within(record.get("fqdn"), zone):
        raise F("zone-absent", "no zone containing the fqdn")
    url = case.get("jwks_url")
    if url is not None:
        parts = urlsplit(url)
        if parts.scheme != "https" or norm(parts.hostname) not in (f"dns-aid.{norm(zone)}", norm(zone)):
            raise F("jwks-host-not-zone", "jwks host is not the zone")
    auth = case.get("key_authority")
    fp = jwks_fp(case["jwks"])
    if auth is None:
        raise F("key-authority-absent", "nothing ties the key set to the zone owner")
    if auth.get("kind") != "pin":
        raise F("key-authority-kind-unread", "kind is not read here")
    if auth.get("jwks_fingerprint") != fp:
        raise F("key-set-not-pinned", "the key set is not the pinned one")


def verified_parts(case):
    sig = case.get("sig")
    parts = sig.split(".") if isinstance(sig, str) else []
    if len(parts) != 3:
        raise F("jws-malformed", "not a compact JWS")
    header = strict_obj(ub64(parts[0], "header"), "header", "header-duplicate-member")
    check_crit(header)
    if header.get("alg") != "ES256":
        raise F("alg-not-es256", "alg is not ES256")
    signature = ub64(parts[2], "signature")
    if len(signature) != 64:
        raise F("signature-length", "an ES256 signature is 64 bytes")
    keys = ec_keys(case.get("jwks"), header.get("kid"))
    if not keys:
        raise F("key-unusable", "no usable P-256 key")
    msg = f"{parts[0]}.{parts[1]}".encode("ascii")
    for k in keys:
        if es256(k, msg, signature):
            return parts
    raise F("signature-invalid", "does not verify under any published key")


def check_endpoint(body, record, now):
    for f in ("port", "iat", "exp"):
        if not is_int(body.get(f)):
            raise F("payload-integer-required", f"{f} is not a JSON integer")
    if body["exp"] <= now:
        raise F("expired", "expired at the check time")
    proto = record.get("proto") or record.get("alpn")
    if not (norm(body.get("fqdn")) == norm(record.get("fqdn"))
            and norm(body.get("target")) == norm(record.get("target"))
            and body["port"] == record.get("port") and body.get("alpn") == proto):
        raise F("endpoint-mismatch", "the signed endpoint differs from the served record")


def judge(case):
    record, now = case["record"], case["now"]
    parts = verified_parts(case)
    body = strict_obj(ub64(parts[1], "payload"), "payload", "payload-duplicate-member")
    check_endpoint(body, record, now)
    if "svcb" in body and body["svcb"] != svcb1(record.get("params") or {}):
        raise F("svcb1-digest-mismatch", "digest differs from the served params")
    check_authority(case, record)
    if body["iat"] > now + SKEW:
        raise F("iat-in-future", "issued after the check time plus the skew")
    if "svcb" not in body:
        raise F("svcb-claim-absent", "endpoint only: params not attested")


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"verdict": "invalid", "codes": ["jws-malformed"],
                          "decision": "contradicted"}))
        return 1
    try:
        case = json.load(open(args[0]))
    except (OSError, ValueError):
        case = None
    try:
        if not isinstance(case, dict) or not isinstance(case.get("record"), dict) \
                or not isinstance(case.get("jwks"), dict):
            raise F("jws-malformed", "not a record, a JWS and a key set")
        judge(case)
        code = ""
    except F as f:
        code = f.code
    except Exception:
        code = "jws-malformed"
    decision = "agrees" if not code else ("cannot-tell" if code in CT else "contradicted")
    out = {"codes": [code] if code else [], "decision": decision,
           "verdict": "valid" if not code else "invalid"}
    print(json.dumps(out, separators=(",", ":")))
    return 0 if not code else 1


if __name__ == "__main__":
    sys.exit(main())
