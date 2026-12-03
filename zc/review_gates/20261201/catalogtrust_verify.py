#!/usr/bin/env python3
"""Judge catalog-trust-manifest/v1 cases: one signed ARD draft or AI Catalog object.

Four constructions are a closed term, each with its own signing input:
  ard-draft-bu-00      JCS(entry.trustManifest minus signature)
  field-whole-entry    JCS(entry minus trustManifest.signature)
  ai-catalog-2026-11   JCS(trustManifests[i] minus signature.jws and additionalSignatures)
  ai-catalog-snapshot  JCS(catalog minus signature.jws and additionalSignatures)

Written from the suite's profile and rule table; it does not import the corpus
package or call its reference reader. ECDSA P-256 and Ed25519 are verified with the
`cryptography` library; RFC 8785 canonicalisation, strict base64url, the DID document
that authorises the key and the DSSE attestation are ours.

    catalogtrust_verify.py <case-dir> --json        (or: catalogtrust_verify.py <suite> <case-dir>)
    exit 0 accept, 1 reject
"""
import base64
import binascii
import copy
import datetime
import decimal
import hashlib
import json
import math
import re
import sys
from fractions import Fraction
from pathlib import Path

SUITE = "catalog-trust-manifest/v1"
DRAFT, FIELD = "ard-draft-bu-00", "field-whole-entry"
AIC, SNAPSHOT = "ai-catalog-2026-11", "ai-catalog-snapshot"
CONSTRUCTIONS = (DRAFT, FIELD, AIC, SNAPSHOT)
ARD_SHAPED = (DRAFT, FIELD)
TYP = {AIC: "ai-catalog-trust-manifest+jws", SNAPSHOT: "ai-catalog+jws"}
ALGS = {DRAFT: ("ES256", "EdDSA"), FIELD: ("ES256", "EdDSA"), AIC: ("ES256",), SNAPSHOT: ("ES256",)}
KEY_SOURCES = ("jku", "jwk", "x5u", "x5c")
SAFE = 2 ** 53 - 1
PASS = {DRAFT: "signature_covers_release", FIELD: "signature_covers_release",
        AIC: "signature_covers_release", SNAPSHOT: "snapshot_signature_valid"}
IN_TOTO = "https://in-toto.io/Statement/v1"
SIGNER_PROFILE = "did-web-v1"
ROLES = ("publisher", "contributor")
PRIVATE_JWK = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
DSSE_TYPE = "application/vnd.in-toto+json"
MAX_NESTING = 64
LEAP_DAYS = ((1972, 6, 30), (1972, 12, 31), (1973, 12, 31), (1974, 12, 31), (1975, 12, 31),
             (1976, 12, 31), (1977, 12, 31), (1978, 12, 31), (1979, 12, 31), (1981, 6, 30),
             (1982, 6, 30), (1983, 6, 30), (1985, 6, 30), (1987, 12, 31), (1989, 12, 31),
             (1990, 12, 31), (1992, 6, 30), (1993, 6, 30), (1994, 6, 30), (1995, 12, 31),
             (1997, 6, 30), (1998, 12, 31), (2005, 12, 31), (2008, 12, 31), (2012, 6, 30),
             (2015, 6, 30), (2016, 12, 31))

_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_FRAGMENT = r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})+"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_ROOT_DID = re.compile(r"did:web:(?:%s\.)*%s" % (_LABEL, _LABEL))
_TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})"
                   r"(\.[0-9]+)?(?:([Zz])|([+-])([0-9]{2}):([0-9]{2}))")
_DSSE_STD = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_DSSE_URL = re.compile(r"(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2}==|[A-Za-z0-9_-]{3}=)?")


class Refuse(Exception):
    pass


class Duplicate(ValueError):
    pass


# ---------------------------------------------------------------- strict JSON
def _too_deep(data: bytes) -> bool:
    depth, in_string, escaped = 0, False, False
    for b in data:
        if in_string:
            if escaped:
                escaped = False
            elif b == 0x5C:
                escaped = True
            elif b == 0x22:
                in_string = False
        elif b == 0x22:
            in_string = True
        elif b in (0x5B, 0x7B):
            depth += 1
            if depth > MAX_NESTING:
                return True
        elif b in (0x5D, 0x7D):
            depth -= 1
    return False


def _pairs(items):
    out = {}
    for k, v in items:
        if k in out:
            raise Duplicate(k)
        out[k] = v
    return out


def _constant(name):
    raise ValueError("%s is not JSON" % name)


def strict_loads(data: bytes):
    if _too_deep(data):
        raise ValueError("nesting past the limit")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)


# ---------------------------------------------------------------- base64
def b64url_decode(text):
    if not isinstance(text, str) or not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("not unpadded base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != text:
        raise ValueError("non-canonical base64url")
    return raw


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def dsse_b64_decode(text):
    if not isinstance(text, str) or len(text) % 4:
        raise ValueError("not padded base64")
    if _DSSE_STD.fullmatch(text):
        return base64.b64decode(text, validate=True)
    if _DSSE_URL.fullmatch(text):
        return base64.urlsafe_b64decode(text)
    raise ValueError("not standard or URL-safe base64")


# ---------------------------------------------------------------- RFC 8785
def _number(v, limit=SAFE) -> str:
    if isinstance(v, bool):
        raise Refuse("no_canonical_form")
    if isinstance(v, int):
        if abs(v) > limit:
            raise Refuse("number_not_interoperable")
        return str(v)
    if v != v or v in (float("inf"), float("-inf")):
        raise Refuse("no_canonical_form")
    if abs(v) > limit:
        raise Refuse("number_not_interoperable")
    if v == 0:
        return "0"
    sign = "-" if v < 0 else ""
    _, numerals, exponent = decimal.Decimal(repr(abs(v))).as_tuple()
    digits = "".join(map(str, numerals))
    stripped = digits.rstrip("0")
    point = len(digits) + int(exponent)
    digits = stripped.lstrip("0") or "0"
    point -= len(stripped) - len(digits)
    k = len(digits)
    if k <= point <= 21:
        text = digits + "0" * (point - k)
    elif 0 < point <= 21:
        text = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        text = "0." + "0" * (-point) + digits
    else:
        e = point - 1
        text = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + \
            ("+" if e >= 0 else "-") + str(abs(e))
    return sign + text


_ESC = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}


def _string(text: str) -> str:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise Refuse("no_canonical_form")
    out = ['"']
    for ch in text:
        code = ord(ch)
        if ch in '"\\':
            out.append("\\" + ch)
        elif code < 0x20:
            out.append(_ESC.get(code, "\\u%04x" % code))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical(value) -> bytes:
    def ser(v):
        if v is None:
            return "null"
        if v is True:
            return "true"
        if v is False:
            return "false"
        if isinstance(v, (int, float)):
            return _number(v)
        if isinstance(v, str):
            return _string(v)
        if isinstance(v, list):
            return "[" + ",".join(ser(x) for x in v) + "]"
        if isinstance(v, dict):
            keys = sorted(v, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
            return "{" + ",".join(_string(k) + ":" + ser(v[k]) for k in keys) + "}"
        raise Refuse("no_canonical_form")
    return ser(value).encode("utf-8")


def _numbers_first(value):
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, (int, float)):
        if abs(value) > SAFE:
            raise Refuse("number_not_interoperable")
        return
    for item in (value.values() if isinstance(value, dict) else value):
        _numbers_first(item)


# ---------------------------------------------------------------- signing inputs
def payload(construction, catalog, entry, manifest):
    if construction == SNAPSHOT:
        out = copy.deepcopy(catalog)
        out.get("signature", {}).pop("jws", None)
        out.pop("additionalSignatures", None)
        return out
    item = catalog["entries"][entry]
    if construction == DRAFT:
        out = copy.deepcopy(item["trustManifest"])
        out.pop("signature", None)
        return out
    if construction == FIELD:
        out = copy.deepcopy(item)
        out["trustManifest"].pop("signature", None)
        return out
    out = copy.deepcopy(item["trustManifests"][manifest])
    out.get("signature", {}).pop("jws", None)
    out.pop("additionalSignatures", None)
    return out


def signed_object(construction, catalog, entry, manifest):
    try:
        if construction == SNAPSHOT:
            return catalog if isinstance(catalog.get("signature"), dict) else None
        if entry is None or (manifest is None and construction == AIC):
            return None
        item = catalog["entries"][entry]
        value = item.get("trustManifest") if construction in ARD_SHAPED \
            else item.get("trustManifests", [])[manifest]
        return value if isinstance(value, dict) else None
    except (KeyError, IndexError, TypeError, AttributeError):
        return None


def jws_of(construction, obj):
    if construction in ARD_SHAPED:
        return obj.get("signature")
    sig = obj.get("signature")
    return sig.get("jws") if isinstance(sig, dict) else None


def identity_of(construction, obj):
    if construction in ARD_SHAPED:
        return obj.get("identity")
    sig = obj.get("signature")
    return sig.get("signer") if isinstance(sig, dict) else None


def times_of(construction, obj):
    holder = obj if construction in ARD_SHAPED else obj.get("signature") or {}
    return holder.get("issuedAt"), holder.get("expiresAt")


# ---------------------------------------------------------------- keys
def _ec_ok(point) -> bool:
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        ec.EllipticCurvePublicNumbers(point[0], point[1], ec.SECP256R1()).public_key()
        return True
    except Exception:
        return False


def _public_key(method):
    jwk = method.get("publicKeyJwk")
    if not isinstance(jwk, dict):
        return "none", None
    try:
        if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            raw = b64url_decode(jwk["x"])
            return ("EdDSA", raw) if len(raw) == 32 else ("none", None)
        if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
            point = (int.from_bytes(b64url_decode(jwk["x"]), "big"),
                     int.from_bytes(b64url_decode(jwk["y"]), "big"))
            return ("ES256", point) if _ec_ok(point) else ("none", None)
    except (KeyError, ValueError):
        pass
    return "none", None


def _es256(key, msg, sig) -> bool:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    pub = ec.EllipticCurvePublicNumbers(key[0], key[1], ec.SECP256R1()).public_key()
    candidates = [sig]
    if len(sig) == 64:
        candidates.append(utils.encode_dss_signature(int.from_bytes(sig[:32], "big"),
                                                     int.from_bytes(sig[32:], "big")))
    for s in candidates:
        try:
            pub.verify(s, msg, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            continue
    return False


def _ed25519(key, msg, sig) -> bool:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(sig, msg)
        return True
    except Exception:
        return False


def verify_signature(alg, key, msg, sig) -> bool:
    if alg == "EdDSA":
        return len(sig) == 64 and _ed25519(key, msg, sig)
    return _es256(key, msg, sig)


def _der_integer(data, at):
    if at + 2 > len(data) or data[at] != 0x02 or not 0 < data[at + 1] < 0x80:
        return None
    end = at + 2 + data[at + 1]
    body = data[at + 2:end]
    if end > len(data) or body[0] & 0x80 or (len(body) > 1 and body[0] == 0 and body[1] < 0x80):
        return None
    return int.from_bytes(body, "big"), end


def der_signature(data):
    if len(data) < 2 or data[0] != 0x30 or data[1] >= 0x80 or data[1] != len(data) - 2:
        return None
    first = _der_integer(data, 2)
    second = _der_integer(data, first[1]) if first else None
    if first is None or second is None or second[1] != len(data):
        return None
    r, s = first[0], second[0]
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") if max(r, s) < 2 ** 256 else None


def verify_dsse(alg, key, msg, sig) -> bool:
    if verify_signature(alg, key, msg, sig):
        return True
    raw = der_signature(sig) if alg == "ES256" else None
    return raw is not None and verify_signature(alg, key, msg, raw)


def _jwk_fault(method, alg) -> bool:
    jwk = method.get("publicKeyJwk")
    if not isinstance(jwk, dict):
        return False
    if any(n in jwk for n in PRIVATE_JWK):
        return True
    if "use" in jwk and jwk["use"] != "sig":
        return True
    if "key_ops" in jwk and not (isinstance(jwk["key_ops"], list) and "verify" in jwk["key_ops"]):
        return True
    if "alg" in jwk and jwk["alg"] != alg:
        return True
    if jwk.get("kty") == "EC":
        try:
            return len(b64url_decode(jwk["x"])) != 32 or len(b64url_decode(jwk["y"])) != 32
        except (KeyError, ValueError):
            return True
    return False


def _absolute(ref, base):
    if isinstance(ref, str) and ref.startswith("#") and isinstance(base, str):
        return base + ref
    return ref


def _methods(document):
    base = document.get("id")
    methods, assertion = [], set()
    listed = document.get("verificationMethod", [])
    for m in listed if isinstance(listed, list) else []:
        if isinstance(m, dict) and isinstance(m.get("id"), str):
            methods.append({**m, "id": _absolute(m["id"], base)})
    granted = document.get("assertionMethod", [])
    for item in granted if isinstance(granted, list) else []:
        if isinstance(item, str):
            assertion.add(_absolute(item, base))
        elif isinstance(item, dict) and isinstance(item.get("id"), str):
            embedded = {**item, "id": _absolute(item["id"], base)}
            assertion.add(embedded["id"])
            methods.append(embedded)
    return methods, assertion


def _selected(methods, kid):
    return [m for m in methods if m["id"] == kid]


# ---------------------------------------------------------------- time
def root_did_web(identity) -> bool:
    if not isinstance(identity, str) or not _ROOT_DID.fullmatch(identity):
        return False
    domain = identity[len("did:web:"):]
    return len(domain) <= 253 and not domain.rsplit(".", 1)[-1].isdigit()


def _days_from_civil(year, month, day):
    year -= month <= 2
    era = year // 400
    yoe = year - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _days_in_month(year, month):
    if month == 2:
        return 29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28
    return 30 if month in (4, 6, 9, 11) else 31


_LEAP_SET = frozenset(_days_from_civil(*d) for d in LEAP_DAYS)


def _leap_before(before: int) -> bool:
    day, of_day = divmod(before, 86400)
    return of_day == 86399 and day in _LEAP_SET


def _instant(text):
    match = _TIME.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match[n]) for n in range(1, 7))
    if month < 1 or month > 12 or day < 1 or day > _days_in_month(year, month) or \
            hour > 23 or minute > 59 or second > 60:
        return None
    seconds = Fraction(_days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60
                       + second)
    if match[7]:
        seconds += Fraction(match[7][1:]) / 10 ** (len(match[7]) - 1)
    if not match[8]:
        oh, om = int(match[10]), int(match[11])
        if oh > 23 or om > 59:
            return None
        offset = (oh * 60 + om) * 60
        seconds -= offset if match[9] == "+" else -offset
    if second == 60 and not _leap_before(math.floor(seconds) - 1):
        return None
    return seconds


def _publisher(identifier):
    parts = identifier.split(":") if isinstance(identifier, str) else []
    return parts[2] if len(parts) > 3 and parts[:2] == ["urn", "air"] else None


def _origin(url):
    match = re.fullmatch(r"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)(?:[/?#].*)?", url) \
        if isinstance(url, str) else None
    if match is None or match[1].lower() != "https" or "@" in match[2]:
        return None
    host, _, port = match[2].partition(":")
    if not host or "%" in host or "[" in host or port not in ("", "443"):
        return None
    return "https://" + host.lower()


def _pae(payload_type, body):
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(body), body)


def _dsse_key(keyid, documents):
    if not isinstance(keyid, str) or "#" not in keyid:
        return "none", None
    did = keyid.split("#", 1)[0]
    document = documents.get(did)
    if not isinstance(document, dict) or document.get("id") != did:
        return "none", None
    methods, assertion = _methods(document)
    selected = _selected(methods, keyid)
    if len(selected) != 1 or keyid not in assertion:
        return "none", None
    alg, key = _public_key(selected[0])
    return ("none", None) if _jwk_fault(selected[0], alg) else (alg, key)


def _signed_statement(data, documents):
    try:
        envelope = strict_loads(data)
        body = dsse_b64_decode(envelope["payload"])
        kind = envelope["payloadType"]
        signatures = envelope["signatures"]
    except (ValueError, KeyError, TypeError, binascii.Error, UnicodeDecodeError, Duplicate):
        return None
    if kind != DSSE_TYPE or not isinstance(signatures, list):
        return None
    for sig in signatures:
        keyid = sig.get("keyid") if isinstance(sig, dict) else None
        alg, key = _dsse_key(keyid, documents)
        if key is None:
            continue
        try:
            raw = dsse_b64_decode(sig.get("sig", ""))
        except (binascii.Error, ValueError, TypeError):
            continue
        if verify_dsse(alg, key, _pae(kind, body), raw):
            try:
                statement = strict_loads(body)
            except (ValueError, UnicodeDecodeError):
                return None
            return statement if isinstance(statement, dict) and \
                statement.get("_type") == IN_TOTO else None
    return None


def _index(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return value if isinstance(value, int) and 0 <= value <= 2 ** 31 else None


# ---------------------------------------------------------------- the read
class Read:
    def __init__(self, case: Path):
        self.case = case
        self.context, self.construction, self.entry_index, self.manifest_index = {}, "", 0, 0
        self.catalog, self.documents, self.obj, self.entry = {}, {}, {}, {}
        self.parts, self.header_value, self.signature = [], {}, b""
        self.alg, self.identity, self.kid, self.key_alg, self.public_key = None, None, None, "none", None
        self.artifact_bytes, self.publisher_domain = None, None

    def load(self):
        self.context = strict_loads((self.case / "context.json").read_bytes())
        construction = self.context.get("construction")
        if not isinstance(construction, str) or construction not in CONSTRUCTIONS:
            raise Refuse("construction_unknown")
        self.construction = construction
        if self.context.get("role") not in ROLES:
            raise Refuse("role_unknown")
        self.entry_index = _index(self.context.get("entry", 0))
        self.manifest_index = _index(self.context.get("manifest", 0))
        try:
            catalog = strict_loads((self.case / "catalog.json").read_bytes())
            documents = strict_loads((self.case / "did-documents.json").read_bytes())
        except Duplicate:
            raise Refuse("duplicate_member")
        except (ValueError, UnicodeDecodeError):
            raise Refuse("json_invalid")
        if not isinstance(catalog, dict) or not isinstance(documents, dict):
            raise Refuse("json_invalid")
        self.catalog, self.documents = catalog, documents

    def signature_object(self):
        found = signed_object(self.construction, self.catalog, self.entry_index, self.manifest_index)
        if found is None or not isinstance(jws_of(self.construction, found), str):
            raise Refuse("signature_missing")
        self.obj = found
        self.parts = jws_of(self.construction, found).split(".")
        if self.construction != SNAPSHOT:
            self.entry = self.catalog["entries"][self.entry_index]

    def read_header(self):
        parts = self.parts
        if len(parts) != 3 or parts[1] != "":
            raise Refuse("jws_malformed")
        try:
            header = strict_loads(b64url_decode(parts[0]))
            self.signature = b64url_decode(parts[2])
        except (ValueError, UnicodeDecodeError, Duplicate):
            raise Refuse("jws_malformed")
        if not isinstance(header, dict):
            raise Refuse("jws_malformed")
        self.header_value = header
        if "b64" in header and not isinstance(header["b64"], bool):
            raise Refuse("jws_malformed")
        if self.construction in TYP and header.get("typ") != TYP[self.construction]:
            raise Refuse("typ_missing_or_mismatched")
        self.alg = header.get("alg")
        if self.alg not in ALGS[self.construction]:
            raise Refuse("alg_not_allowed_for_profile")
        if any(name in header for name in KEY_SOURCES):
            raise Refuse("key_source_in_header")
        if self.construction not in ARD_SHAPED and "b64" in header:
            raise Refuse("b64_forbidden_for_profile")
        crit = header.get("crit")
        if crit is not None and (not isinstance(crit, list) or not crit
                                 or any(n != "b64" or n not in header for n in crit)):
            raise Refuse("jws_crit_unsupported")
        if "b64" in header and not (isinstance(crit, list) and "b64" in crit):
            raise Refuse("b64_without_crit")

    def signer(self):
        self.identity = identity = identity_of(self.construction, self.obj)
        if self.construction not in ARD_SHAPED:
            if self.obj["signature"].get("profile") != SIGNER_PROFILE:
                raise Refuse("profile_unsupported")
            if not root_did_web(identity):
                raise Refuse("signer_not_root_did_web")
        self.kid = kid = self.header_value.get("kid")
        kid_ok = (isinstance(kid, str) and isinstance(identity, str)
                  and re.fullmatch(re.escape(identity) + "#" + _FRAGMENT, kid) is not None)
        if not kid_ok:
            raise Refuse("kid_not_under_identity")
        document = self.documents.get(identity) if isinstance(identity, str) else None
        if not isinstance(document, dict) or document.get("id") != identity:
            raise Refuse("did_document_not_identity")

    def select_key(self):
        identity, kid = self.identity, self.kid
        document = self.documents.get(identity) if isinstance(identity, str) else None
        methods, assertion = _methods(document if isinstance(document, dict) else {})
        selected = _selected(methods, kid)
        if not selected:
            raise Refuse("kid_not_in_did_document")
        if len(selected) > 1:
            raise Refuse("verification_method_ambiguous")
        if kid not in assertion:
            raise Refuse("key_not_assertion_method")
        method = selected[-1]
        if self.construction not in ARD_SHAPED and method.get("controller") != identity:
            raise Refuse("method_controller_mismatch")
        self.key_alg, self.public_key = _public_key(method)
        if _jwk_fault(method, self.alg):
            raise Refuse("jwk_not_signing_key")
        if self.key_alg != self.alg:
            raise Refuse("alg_key_mismatch")

    def signed_bytes(self):
        signed = payload(self.construction, self.catalog, self.entry_index, self.manifest_index)
        try:
            _numbers_first(signed)
        except Refuse:
            raise Refuse("number_not_interoperable")
        try:
            body = canonical(signed)
        except Refuse as refusal:
            raise Refuse("no_canonical_form" if str(refusal.args[0]) == "number_not_interoperable"
                         else str(refusal.args[0]))
        unencoded = self.header_value.get("b64") is False
        message = self.parts[0].encode() + b"." + (body if unencoded else b64url(body).encode())
        if self.public_key is None or self.key_alg != self.alg or \
                not verify_signature(self.key_alg, self.public_key, message, self.signature):
            raise Refuse("signature_invalid")

    def subject(self):
        obj, entry = self.obj, self.entry
        if self.construction == AIC and obj.get("contributor") != self.identity:
            raise Refuse("signer_not_contributor")
        subject = obj.get("subject")
        if not isinstance(subject, dict):
            raise Refuse("subject_missing")
        for member in ("identifier", "type"):
            if not isinstance(entry.get(member), str) or subject.get(member) != entry.get(member):
                raise Refuse("subject_entry_mismatch")
        if subject.get("digest") != entry.get("digest"):
            raise Refuse("subject_entry_mismatch")
        if ("version" in subject) != ("version" in entry) or \
                subject.get("version") != entry.get("version"):
            raise Refuse("subject_entry_mismatch")

    def artifact(self):
        entry = self.entry
        if ("url" in entry) == ("data" in entry):
            raise Refuse("entry_delivery_not_one")
        if "digest" not in entry and ("url" in entry or self.construction == AIC):
            raise Refuse("entry_digest_missing_for_url")
        if "data" in entry and "url" not in entry:
            try:
                self.artifact_bytes = canonical(entry["data"])
            except Refuse:
                self.artifact_bytes = None
        else:
            artifact = self.case / "artifact.json"
            self.artifact_bytes = artifact.read_bytes() if artifact.is_file() else None
        if self.artifact_bytes is None or \
                entry.get("digest") != "sha256:" + hashlib.sha256(self.artifact_bytes).hexdigest():
            raise Refuse("artifact_digest_mismatch")

    def origin(self):
        entry = self.entry
        self.publisher_domain = _publisher(entry.get("identifier"))
        if self.construction not in ARD_SHAPED or "url" not in entry:
            return
        if self.publisher_domain is not None and \
                _origin(entry.get("url")) == "https://" + self.publisher_domain.lower():
            return
        try:
            descriptor = strict_loads(self.artifact_bytes) if self.artifact_bytes else {}
        except (ValueError, UnicodeDecodeError, Duplicate):
            descriptor = {}
        declared = descriptor.get("identifier") if isinstance(descriptor, dict) else None
        if declared != entry.get("identifier"):
            raise Refuse("url_origin_unbound")

    def attestations(self):
        files = self.context.get("attestationFiles") or []
        items = self.obj.get("attestations") or []
        for index, item in enumerate(items if isinstance(items, list) else []):
            name = files[index] if isinstance(files, list) and index < len(files) else None
            if not name:
                continue
            single = isinstance(name, str) and not any(c in name for c in "/\\\0") and \
                name not in (".", "..")
            path = self.case / name if single else None
            data = path.read_bytes() if path is not None and path.is_file() else None
            digest = item.get("digest") if isinstance(item, dict) else None
            if data is None or digest != "sha256:" + hashlib.sha256(data).hexdigest():
                raise Refuse("attestation_digest_mismatch")
            statement = _signed_statement(data, self.documents)
            if statement is None:
                raise Refuse("attestation_unsigned")
            subjects = statement.get("subject")
            digests = {"sha256:" + s["digest"]["sha256"]
                       for s in (subjects if isinstance(subjects, list) else [])
                       if isinstance(s, dict) and isinstance(s.get("digest"), dict)
                       and isinstance(s["digest"].get("sha256"), str)}
            if self.entry.get("digest") not in digests:
                raise Refuse("attestation_transplanted")

    def publisher_rule(self):
        if self.context.get("role") != "publisher":
            return
        domain = self.publisher_domain
        if self.identity != ("did:web:" + domain if domain else None):
            raise Refuse("publisher_not_signer" if self.construction == AIC
                         else "publisher_authorization_absent")

    def times(self, holder):
        issued, expires = times_of(self.construction, holder)
        at, start, end = _instant(self.context.get("at")), _instant(issued), _instant(expires)
        if at is None or (issued is None and self.construction not in ARD_SHAPED) or \
                (issued is not None and start is None) or (expires is not None and end is None) \
                or (start is not None and end is not None and end <= start):
            raise Refuse("timestamp_invalid")
        if at is not None and start is not None and at < start:
            raise Refuse("issued_in_future")
        if at is not None and end is not None and at >= end:
            raise Refuse("manifest_expired")


def judge(case: Path) -> dict:
    try:
        read = Read(case)
        read.load()
        read.signature_object()
        read.read_header()
        read.signer()
        read.select_key()
        read.signed_bytes()
        if read.construction == SNAPSHOT:
            read.times(read.catalog)
            return {"decision": "accept", "reason": PASS[SNAPSHOT]}
        read.subject()
        read.artifact()
        read.origin()
        read.attestations()
        read.publisher_rule()
        read.times(read.obj)
    except Refuse as refusal:
        return {"decision": "reject", "reason": str(refusal.args[0])}
    return {"decision": "accept", "reason": PASS[read.construction]}


def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    if len(args) >= 2 and args[0] == SUITE:
        args = args[1:]
    if not args:
        print(__doc__)
        return 2
    case = Path(args[0])
    answer = judge(case)
    print(json.dumps(answer, sort_keys=True) if "--json" in argv[1:] else
          "%s %s" % (answer["decision"], answer["reason"]))
    return 0 if answer["decision"] == "accept" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
