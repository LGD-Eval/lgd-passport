#!/usr/bin/env python3
"""第 46 套：AI generation predicate v0.1 conformance（38 例）。

判据是 OpenFab generation 谓词 v0.1 的 rev 0.1.5（vendored 自
Open-fab-ai/openfab@13fd0a8b），信封不是 DSSE：签名覆盖 statement 的规范
形式的字节，payload_sha256 也是它。默认只做 attest-only：重算产物摘要、
验 ed25519 签名、读归因，不执行任何 acceptance 检查。

外部契约：`python3 aigen_verify.py <member.json> [--artifacts DIR] [--trailer FILE] --json`
退出 0 有效、1 无效、2 读不了；最后一行为 JSON：
`{"verdict":..., "code":..., "distinctSignoffKeys":..., "canonicalLength":..., "canonicalSha256":...}`

健壮性：规范形式、数值域、成员名序全部从判据原文推出，不 import 任何参考实现。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import sys
from typing import Any

PREDICATE = "https://open-fab.ai/attestation/generation/v0.1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
SAFE = 2**53 - 1

# ---- Ed25519（RFC 8032，cofactorless，R 按字节比） --------------------------
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, p):
    r = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            r = _add(r, p)
        p = _add(p, p)
        s >>= 1
    return r


def _rec_x(y, sign):
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = (_P - x) % _P
    return x


def _dec(enc):
    v = int.from_bytes(enc, "little")
    y = (v & ((1 << 255) - 1)) % _P
    x = _rec_x(y, v >> 255)
    return None if x is None else (x, y, 1, x * y % _P)


def _enc(p):
    inv = pow(p[2], _P - 2, _P)
    x, y = p[0] * inv % _P, p[1] * inv % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _rec_x(_BY, 0) or 0
_BASE = (_BX, _BY, 1, _BX * _BY % _P)


def ed25519_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    point = _dec(pub)
    if point is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    neg = ((_P - point[0]) % _P, point[1], point[2], (_P - point[3]) % _P)
    return _enc(_add(_mul(s, _BASE), _mul(k, neg))) == sig[:32]


# ---- did:key（base58btc，multicodec ed25519-pub 0xed01） -------------------
_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(text: str) -> bytes | None:
    n = 0
    for ch in text:
        if ch not in _ALPHABET:
            return None
        n = n * 58 + _ALPHABET.index(ch)
    pad = len(text) - len(text.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * pad + body


def did_key_ed25519(keyid: Any) -> bytes | None:
    """`did:key:z6Mk…` → the 32-byte key, or None when it is not ed25519."""
    if not isinstance(keyid, str) or not keyid.startswith("did:key:z"):
        return None
    raw = b58decode(keyid[len("did:key:z"):])
    if raw is None or len(raw) != 34 or raw[:2] != b"\xed\x01":
        return None
    return raw[2:]


# ---- 规范形式（UTF-16 键序、最小转义、整数域） ------------------------------
class Refused(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code = code
        self.detail = detail


class Duplicate(Exception):
    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


class Float(Exception):
    def __init__(self, text: str):
        super().__init__(text)
        self.text = text


class Unsafe(int):
    def __new__(cls, text):
        obj = int.__new__(cls, text)
        obj.text = text
        return obj


def _pairs(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise Duplicate(k)
        seen.add(k)
    return dict(pairs)


def _float(text):
    raise Float(text)


def parse(text: str) -> Any:
    """严格解析：重复成员、浮点、越界整数都在解析时被抓住。"""
    return json.loads(text, object_pairs_hook=_pairs, parse_float=_float, parse_int=Unsafe)


def _esc(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _units(s: str) -> bytes:
    return s.encode("utf-16-be", "surrogatepass")


def canon(value: Any) -> str:
    """RFC 8785 定形：成员名按 UTF-16 码元序、非 ASCII 原样、整数不带小数点。"""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _esc(value)
    if isinstance(value, int):
        return str(int(value))
    if isinstance(value, list):
        return "[" + ",".join(canon(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=_units)
        return "{" + ",".join(_esc(k) + ":" + canon(value[k]) for k in keys) + "}"
    raise Refused("noncanonical-value")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---- 判据 ---------------------------------------------------------------

RANGE_RE = None


def _range(text: Any) -> tuple[int, int] | None:
    if not isinstance(text, str):
        return None
    if text.isdigit():
        n = int(text)
        return (n, n) if n >= 1 else None
    if "-" in text:
        a, _, b = text.partition("-")
        if a.isdigit() and b.isdigit():
            lo, hi = int(a), int(b)
            if lo >= 1 and lo <= hi:
                return (lo, hi)
    return None


def _signoff_preimage(statement: dict, n: int) -> bytes:
    """第 n 条（1 起）human-signoff 覆盖：signoffs 截到前 n 条（含自己）。"""
    pred = statement.get("predicate") or {}
    copy = dict(pred)
    copy["signoffs"] = (pred.get("signoffs") or [])[:n]
    st = dict(statement)
    st["predicate"] = copy
    return canon(st).encode("utf-8")


def _fab_preimage(statement: dict) -> bytes:
    pred = statement.get("predicate") or {}
    copy = dict(pred)
    copy.pop("signoffs", None)
    st = dict(statement)
    st["predicate"] = copy
    return canon(st).encode("utf-8")


def examine(doc: Any, artifacts_dir: str | None, trailer: str | None) -> dict:
    """返回 {"verdict","code","distinctSignoffKeys", …}。"""
    answer: dict[str, Any] = {}
    if not isinstance(doc, dict) or not isinstance(doc.get("statement"), dict):
        # statement 形（golden）没有信封：直接当 statement 判
        if isinstance(doc, dict) and doc.get("predicateType") == PREDICATE:
            try:
                body = canon(doc).encode("utf-8")
            except Refused as exc:
                return {"verdict": "invalid", "code": exc.code}
            answer.update(canonicalLength=len(body), canonicalSha256=sha(body))
            return {"verdict": "valid", **answer}
        raise Refused("envelope-shape")
    try:
        envelope = doc
        if envelope.get("payload_type") != PAYLOAD_TYPE:
            raise Refused("envelope-shape")
        statement = envelope["statement"]
        if statement.get("predicateType") != PREDICATE:
            raise Refused("envelope-shape")

        # 1. 生产方遗漏规则：空数组与 null 不许被序列化
        pred = statement.get("predicate") or {}
        for key in ("acceptance", "signoffs"):
            if isinstance(pred.get(key), list) and not pred[key]:
                raise Refused("empty-array-serialized")
        agent = pred.get("agent") or {}
        for key in ("id", "tools"):
            if key in agent and agent[key] is None:
                raise Refused("null-optional-serialized")
        for mat in pred.get("materials") or []:
            if isinstance(mat, dict) and "sha256" in mat and mat["sha256"] is None:
                raise Refused("null-optional-serialized")

        # 2. 数值域：整数只在 I-JSON 安全范围内
        def walk(v):
            if isinstance(v, Unsafe):
                if abs(int(v)) > SAFE:
                    raise Refused("unsafe-integer")
            elif isinstance(v, dict):
                for x in v.values():
                    walk(x)
            elif isinstance(v, list):
                for x in v:
                    walk(x)
        walk(statement)

        # 3. 归因：author 枚举、区间格式与同路径不重叠
        seen: dict[str, list[tuple[int, int]]] = {}
        for item in pred.get("generated") or []:
            if not isinstance(item, dict):
                raise Refused("attribution-shape")
            if item.get("author") not in ("ai", "human"):
                raise Refused("author-not-in-enum")
            span = _range(item.get("lines"))
            if span is None:
                raise Refused("attribution-shape")
            path = item.get("path")
            for lo, hi in seen.get(path, []):
                if span[0] <= hi and lo <= span[1]:
                    raise Refused("attribution-ranges-overlap")
            seen.setdefault(path, []).append(span)

        # 4. keyid 必须是 ed25519 did:key
        signatures = envelope.get("signatures")
        if not isinstance(signatures, list):
            raise Refused("envelope-shape")
        for sig in signatures:
            if not isinstance(sig, dict) or sig.get("algo") != "ed25519":
                raise Refused("envelope-shape")
            if did_key_ed25519(sig.get("keyid")) is None:
                raise Refused("keyid-not-ed25519-did-key")

        # 5. payload_sha256 是「去掉 signoffs 的 statement」规范形式的摘要
        fab_bytes = _fab_preimage(statement)
        if envelope.get("payload_sha256") != sha(fab_bytes):
            raise Refused("payload-digest-mismatch")

        # 6. 签名：fab 签去掉 signoffs 的字节；第 n 个 human-signoff 签截到前 n 条
        fab = [s for s in signatures if s.get("role") == "fab"]
        signoffs = pred.get("signoffs") or []
        humans = [s for s in signatures if s.get("role") == "human-signoff"]
        if not fab:
            raise Refused("signature-invalid")
        for s in fab:
            pub = did_key_ed25519(s.get("keyid"))
            try:
                raw = base64.b64decode(s.get("sig") or "", validate=True)
            except (binascii.Error, ValueError):
                raise Refused("signature-invalid")
            if pub is None or not ed25519_verify(pub, fab_bytes, raw):
                raise Refused("signature-invalid")
        if humans:
            answer["distinctSignoffKeys"] = len({s.get("keyid") for s in humans})
        if len(humans) != len(signoffs):
            raise Refused("signoff-records-and-signatures-disagree")
        keys: set[str] = set()
        for n, s in enumerate(humans, start=1):
            if signoffs[n - 1].get("did") != s.get("keyid"):
                raise Refused("signoff-signer-mismatch")
            pub = did_key_ed25519(s.get("keyid"))
            try:
                raw = base64.b64decode(s.get("sig") or "", validate=True)
            except (binascii.Error, ValueError):
                raise Refused("signoff-signature-invalid")
            if pub is None or not ed25519_verify(pub, _signoff_preimage(statement, n), raw):
                raise Refused("signoff-signature-invalid")
            keys.add(s.get("keyid"))
        if humans:
            answer["distinctSignoffKeys"] = len(keys)

        # 7. 提交尾注：给了就必须逐字对上 agent.id 与 agent.tools
        if trailer is not None:
            expect_id = agent.get("id")
            lines = [
                ln.split(":", 1)[1].strip()
                for ln in trailer.splitlines()
                if ln.lower().startswith("assisted-by:")
            ]
            if not lines:
                raise Refused("trailer-disagrees")
            for ln in lines:
                parts = ln.split()
                ident, tools = parts[0], parts[1:]
                if ident != expect_id or any(t not in (agent.get("tools") or []) for t in tools):
                    raise Refused("trailer-disagrees")

        # 8. 产物摘要：subject/generated 的 sha256 对着盘上字节重算
        if artifacts_dir is not None:
            names = {}
            for sub in statement.get("subject") or []:
                if isinstance(sub, dict) and isinstance(sub.get("name"), str):
                    names[sub["name"]] = (sub.get("digest") or {}).get("sha256")
            for item in pred.get("generated") or []:
                if isinstance(item, dict) and isinstance(item.get("path"), str):
                    names.setdefault(item["path"], item.get("sha256"))
            for name, want in names.items():
                path = os.path.join(artifacts_dir, "artifacts", os.path.basename(name) + ".txt")
                if not os.path.isfile(path):
                    continue
                with open(path, "rb") as h:
                    got = sha(h.read())
                if want is not None and got != want:
                    raise Refused("payload-digest-mismatch")

        # 9. attest-only 模式的两个读数
        answer.setdefault("mode", "attest-only")
        answer.setdefault("acceptance", "self-reported")
        return {"verdict": "valid", **answer}
    except Duplicate:
        return {**answer, "verdict": "invalid", "code": "duplicate-member"}
    except Float:
        return {**answer, "verdict": "invalid", "code": "floating-point-number"}
    except Refused as exc:
        return {**answer, "verdict": "invalid", "code": exc.code}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("member")
    ap.add_argument("--artifacts", default=None)
    ap.add_argument("--trailer", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv[1:])
    try:
        with open(args.member, "rb") as h:
            text = h.read().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        print(json.dumps({"verdict": "could-not-answer"}))
        return 2
    trailer = None
    if args.trailer:
        try:
            with open(args.trailer, "rb") as h:
                trailer = h.read().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            print(json.dumps({"verdict": "could-not-answer"}))
            return 2
    try:
        doc = parse(text)
        out = examine(doc, args.artifacts, trailer)
    except Duplicate:
        out = {"verdict": "invalid", "code": "duplicate-member"}
    except Float:
        out = {"verdict": "invalid", "code": "floating-point-number"}
    except Refused as exc:
        out = {"verdict": "invalid", "code": exc.code}
    if args.json:
        print(json.dumps(out))
    else:
        print(out)
    return 0 if out.get("verdict") == "valid" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
