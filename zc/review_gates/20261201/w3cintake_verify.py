#!/usr/bin/env python3
"""第 45 套：w3c-intake-v2-conformance（142 例）。

W3C public-agent-conformance 组在 2026-10-13 信件（2026Oct/0067）里给出的
接收标准 v2，加上 48 小时异议窗口内编辑接受的五处文字增量（0070 的 1–4、
0075 的 5），以及 0073 宣布要写进 v2.1 的字段。判据是组的原文，记录形状是
资料包自己的；本文件只按判据逐条判，不 import 包内读器。

外部契约：`python3 w3cintake_verify.py <member.json> [--root DIR] --json`，
退出 0 接收、1 拒收、2 读不了；最后一行 stdout 是一个 JSON 对象，`verdict`
与退出码一致，`rejects` 是拒收地标的排序列表。

公开与私有：整个判据来自公开的标准邮件与随包 vendored 文本。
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

FORMAT = "public-agent-conformance/intake-record/v2"

G = {n: f"W3C-I-{n:03d}" for n in range(1, 49)}

STATES = ("pass", "fail", "inconclusive", "not-exercised", "void")
SELECTOR_LANGUAGES = ("id-glob",)
SELECTOR_REQUIRE = ("exactly-one", "at-least-one")
EXIT_RULES = ("zero-iff-every-check-passes", "undeclared")
INPUT_LITERALS = ("aggregate", "exit-code")
NATIVE_FORMATS = ("corpus-result-json-v1",)
CARRY = ("carried", "referenced", "absent")
CONSUMED = ("consumed", "unconsumed")
CONSUMPTION_TESTS = ("swap-and-re-pin",)
ANCHOR_KINDS = ("digest-list-line", "signed-digest-list")
SIGNATURE_SCHEMES = ("ed25519",)
ANCHOR_FAILURES = ("availability-failure", "integrity-failure")
ANCHOR_VERDICTS = ("fail", "inconclusive", "not-exercised", "void")
RELATIONSHIPS = (
    "same-implementation",
    "reference-derived",
    "written-from-specification",
)
ENCODINGS = ("jcs-sha256",)
BYTES, LISTING, ROUTINE = "bytes", "sha256-listing-v1", "corpus-routine"
SERIALIZATIONS = (BYTES, LISTING, ROUTINE)
REPLAY_STATES = ("stable", "varies", "not-measured")
ORDERINGS = ("emission-order", "sorted", "hash-order")
EXPOSURE = ("visible", "hidden")
NATIVE_CLAIMS = ("unchanged", "changed")
ISOLATION_CLAIMS = ("isolates", "does-not-isolate")
SCOPE_LIMITS = (
    "whole-attack-surface",
    "implementation-ranking",
    "threats-outside-corpus",
    "action-occurred-or-authority",
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _obj(v: Any) -> bool:
    return isinstance(v, dict)


def _str(v: Any) -> bool:
    return isinstance(v, str) and v != ""


def _strs(v: Any) -> bool:
    return isinstance(v, list) and all(_str(x) for x in v)


def _int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _hex(v: Any, lengths: tuple[int, ...] = (64,)) -> bool:
    return (
        isinstance(v, str)
        and len(v) in lengths
        and all(c in "0123456789abcdef" for c in v)
    )


def _field(obj: Any, key: str) -> Any:
    return obj.get(key) if _obj(obj) else None


def _list(obj: Any, key: str) -> list[Any]:
    v = _field(obj, key)
    return v if isinstance(v, list) else []


def listing_digest(entries: list[tuple[str, str]]) -> str:
    lines = "".join(f"{d}  {p}\n" for p, d in sorted(entries))
    return sha(lines.encode("utf-8"))


def glob_match(pattern: str, text: str) -> bool:
    p = t = 0
    star = -1
    mark = 0
    while t < len(text):
        if p < len(pattern) and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif p < len(pattern) and pattern[p] == text[t]:
            p += 1
            t += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def safe_path(rel: Any) -> bool:
    if not _str(rel) or rel.startswith("/") or "\\" in rel:
        return False
    return all(part not in ("", ".", "..") for part in rel.split("/"))


def _read(root: str, rel: Any) -> bytes | None:
    if not safe_path(rel):
        return None
    path = os.path.join(root, *rel.split("/"))
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as h:
        return h.read()


def _walk(root: str, rel: str, suffix: str, recursive: bool) -> list[str]:
    if not safe_path(rel):
        return []
    base = os.path.join(root, *rel.split("/"))
    if not os.path.isdir(base):
        return []
    found: list[str] = []
    if recursive:
        for cur, dirs, files in os.walk(base):
            dirs.sort()
            for name in files:
                full = os.path.join(cur, name)
                found.append(os.path.relpath(full, root).replace(os.sep, "/"))
    else:
        for name in os.listdir(base):
            if os.path.isfile(os.path.join(base, name)):
                found.append(rel + "/" + name)
    return sorted(f for f in found if f.endswith(suffix))


def source_listing(root: str, paths: list[str]) -> str | None:
    entries: list[tuple[str, str]] = []
    for rel in paths:
        if not safe_path(rel):
            return None
        full = os.path.join(root, *rel.split("/"))
        if os.path.isfile(full):
            files = [rel]
        elif os.path.isdir(full):
            files = _walk(root, rel, "", True)
        else:
            return None
        for name in files:
            body = _read(root, name)
            if body is None:
                return None
            entries.append((name, sha(body)))
    return listing_digest(entries)


# ---- Ed25519（RFC 8032 §5.1.7，无 cofactor 乘，R 按字节比） ------------------
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_ED_PREFIX = bytes.fromhex("302a300506032b6570032100")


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


def _dec(enc: bytes):
    v = int.from_bytes(enc, "little")
    y = (v & ((1 << 255) - 1)) % _P
    x = _rec_x(y, v >> 255)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _enc(p) -> bytes:
    inv = pow(p[2], _P - 2, _P)
    x, y = p[0] * inv % _P, p[1] * inv % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _rec_x(_BY, 0) or 0
_BASE = (_BX, _BY, 1, _BX * _BY % _P)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    point = _dec(public)
    if point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(
        hashlib.sha512(signature[:32] + public + message).digest(), "little"
    ) % _L
    neg = ((_P - point[0]) % _P, point[1], point[2], (_P - point[3]) % _P)
    recomp = _add(_mul(s, _BASE), _mul(k, neg))
    return _enc(recomp) == signature[:32]


def _b64(text: bytes) -> bytes | None:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


def ed25519_public_key(pem: bytes) -> bytes | None:
    lines = pem.decode("ascii", "replace").strip("\n").split("\n")
    if len(lines) < 3 or lines[0] != "-----BEGIN PUBLIC KEY-----" or (
        lines[-1] != "-----END PUBLIC KEY-----"
    ):
        return None
    der = _b64("".join(lines[1:-1]).encode("ascii", "replace"))
    if der is None or len(der) != 44 or not der.startswith(_ED_PREFIX):
        return None
    return der[len(_ED_PREFIX):]


def signature_bytes(body: bytes) -> bytes | None:
    dec = _b64(body.rstrip(b"\n"))
    return dec if dec is not None and len(dec) == 64 else None


# ---- 判据 ---------------------------------------------------------------


class Findings:
    def __init__(self):
        self.found: dict[str, list[str]] = {}

    def add(self, ground: str, detail: str) -> None:
        self.found.setdefault(ground, []).append(detail)


def _manifest_ids(record: dict) -> list[str] | None:
    ids = _field(record.get("manifest"), "ids")
    return ids if _strs(ids) else None


def _member_ids(record: dict) -> list[str]:
    return [m["id"] for m in _list(record, "members") if _obj(m) and _str(m.get("id"))]


def _member_files(record: dict) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for member in _list(record, "members"):
        for pin in _list(member, "files"):
            if _obj(pin) and _str(pin.get("path")) and _hex(pin.get("sha256")):
                out.append((pin["path"], pin["sha256"]))
    return out


def _artifact_files(record: dict) -> list[tuple[str, str]]:
    return [
        (item["path"], item["sha256"])
        for item in _list(record, "artifacts")
        if _obj(item) and safe_path(item.get("path")) and _hex(item.get("sha256"))
    ]


def _pins(record: dict, f: Findings) -> None:
    members = record.get("members")
    ids = _manifest_ids(record) or []
    if not isinstance(members, list):
        f.add(G[1], "the record carries no members list")
        members = []
    for i, member in enumerate(members):
        files = _field(member, "files")
        if not _str(_field(member, "id")) or not isinstance(files, list) or not files:
            f.add(G[1], f"members[{i}] names no id or pins no file")
            continue
        for pin in files:
            if not (_obj(pin) and _str(pin.get("path")) and _hex(pin.get("sha256"))):
                f.add(G[1], f"members[{i}] carries a pin without a path and a sha256")
    pinned = set(_member_ids(record))
    for mid in ids:
        if mid not in pinned:
            f.add(G[1], f"manifest id {mid} is pinned by no member")
    # corpus digest
    manifest = record.get("manifest")
    digest = record.get("corpus-digest")
    if not (_str(_field(manifest, "path")) and _hex(_field(manifest, "sha256"))):
        f.add(G[2], "the manifest is not pinned, so no corpus digest can cover it")
        return
    if not _obj(digest) or not _hex(digest.get("sha256")):
        f.add(G[2], "the record declares no corpus digest")
        return
    if digest.get("serialization") != LISTING:
        return
    entries = _member_files(record) + _artifact_files(record) + [
        (manifest["path"], manifest["sha256"])
    ]
    if listing_digest(entries) != digest["sha256"]:
        f.add(G[2], "the corpus digest and the listing disagree")


def _pins_on_disk(record: dict, root: str, f: Findings) -> None:
    for path, digest in _member_files(record):
        body = _read(root, path)
        if body is None:
            f.add(G[3], f"{path} does not resolve under the root")
        elif sha(body) != digest:
            f.add(G[3], f"{path} does not hash to its pin")
    manifest = record.get("manifest")
    path, digest = _field(manifest, "path"), _field(manifest, "sha256")
    if _str(path) and _hex(digest):
        body = _read(root, path)
        if body is None or sha(body) != digest:
            f.add(G[2], f"the manifest {path} does not match its pin")
    for path, digest in _artifact_files(record):
        body = _read(root, path)
        if body is None or sha(body) != digest:
            f.add(G[2], f"the artifact {path} does not match its pin")


def _manifest(record: dict, f: Findings) -> None:
    manifest = record.get("manifest")
    ids = _manifest_ids(record)
    if not _obj(manifest) or manifest.get("closed") is not True or ids is None:
        f.add(G[4], "the record carries no closed manifest of identifiers")
        return
    if len(set(ids)) != len(ids):
        f.add(G[4], "the manifest repeats an identifier")
    members = _member_ids(record)
    if len(set(members)) != len(members):
        f.add(G[4], "two members carry one identifier")
    for mid in members:
        if mid not in ids:
            f.add(G[4], f"member {mid} is pinned and the manifest does not close over it")


def _boundary(record: dict, f: Findings) -> list[dict] | None:
    boundary = record.get("boundary")
    locations = _field(boundary, "member-locations")
    ok = (
        _obj(boundary)
        and safe_path(boundary.get("root"))
        and isinstance(boundary.get("complete"), bool)
        and isinstance(locations, list)
        and len(locations) > 0
    )
    if ok:
        for loc in locations:
            if not (
                _obj(loc)
                and (loc.get("dir") == "" or safe_path(loc.get("dir")))
                and isinstance(loc.get("suffix"), str)
                and isinstance(loc.get("recursive"), bool)
            ):
                ok = False
    if not ok:
        f.add(G[9], "the record declares no boundary")
        return None
    return list(locations)


def _boundary_on_disk(record: dict, locations: list[dict], root: str, f: Findings) -> None:
    boundary = record["boundary"]
    if boundary.get("complete") is not True:
        return
    pinned = {p for p, _ in _member_files(record)}
    base = boundary["root"]
    for loc in locations:
        rel = base + "/" + loc["dir"] if loc["dir"] else base
        for path in _walk(root, rel, loc["suffix"], loc["recursive"]):
            if path not in pinned:
                f.add(G[8], f"{path} sits inside the package declared complete")


def _selection(record: dict, f: Findings) -> list[str] | None:
    selector = record.get("selector")
    ids = _manifest_ids(record)
    selected = _field(selector, "selected")
    matched = _field(selector, "matched")
    if not (
        _obj(selector)
        and selector.get("language") in SELECTOR_LANGUAGES
        and isinstance(selector.get("expression"), str)
        and selector.get("require") in SELECTOR_REQUIRE
        and isinstance(selected, list)
        and all(_str(s) for s in selected)
        and _int(matched)
    ):
        f.add(G[10], "the record does not name the selection")
        return None
    if ids is None:
        return None
    recomputed = [i for i in ids if glob_match(selector["expression"], i)]
    if sorted(recomputed) != sorted(selected):
        f.add(G[10], "the expression selects other members than the record lists")
    if matched != len(selected):
        f.add(G[10], "the record's count and its list disagree")
    count = len(recomputed)
    if count == 0:
        f.add(G[11], "the selection resolves to no member")
    elif selector["require"] == "exactly-one" and count > 1:
        f.add(G[12], "exactly one member is required and more match")
    return recomputed


def _checks(record: dict) -> list[dict]:
    return [c for c in _list(record, "checks") if _obj(c) and _str(c.get("check"))]


def _population(record: dict, declared: list[str] | None, f: Findings) -> None:
    if declared is None:
        declared = _manifest_ids(record)
    if declared is None:
        return
    returned = [c["check"] for c in _checks(record)]
    seen: set[str] = set()
    for rid in returned:
        if rid in seen:
            f.add(G[6], f"{rid} is returned twice")
        seen.add(rid)
    for mid in declared:
        if mid not in seen:
            f.add(G[5], f"{mid} is declared and missing from the result")
    for rid in sorted(seen):
        if rid not in declared:
            f.add(G[7], f"{rid} is returned outside the declared population")


def _carried_result(record: dict, f: Findings) -> bool:
    checks = record.get("checks")
    aggregate = record.get("aggregate")
    counts = _field(aggregate, "counts")
    ok = (
        isinstance(checks, list)
        and all(_obj(c) and _str(c.get("check")) and c.get("state") in STATES for c in checks)
        and _obj(aggregate)
        and _str(aggregate.get("line"))
        and _int(aggregate.get("total"))
        and _obj(counts)
        and all(_int(v) for v in counts.values())
        and _int(record.get("exit-code"))
        and record.get("exit-rule") in EXIT_RULES
    )
    if not ok:
        f.add(G[13], "the per-case lines, the aggregate line and the exit code are not all carried")
    return ok


def _verdict(check: dict) -> str | None:
    v = _field(check.get("native"), "verdict")
    return v if _str(v) else None


def _render_counts(counts: Any) -> str:
    if not isinstance(counts, dict):
        return "{}"
    return "{" + ", ".join(f"{k}={counts[k]}" for k in sorted(counts)) + "}"


def _recount(record: dict, f: Findings) -> None:
    checks = record["checks"]
    aggregate = record["aggregate"]
    if aggregate["total"] != len(checks):
        f.add(G[14], "the aggregate total and the per-case lines disagree")
    recount: dict[str, int] = {}
    for check in checks:
        v = _verdict(check)
        if v is not None:
            recount[v] = recount.get(v, 0) + 1
    if aggregate["counts"] != recount:
        f.add(G[14], "the aggregate counts and the per-case lines disagree")
    every_pass = all(c["state"] == "pass" for c in checks)
    if record["exit-rule"] == "zero-iff-every-check-passes" and (
        (record["exit-code"] == 0) != every_pass
    ):
        f.add(G[14], "the exit code and the per-case lines disagree")
    state = "pass" if every_pass else "fail"
    if record.get("state") != state:
        f.add(G[15], "the record's state and the per-case lines disagree")
    for check in checks:
        reasons = _field(check.get("native"), "reasons")
        if isinstance(reasons, list) and (check["state"] == "pass") != (not reasons):
            f.add(G[15], f"{check['check']} states a pass beside a native line with findings")


def _refusals(record: dict, f: Findings) -> None:
    verdicts = record.get("refusal-verdicts")
    refusals = record.get("refusals")
    if not _strs(verdicts) or not isinstance(refusals, list):
        f.add(G[16], "the record declares no refusal verdicts and no refusals list")
        return
    named: dict[str, dict] = {}
    for item in refusals:
        if _obj(item) and _str(item.get("check")):
            named[item["check"]] = item
    members = set(_member_ids(record))
    returned = {c["check"] for c in _checks(record)}
    for check in _checks(record):
        refused = _verdict(check) in verdicts or check.get("state") == "fail"
        if not refused:
            continue
        item = named.get(check["check"])
        rule, inputs = _field(item, "rule"), _field(item, "inputs")
        if not (_str(rule) and _strs(inputs) and inputs):
            f.add(G[16], f"{check['check']} is a refusal without its rule and inputs")
            continue
        for ref in inputs:
            kind, _, name = ref.partition(":")
            inside = (
                ref in INPUT_LITERALS
                or (kind == "member" and name in members)
                or (kind == "check" and name in returned)
            )
            if not inside:
                f.add(G[17], f"{check['check']} is recomputed from {ref}, which is not pinned")


def _native(record: dict, f: Findings) -> None:
    native = record.get("native")
    status = _field(_field(native, "process-status"), "exit-code")
    if not (
        _obj(native)
        and native.get("format") in NATIVE_FORMATS
        and _str(native.get("cases"))
        and (native.get("summary") is None or _str(native.get("summary")))
        and _int(status)
    ):
        f.add(G[18], "the record carries no native format, case output and process status")
        return
    for check in _checks(record):
        reasons = _field(check.get("native"), "reasons")
        if _verdict(check) is None or not isinstance(reasons, list) or not all(
            isinstance(r, str) for r in reasons
        ):
            f.add(G[18], f"{check['check']} carries no native verdict and reasons")
    if _int(record.get("exit-code")) and status != record["exit-code"]:
        f.add(G[19], "the native process status and the record's exit code differ")


def _observation(record: dict, oid: Any) -> dict | None:
    for item in _list(record, "observations"):
        if _obj(item) and item.get("id") == oid:
            return item
    return None


def _observed_bytes(record: dict, oid: Any, root: str) -> bytes | None:
    item = _observation(record, oid)
    if item is None:
        return None
    if item.get("carry") == "carried":
        carried = item.get("carried")
        return carried.encode("utf-8") if isinstance(carried, str) else None
    reference = item.get("reference")
    if item.get("carry") != "referenced" or not _obj(reference):
        return None
    body = _read(root, reference.get("path"))
    if body is None or sha(body) != reference.get("sha256"):
        return None
    return body


def _count(value: str) -> int | None:
    if not 0 < len(value) <= 18 or any(c not in "0123456789" for c in value):
        return None
    return int(value)


def parse_summary(text: str) -> tuple[str, int, dict[str, int]] | None:
    total = None
    counts: dict[str, int] = {}
    line = None
    for raw in text.split("\n"):
        if raw.startswith("members: "):
            total = _count(raw[len("members: "):])
            if total is None:
                return None
        elif raw.startswith("  ") and ": " in raw:
            kind, _, value = raw[2:].partition(": ")
            number = _count(value)
            if number is None:
                return None
            counts[kind] = number
        elif raw.startswith("verdict: "):
            line = raw
    if total is None or line is None:
        return None
    return line, total, counts


def _native_on_disk(record: dict, root: str, f: Findings) -> None:
    native = record.get("native")
    if not _obj(native) or native.get("format") not in NATIVE_FORMATS:
        return
    body = _observed_bytes(record, native.get("cases"), root)
    document = None
    if body is not None:
        try:
            document = json.loads(body)
        except ValueError:
            document = None
    members = _field(document, "members")
    if not isinstance(members, list):
        f.add(G[19], "the native case output does not resolve to its pinned bytes")
        return
    native_lines = []
    for m in members:
        reasons = _field(m, "findings")
        native_lines.append((_field(m, "id"), _field(m, "kind"), reasons if reasons is not None else []))
    carried_lines = [
        (c.get("check"), _field(c.get("native"), "verdict"), _field(c.get("native"), "reasons"))
        for c in _list(record, "checks")
        if _obj(c)
    ]
    if native_lines != carried_lines:
        f.add(G[19], "the carried per-case lines differ from the native case output")
    summary = native.get("summary")
    if summary is None:
        return
    text = _observed_bytes(record, summary, root)
    parsed = parse_summary(text.decode("utf-8", "replace")) if text is not None else None
    aggregate = record.get("aggregate")
    if parsed is None:
        f.add(G[19], "the native summary does not resolve to its pinned bytes")
        return
    line, total, counts = parsed
    carried_counts = _field(aggregate, "counts")
    if (
        _field(aggregate, "line") != line
        or not _int(_field(aggregate, "total"))
        or aggregate["total"] != total
        or not _obj(carried_counts)
        or not all(_int(v) for v in carried_counts.values())
        or carried_counts != counts
    ):
        f.add(G[19], "the carried aggregate line differs from the native summary")


def _observations(record: dict, f: Findings) -> None:
    observations = record.get("observations")
    if not isinstance(observations, list):
        f.add(G[20], "the record declares no observations list")
        return
    ids: set[str] = set()
    for i, item in enumerate(observations):
        carry = _field(item, "carry")
        if not _str(_field(item, "id")) or carry not in CARRY or item["id"] in ids:
            f.add(G[20], f"observations[{i}] states no carry from {', '.join(CARRY)}")
            continue
        ids.add(item["id"])
        if carry == "referenced":
            reference = item.get("reference")
            if not (
                _obj(reference)
                and safe_path(reference.get("path"))
                and _hex(reference.get("sha256"))
            ):
                f.add(G[20], f"observations[{i}] is referenced by no digest")
        elif carry == "carried" and "carried" not in item:
            f.add(G[21], f"observations[{i}] is declared inline and is not present")


def _native_result(value: Any) -> bool:
    return _obj(value) and _hex(value.get("sha256")) and _int(value.get("exit-code"))


def _artifact_shape(item: Any) -> bool:
    evidence = _field(item, "evidence")
    return (
        _obj(item)
        and safe_path(item.get("path"))
        and _hex(item.get("sha256"))
        and item.get("consumed") in CONSUMED
        and _obj(evidence)
        and evidence.get("test") in CONSUMPTION_TESTS
        and _native_result(evidence.get("baseline"))
        and _native_result(evidence.get("swapped"))
    )


def _names_grounds(value: Any) -> bool:
    known = set(G.values())
    return isinstance(value, list) and len(value) > 0 and all(
        isinstance(v, str) and v in known for v in value
    )


def _artifacts(record: dict, f: Findings) -> None:
    artifacts = record.get("artifacts")
    if not isinstance(artifacts, list):
        f.add(G[46], "the record states no artifacts list")
        return
    members = {p for p, _ in _member_files(record)}
    manifest_path = _field(record.get("manifest"), "path")
    seen: set[str] = set()
    for i, item in enumerate(artifacts):
        if not _artifact_shape(item):
            f.add(G[46], f"artifacts[{i}] states no consumed state with its swap evidence")
            continue
        path = item["path"]
        if path in seen or path in members or path == manifest_path:
            f.add(G[46], f"artifacts[{i}] {path} is listed twice, or is a member or the manifest")
            continue
        seen.add(path)
        evidence = item["evidence"]
        before, after = evidence["baseline"], evidence["swapped"]
        changed = (before["sha256"], before["exit-code"]) != (after["sha256"], after["exit-code"])
        state = "consumed" if changed else "unconsumed"
        if item["consumed"] != state:
            f.add(G[47], f"{path} is declared {item['consumed']} and its swap says {state}")
            continue
        if state == "unconsumed" and not _names_grounds(evidence.get("refused-by")):
            f.add(G[48], f"{path} enters no verdict and the record does not say which ground refused its swap")


def _names_manifest(listed: Any, path: Any) -> bool:
    return (
        safe_path(listed)
        and isinstance(path, str)
        and (listed == path or path.endswith("/" + listed))
    )


def _signature_declared(anchor: dict) -> bool:
    sig = anchor.get("signature")
    return (
        _obj(sig)
        and safe_path(sig.get("path"))
        and safe_path(sig.get("key"))
        and _hex(sig.get("key-sha256"))
        and sig.get("scheme") in SIGNATURE_SCHEMES
    )


def _anchor(record: dict, f: Findings) -> None:
    anchor = record.get("anchor")
    reference = _field(anchor, "reference")
    verdicts = _field(anchor, "verdicts")
    manifest_path = _field(record.get("manifest"), "path")
    ok = (
        _obj(anchor)
        and anchor.get("kind") in ANCHOR_KINDS
        and _obj(reference)
        and _str(reference.get("uri"))
        and safe_path(reference.get("path"))
        and _hex(anchor.get("sha256"))
        and _names_manifest(anchor.get("manifest"), manifest_path)
        and _obj(verdicts)
        and all(verdicts.get(k) in ANCHOR_VERDICTS for k in ANCHOR_FAILURES)
    )
    if not ok:
        f.add(G[22], "the anchor does not carry its reference, digest and failure verdicts")
    elif anchor.get("kind") == "signed-digest-list" and not _signature_declared(anchor):
        f.add(G[22], "the anchor is a signed digest list and does not name its signature")


def _binds(line: str, digest: Any, manifest: Any) -> bool:
    fields = [x for x in line.split(" ") if x]
    return (
        not line.startswith("#")
        and len(fields) >= 2
        and fields[0] == digest
        and fields[1] == manifest
    )


def _anchor_on_disk(record: dict, root: str, f: Findings) -> None:
    anchor = record.get("anchor")
    path = _field(_field(anchor, "reference"), "path")
    if not safe_path(path):
        return
    body = _read(root, path)
    if body is None:
        f.add(G[23], f"availability-failure: the anchor {path} does not resolve")
        return
    want, manifest = anchor.get("sha256"), anchor.get("manifest")
    lines = body.decode("utf-8", "replace").split("\n")
    if not any(_binds(line, want, manifest) for line in lines):
        f.add(G[24], f"integrity-failure: {path} carries no line binding {want} to {manifest}")
        return
    manifest_path = _field(record.get("manifest"), "path")
    pinned = _read(root, manifest_path) if _str(manifest_path) else None
    declared = None
    if pinned is not None:
        try:
            declared = json.loads(pinned).get("corpusDigest")
        except (ValueError, AttributeError):
            declared = None
    if declared != want:
        f.add(G[24], f"integrity-failure: the anchored digest is not the digest the manifest declares")
    if anchor.get("kind") == "signed-digest-list" and _signature_declared(anchor):
        _signature_on_disk(anchor, path, body, root, f)


def _signature_on_disk(anchor: dict, path: str, body: bytes, root: str, f: Findings) -> None:
    sig = anchor["signature"]
    raw = _read(root, sig["path"])
    pem = _read(root, sig["key"])
    if raw is None:
        f.add(G[23], f"availability-failure: the signature {sig['path']} does not resolve")
    if pem is None:
        f.add(G[23], f"availability-failure: the key {sig['key']} does not resolve")
    if raw is None or pem is None:
        return
    if sha(pem) != sig["key-sha256"]:
        f.add(G[24], f"integrity-failure: the key {sig['key']} does not hash to its pin")
        return
    public = ed25519_public_key(pem)
    decoded = signature_bytes(raw)
    if public is None or decoded is None:
        f.add(G[24], f"integrity-failure: the key is not Ed25519 or the signature is not 64 bytes")
    elif not ed25519_verify(public, body, decoded):
        f.add(G[24], f"integrity-failure: the signature over {path} does not verify")


def _routine_on_disk(record: dict, root: str, f: Findings) -> None:
    anchor = record.get("anchor")
    routine_file = _field(anchor, "routine-file")
    if safe_path(routine_file) and _read(root, routine_file) is None:
        f.add(G[33], f"the routine names {routine_file}, which does not resolve")


def _offered_digests(record: dict) -> list[tuple[str, bool]]:
    anchor = record.get("anchor")
    checker = record.get("checker")
    revision = _field(checker, "revision")
    offered = [
        ("the member pins", record.get("pin-serialization") == BYTES),
        ("the corpus digest", _field(record.get("corpus-digest"), "serialization") == LISTING),
    ]
    if _obj(anchor):
        routine_file = anchor.get("routine-file")
        offered.append(
            (
                "the anchor digest",
                anchor.get("serialization") == ROUTINE
                and _str(anchor.get("routine"))
                and (routine_file is None or safe_path(routine_file)),
            )
        )
        sig = anchor.get("signature")
        if anchor.get("kind") == "signed-digest-list" and _obj(sig):
            offered.append(("the anchor key pin", sig.get("serialization") == BYTES))
    for i, item in enumerate(_list(record, "artifacts")):
        offered.append((f"artifacts[{i}]", _field(item, "serialization") == BYTES))
    if _field(revision, "kind") == "source-listing":
        offered.append(("the checker source listing", _field(revision, "serialization") == LISTING))
    for key in ("dependencies", "helpers"):
        for i, item in enumerate(_list(checker, key)):
            offered.append((f"{key}[{i}]", _field(item, "serialization") == BYTES))
    for item in _list(record, "observations"):
        reference = _field(item, "reference")
        if _field(item, "carry") == "referenced" and _obj(reference):
            offered.append((f"observation {item.get('id')}", reference.get("serialization") == BYTES))
    return offered


def _serializations(record: dict, f: Findings) -> None:
    for name, declared in _offered_digests(record):
        if not declared:
            f.add(G[33], f"{name}: the digest declares no input serialization")
    canonical = _field(record.get("canonicalization"), "encoding")
    if canonical not in ENCODINGS:
        f.add(G[32], f"the canonicalization {canonical!r} is not one this reader implements")


def _checker(record: dict, f: Findings) -> None:
    checker = record.get("checker")
    revision = _field(checker, "revision")
    kind = _field(revision, "kind")
    pinned = (kind == "git-commit" and _hex(revision.get("value"), (40, 64))) or (
        kind == "source-listing"
        and _strs(revision.get("paths"))
        and len(revision["paths"]) > 0
        and all(safe_path(p) for p in revision["paths"])
        and _hex(revision.get("sha256"))
    )
    commands = _field(checker, "commands")
    if not (pinned and _strs(commands) and commands):
        f.add(G[25], "the checker is not named by an immutable revision and the exact command")
    runtime = _field(checker, "runtime")
    dependencies = _field(checker, "dependencies")
    if not (
        _obj(runtime)
        and _str(runtime.get("name"))
        and _str(runtime.get("version"))
        and isinstance(dependencies, list)
        and all(
            _obj(d) and safe_path(d.get("path")) and _hex(d.get("sha256")) for d in dependencies
        )
    ):
        f.add(G[26], "the checker's runtime and dependencies are not named")
    helpers = _field(checker, "helpers")
    if not isinstance(helpers, list) or not all(
        _obj(h) and _str(h.get("uri")) and _hex(h.get("sha256")) for h in helpers
    ):
        f.add(G[27], "a helper acquired at run time is not named by URI and content digest")
    readers = [checker] + [r for r in _list(record, "non-author-runs")]
    for i, reader in enumerate(readers):
        relationship = _field(reader, "relationship")
        if relationship not in RELATIONSHIPS:
            f.add(G[29], "a reader states no relationship to the reference implementation")
            continue
        shared = _field(reader, "shared-verification-code")
        if not _strs(shared):
            f.add(G[30], "a reader identifies no shared verification code, not even none")
        elif relationship == "written-from-specification" and shared:
            f.add(G[30], "a reader written from the specification shares verification code")
        elif relationship == "same-implementation" and not shared:
            f.add(G[30], "a reader is the same implementation and names no shared code")
    readers_field = record.get("specification-readers")
    if not isinstance(readers_field, list) or not all(
        _obj(r) and _str(r.get("reader")) for r in readers_field
    ):
        f.add(G[31], "the record does not say which readers written from the specification ran")


def _checker_on_disk(record: dict, root: str, f: Findings) -> None:
    checker = record.get("checker")
    revision = _field(checker, "revision")
    if _field(revision, "kind") == "source-listing" and _strs(revision.get("paths")):
        if source_listing(root, revision["paths"]) != revision.get("sha256"):
            f.add(G[25], "the checker source does not recompute to its pin")
    for dep in _list(checker, "dependencies"):
        if _obj(dep) and safe_path(dep.get("path")):
            body = _read(root, dep["path"])
            if body is None or sha(body) != dep.get("sha256"):
                f.add(G[26], f"the dependency pin {dep['path']} does not match")
    for helper in _list(checker, "helpers"):
        if not _obj(helper):
            continue
        body = _read(root, helper["path"]) if safe_path(helper.get("path")) else None
        if body is None:
            f.add(G[28], f"the helper {helper.get('uri')} does not resolve")
        elif sha(body) != helper.get("sha256"):
            f.add(G[28], f"the helper {helper.get('uri')} resolves to other bytes")


def _replay(record: dict, f: Findings) -> None:
    identity = record.get("byte-identity")
    stability = record.get("replay-stability")
    state = _field(stability, "state")
    runs = _field(stability, "runs")
    files = len(_member_files(record))
    well_formed = (
        _obj(identity)
        and _int(identity.get("pins"))
        and identity["pins"] == files
        and _obj(stability)
        and state in REPLAY_STATES
        and isinstance(runs, list)
        and all(_obj(r) and _str(r.get("process")) and _hex(r.get("sha256")) for r in runs)
        and (state == "not-measured" or len(runs) >= 2)
    )
    if not well_formed:
        f.add(G[34], "byte identity and replay stability are not recorded as separate claims")
        return
    if not runs:
        return
    ordering = _field(stability, "ordering")
    if ordering not in ORDERINGS or (ordering == "hash-order" and not _str(stability.get("seed"))):
        f.add(G[35], "a digested stream declares no ordering, or hash order without its seed")
    digests = {r["sha256"] for r in runs}
    if len(digests) > 1 and state == "stable":
        f.add(G[36], "the runs produced different outputs and the record states stable")
    if len(digests) > 1 and state == "varies" and not _str(stability.get("cause")):
        f.add(G[37], "the output varies across processes and no cause is declared")


def _control_result(value: Any) -> bool:
    return _obj(value) and value.get("state") in STATES and _strs(value.get("grounds"))


def _fault_synthesis(record: dict, f: Findings) -> None:
    if record.get("exposure") not in EXPOSURE:
        f.add(G[38], "the record does not state whether the expected answers were visible")
    faults = record.get("faults")
    returned = {c["check"] for c in _checks(record)}
    if not isinstance(faults, list):
        f.add(G[39], "the record keeps no separate fault results")
        faults = []
    for i, fault in enumerate(faults):
        fid = _field(fault, "id")
        if not _str(fid) or not _str(_field(fault, "injected")):
            f.add(G[39], f"faults[{i}] names no fault")
        elif fid in returned:
            f.add(G[39], f"fault {fid} is counted among the reproduction checks")
        if _field(_field(fault, "result"), "state") not in STATES:
            f.add(G[40], f"faults[{i}] carries no result of its own")
    controls = record.get("relaxed-controls")
    if not isinstance(controls, list):
        f.add(G[41], "the record declares no relaxed-controls list")
        return
    for i, control in enumerate(controls):
        baseline, relaxed = _field(control, "baseline"), _field(control, "relaxed")
        if not (
            _str(_field(control, "relaxed-check"))
            and _control_result(relaxed)
            and _control_result(baseline)
        ):
            f.add(G[41], f"relaxed-controls[{i}] is not paired with its baseline")
            continue
        unchanged = (
            baseline["state"] == relaxed["state"]
            and sorted(baseline["grounds"]) == sorted(relaxed["grounds"])
        )
        native_claim = control.get("native-claim")
        if native_claim not in NATIVE_CLAIMS or (native_claim == "unchanged") != unchanged:
            f.add(G[42], f"relaxed-controls[{i}] claims {native_claim!r} and the native result is "
                         f"{'unchanged' if unchanged else 'changed'}")
        isolates = relaxed["state"] == "pass" and not relaxed["grounds"]
        isolation_claim = control.get("isolation-claim")
        if isolation_claim not in ISOLATION_CLAIMS or (isolation_claim == "isolates") != isolates:
            f.add(G[43], f"relaxed-controls[{i}] claims {isolation_claim!r} and the isolation "
                         f"is {isolates}")


def _scope(record: dict, f: Findings) -> None:
    scope = record.get("scope")
    establishes = _field(scope, "establishes")
    leaves = _field(scope, "leaves-open")
    if not (_strs(establishes) and establishes and _strs(leaves) and leaves):
        f.add(G[44], "the record does not state what the suite establishes and leaves open")
        establishes = establishes if _strs(establishes) else []
    disclaimed = _field(scope, "does-not-claim")
    disclaimed = disclaimed if _strs(disclaimed) else []
    for limit in SCOPE_LIMITS:
        if limit not in disclaimed or limit in establishes:
            f.add(G[45], f"the record does not keep the limit {limit}")


def evaluate(record: Any, root: str | None = None) -> dict[str, list[str]]:
    f = Findings()
    if not _obj(record) or record.get("format") != FORMAT:
        for ground in G.values():
            f.add(ground, f"the document does not declare format '{FORMAT}'")
        return f.found
    _pins(record, f)
    _manifest(record, f)
    locations = _boundary(record, f)
    declared = _selection(record, f)
    _population(record, declared, f)
    if _carried_result(record, f):
        _recount(record, f)
    _refusals(record, f)
    _native(record, f)
    _observations(record, f)
    _artifacts(record, f)
    _anchor(record, f)
    _checker(record, f)
    _serializations(record, f)
    _replay(record, f)
    _fault_synthesis(record, f)
    _scope(record, f)
    if root is not None:
        _pins_on_disk(record, root, f)
        if locations is not None:
            _boundary_on_disk(record, locations, root, f)
        _native_on_disk(record, root, f)
        _anchor_on_disk(record, root, f)
        _routine_on_disk(record, root, f)
        _checker_on_disk(record, root, f)
    return f.found


def rejections(record: Any, root: str | None = None) -> list[str]:
    return sorted(evaluate(record, root))


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("member")
    ap.add_argument("--root", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv[1:])
    try:
        with open(args.member, "rb") as h:
            doc = json.loads(h.read())
    except (OSError, ValueError):
        print(json.dumps({"verdict": "could-not-answer", "rejects": []}))
        return 2
    record = doc.get("record") if isinstance(doc, dict) else None
    grounds = rejections(record, args.root)
    verdict = "reject" if grounds else "accept"
    if args.json:
        print(json.dumps({"verdict": verdict, "rejects": grounds, "grounds": evaluate(record, args.root)}))
    else:
        print(verdict, grounds)
    return 1 if grounds else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
