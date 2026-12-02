#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""converted-argument-binding/v1 — independent verifier (stdlib only, no import).

A tool call is approved on one representation of its arguments and run on another.
The approver sees the converted arguments; what runs is rebuilt from the approved JSON
and must serialize back to exactly it. Comparison is under RFC 8785 (JCS).

Nine checks in fixed order; the first that fails is named.

    python3 convertedargs_verify.py <case-dir>/record.json --json   -> allow/deny
"""
import hashlib
import json
import math
import sys
from decimal import Decimal

CONTRACT_ID = ("https://probityai.github.io/agent-evidence-observer/contract/"
               "converted-argument-binding/v1")
SAFE_INT = 1 << 53
CONTROL = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r"}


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


def jvalue(v):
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
        return "[" + ",".join(jvalue(i) for i in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(jstring(k) + ":" + jvalue(v[k]) for k in keys) + "}"
    raise Refusal("not a JSON value")


def _no_dup(pairs):
    out = {}
    for k, item in pairs:
        if k in out:
            raise Refusal("duplicate member")
        out[k] = item
    return out


def safe(v):
    if isinstance(v, bool):
        return True
    if isinstance(v, int):
        return abs(v) < SAFE_INT
    if isinstance(v, list):
        return all(safe(i) for i in v)
    if isinstance(v, dict):
        return all(safe(i) for i in v.values())
    return True


def parse_ijson(data):
    try:
        v = json.loads(data.decode("utf-8"), object_pairs_hook=_no_dup)
        jvalue(v)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise Refusal(str(exc))
    if not safe(v):
        raise Refusal("integer outside I-JSON range")
    return v


def canon(data):
    if data is None:
        return None
    try:
        return jvalue(parse_ijson(data)).encode("utf-8")
    except Refusal:
        return None


def sha(data):
    return hashlib.sha256(data).hexdigest()


def type_holds(kind, v):
    if kind == "boolean":
        return isinstance(v, bool)
    if kind == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if kind == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    if kind == "string":
        return isinstance(v, str)
    return kind == "object" and isinstance(v, dict)


def enum_holds(declared, v):
    if "enum" not in declared:
        return True
    try:
        target = jvalue(v)
        return target in {jvalue(i) for i in declared["enum"]}
    except Refusal:
        return False


def verify(record_path):
    import os
    rec = json.loads(open(record_path, "rb").read().decode("utf-8"))
    d = os.path.dirname(record_path)
    files = {}
    for name in ("raw.json", "shown.json", "rebuilt.json", "executed.json", "modified.json"):
        p = os.path.join(d, name)
        files[name] = open(p, "rb").read() if os.path.isfile(p) else None
    modifying = rec.get("approval", {}).get("decision") == "modify"
    approved = canon(files["modified.json" if modifying else "shown.json"])

    def contract_missing():
        return "contractId" not in rec

    def contract_unknown():
        return rec.get("contractId", CONTRACT_ID) != CONTRACT_ID

    def not_bound():
        return rec["approval"]["shownSha256"] != sha(files["shown.json"] or b"")

    def unstorable():
        try:
            parse_ijson(files["shown.json"] or b"")
        except Refusal:
            return True
        return False

    def invalid_call():
        params = rec["parameters"]
        try:
            args = parse_ijson(files["raw.json"]) if files["raw.json"] is not None else None
        except Refusal:
            return True
        if not isinstance(args, dict):
            return True
        return any(name not in params or not type_holds(params[name]["type"], v)
                   or not enum_holds(params[name], v) for name, v in args.items())

    def not_full_call():
        if not modifying:
            return False
        params = rec["parameters"]
        try:
            modified = parse_ijson(files["modified.json"] or b"")
        except Refusal:
            return True
        if not isinstance(modified, dict):
            return True
        defaulted = {n for n, decl in params.items() if "default" in decl}
        return not defaulted <= set(modified) or not set(modified) <= set(params)

    def rebuild_differs():
        return approved is None or canon(files["rebuilt.json"]) != approved

    def mutated():
        return (not modifying
                and rec["callCopyBeforeSha256"] != rec["callCopyAfterSha256"])

    def not_executed():
        return approved is None or canon(files["executed.json"]) != approved

    checks = [("contract_id_missing", contract_missing),
              ("contract_id_unknown", contract_unknown),
              ("approval_not_bound_to_shown", not_bound),
              ("shown_not_storable", unstorable),
              ("invalid_call_approved", invalid_call),
              ("modify_not_full_call", not_full_call),
              ("rebuild_not_identical", rebuild_differs),
              ("call_mutated_after_approval", mutated),
              ("shown_not_executed", not_executed)]
    for code, fires in checks:
        try:
            if fires():
                return "deny", code
        except (KeyError, TypeError, ValueError):
            return "deny", code
    return "allow", "bound"


def main(argv):
    if len(argv) < 2:
        return 1
    decision, reason = verify(argv[1])
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
