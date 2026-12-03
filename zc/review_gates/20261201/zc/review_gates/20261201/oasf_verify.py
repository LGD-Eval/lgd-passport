#!/usr/bin/env python3
"""Independent verifier for suite oasf-record/v1.

Is the record's identity digest computed over RFC 8785 bytes, and is the signer the
one the consumer's policy names, exactly? Own code; strict JSON and a local JCS.
Contract: <verifier> <case>/case.json --json -> {"decision","reason"}; exit 0 allow, 1 deny.
"""
import hashlib, json, re, sys
from datetime import datetime


CID = "https://probityai.github.io/agent-evidence-vectors/contract/oasf-record/v1"
ALLOW, DENY = "allow", "deny"
PASS = "conformant"
LIMIT = 2 ** 53 - 1
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})")


class NotJSON(ValueError):
    pass


def no_dups(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise NotJSON("duplicate")
        out[k] = v
    return out


def no_const(name):
    raise NotJSON("nonfinite")


def parse(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise NotJSON("utf8") from e
    try:
        return json.loads(text, object_pairs_hook=no_dups, parse_constant=no_const)
    except json.JSONDecodeError as e:
        raise NotJSON(str(e)) from e


def _str(x):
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


def _num(x):
    if isinstance(x, int):
        return str(x)
    if x != x or x in (float("inf"), float("-inf")):
        raise NotJSON("nonfinite")
    if x == 0:
        return "0"
    r = repr(x)
    if r.endswith(".0"):
        r = r[:-2]
    r = r.replace("e+", "e+").replace("E", "e")
    return r


def _key(k):
    return k.encode("utf-16-be")


def _dump(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return _num(v)
    if isinstance(v, str):
        return _str(v)
    if isinstance(v, list):
        return "[" + ",".join(_dump(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(_str(k) + ":" + _dump(v[k])
                              for k in sorted(v, key=_key)) + "}"
    raise NotJSON("type")


def canonical(v):
    return _dump(v).encode("utf-8")


def digest(v):
    return "sha256:" + hashlib.sha256(canonical(v)).hexdigest()


def ints(v):
    if isinstance(v, bool):
        return []
    if isinstance(v, int):
        return [v]
    if isinstance(v, list):
        return [n for x in v for n in ints(x)]
    if isinstance(v, dict):
        return [n for x in v.values() for n in ints(x)]
    return []


def not_exact(rec):
    return any(abs(n) > LIMIT for n in ints(rec))


def txt(v):
    return isinstance(v, str) and bool(v)


def skill(v):
    if not isinstance(v, dict):
        return False
    return txt(v.get("name")) or (isinstance(v.get("id"), int) and not isinstance(v.get("id"), bool))


def oasf_missing(rec):
    if not isinstance(rec, dict):
        return True
    if not all(txt(rec.get(k)) for k in ("name", "version", "schema_version", "description")):
        return True
    a = rec.get("authors")
    if not (isinstance(a, list) and a and all(txt(x) for x in a)):
        return True
    created = rec.get("created_at")
    if not (isinstance(created, str) and RFC3339.fullmatch(created)):
        return True
    try:
        datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return True
    sk = rec.get("skills")
    return not (isinstance(sk, list) and sk and all(skill(x) for x in sk))


def ident(v):
    return isinstance(v, dict) and txt(v.get("subject")) and txt(v.get("issuer"))


def case_malformed(c):
    d = c.get("recordDigest")
    if not (isinstance(d, str) and DIGEST.fullmatch(d)):
        return True
    return not (ident(c.get("signer")) and ident(c.get("policy")))


def signer_differs(c):
    return c["signer"]["subject"] != c["policy"]["subject"] or c["signer"]["issuer"] != c["policy"]["issuer"]


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"decision": DENY, "reason": "contract_id_missing"}))
        return 1
    p = args[0]
    import os
    d = p if os.path.isdir(p) else os.path.dirname(os.path.abspath(p))
    try:
        case = json.load(open(p if p.endswith(".json") else os.path.join(d, "case.json")))
    except (ValueError, UnicodeDecodeError):
        print(json.dumps({"decision": DENY, "reason": "malformed_case"}))
        return 1
    rec_bytes = open(os.path.join(d, "record.json"), "rb").read()
    checks = [
        ("contract_id_missing", lambda: "contractId" not in case),
        ("contract_id_unknown", lambda: case.get("contractId", CID) != CID),
        ("malformed_case", lambda: case_malformed(case)),
        ("record_not_json", lambda: False),
        ("number_not_exact", lambda: False),
        ("oasf_required_field", lambda: False),
        ("digest_mismatch", lambda: False),
        ("signer_not_policy", lambda: signer_differs(case)),
    ]
    try:
        rec = parse(rec_bytes)
    except NotJSON:
        print(json.dumps({"decision": DENY, "reason": "record_not_json"}))
        return 1
    for name, f in checks:
        if name in ("record_not_json",):
            continue
        try:
            if name == "number_not_exact":
                bad = not_exact(rec)
            elif name == "oasf_required_field":
                bad = oasf_missing(rec)
            elif name == "digest_mismatch":
                bad = digest(rec) != case["recordDigest"]
            else:
                bad = f()
        except (KeyError, TypeError, ValueError, AttributeError):
            bad = True
        if bad:
            print(json.dumps({"decision": DENY, "reason": name}, separators=(",", ":")))
            return 1
    print(json.dumps({"decision": ALLOW, "reason": PASS}, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
