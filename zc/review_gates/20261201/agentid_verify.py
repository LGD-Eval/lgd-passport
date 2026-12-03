#!/usr/bin/env python3
"""Independent verifier for suite agent-identity-statement/v1.

Was the key a past decision used in force, under a status the issuer had signed by then?
Own code: strict JSON, DSSE PAE, canonical base64, Ed25519 via aigen_verify; the history
is rebuilt into one chain and read at the decision's instant.
Contract: <verifier> <case-dir> --json  (also accepts "<suite> <case-dir> --json");
exit 0 accept, 1 reject.
"""
import base64, binascii, hashlib, json, re, sys
from datetime import datetime, timezone

from aigen_verify import ed25519_verify

ST = "https://in-toto.io/Statement/v1"
PT = "https://w3id.org/agent-evidence/predicate/v1/agent-identity-statement"
PAY = "application/vnd.in-toto+json"
STATUSES = ("active", "suspended", "revoked")
TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
HEX = re.compile(r"[0-9a-f]{64}")
MAXV = 2 ** 53 - 1
CHECKS = ("history_malformed", "statement_signature", "statement_malformed", "statement_type_wrong",
          "predicate_type_wrong", "subject_malformed", "predicate_malformed", "active_without_keys",
          "effective_after_issued", "agent_mismatch", "history_no_genesis", "history_forked",
          "history_previous_missing", "version_not_incremented", "version_gap",
          "history_time_reversed", "revoked_is_final", "history_head_mismatch", "decision_malformed",
          "key_unknown", "decision_signature", "decision_before_history", "agent_suspended",
          "agent_revoked", "key_not_in_force")


class Bad(ValueError):
    pass


def req(c, what="shape"):
    if not c:
        raise Bad(what)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pairs(p):
    out = {}
    for k, v in p:
        if k in out:
            raise Bad("dup")
        out[k] = v
    return out


def strict(data):
    req(data is not None, "absent")
    try:
        return json.loads(data.decode() if isinstance(data, bytes) else data,
                          object_pairs_hook=pairs,
                          parse_constant=lambda c: (_ for _ in ()).throw(Bad("nan")))
    except (UnicodeDecodeError, ValueError) as e:
        raise Bad(str(e)) from e


def members(v, required, optional=frozenset()):
    req(isinstance(v, dict), "object")
    present = set(v)
    req(set(required) <= present <= set(required) | set(optional), "members")


def ptime(t):
    req(isinstance(t, str) and TIME.fullmatch(t) is not None, "time")
    try:
        return datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as e:
        raise Bad("time") from e


def txt(v):
    req(isinstance(v, str) and v != "", "text")
    return v


def https(v):
    t = txt(v)
    req(t.startswith("https://") and len(t) > 8 and t.isascii() and not any(c in t for c in " #"), "url")
    return t


def principal(v):
    members(v, {"issuer", "subject"})
    return {"issuer": https(v["issuer"]), "subject": txt(v["subject"])}


def b64(v):
    req(isinstance(v, str), "b64")
    try:
        raw = base64.b64decode(v, validate=True)
        if base64.b64encode(raw).decode("ascii") != v:
            raise binascii.Error("noncanon")
        return raw
    except (binascii.Error, ValueError) as e:
        raise Bad("b64") from e


class Env:
    __slots__ = ("pt", "payload", "sigs")

    def __init__(self, pt, payload, sigs):
        self.pt, self.payload, self.sigs = pt, payload, sigs

    @property
    def digest(self):
        return sha(self.payload)


def envelope(v):
    members(v, {"payloadType", "payload", "signatures"})
    req(isinstance(v["payloadType"], str), "pt")
    sigs = v["signatures"]
    req(isinstance(sigs, list) and sigs != [], "sigs")
    out = []
    for it in sigs:
        members(it, {"sig"}, frozenset({"keyid"}))
        if "keyid" in it:
            req(isinstance(it["keyid"], str), "keyid")
        out.append(b64(it["sig"]))
    return Env(str(v["payloadType"]), b64(v["payload"]), tuple(out))


def history(raw):
    v = strict(raw)
    req(isinstance(v, list) and v != [], "list")
    out = {}
    for it in v:
        env = envelope(it)
        req(env.pt == PAY, "pt")
        out.setdefault(env.digest, env)
    return list(out.values())


def pub(h):
    req(isinstance(h, str) and HEX.fullmatch(h) is not None, "key")
    return bytes.fromhex(h)


def kid(raw):
    return sha(raw)


def pae(pt, body):
    t = pt.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def signed_by(keys, env):
    msg = pae(env.pt, env.payload)
    for k in keys:
        if any(ed25519_verify(k, msg, s) for s in env.sigs):
            return k
    return None


def keyset(v):
    req(isinstance(v, list), "keys")
    hexes = []
    for it in v:
        members(it, {"type", "publicKey"})
        req(it["type"] == "Ed25519", "type")
        pub(it["publicKey"])
        hexes.append(it["publicKey"])
    req(hexes == sorted(set(hexes)), "sorted")
    return frozenset(hexes)


def pred_fields(p):
    members(p, {"agent", "version", "issuedAt", "effectiveAt", "status", "keys"},
            frozenset({"previous", "reason"}))
    ver = p["version"]
    req(type(ver) is int and 1 <= ver <= MAXV, "version")
    req(("previous" in p) == (ver > 1), "previous")
    prev = None
    if "previous" in p:
        members(p["previous"], {"sha256"})
        prev = p["previous"]["sha256"]
        req(isinstance(prev, str) and HEX.fullmatch(prev) is not None, "prev")
    req(p["status"] in STATUSES, "status")
    if "reason" in p:
        txt(p["reason"])
    return {"agent": principal(p["agent"]), "version": ver, "previous": prev,
            "issued": ptime(p["issuedAt"]), "effective": ptime(p["effectiveAt"]),
            "status": p["status"], "keys": keyset(p["keys"])}


def statement_failure(payload):
    try:
        st = strict(payload)
        members(st, {"_type", "subject", "predicateType", "predicate"})
    except Bad:
        return "statement_malformed", {}
    if st["_type"] != ST:
        return "statement_type_wrong", {}
    if st["predicateType"] != PT:
        return "predicate_type_wrong", {}
    try:
        sub = st["subject"]
        req(isinstance(sub, list) and len(sub) == 1, "one")
        members(sub[0], {"name", "digest"})
        txt(sub[0]["name"])
        members(sub[0]["digest"], {"sha256"})
        req(isinstance(sub[0]["digest"]["sha256"], str)
            and HEX.fullmatch(sub[0]["digest"]["sha256"]) is not None, "digest")
    except Bad:
        return "subject_malformed", {}
    try:
        return None, pred_fields(st["predicate"])
    except Bad:
        return "predicate_malformed", {}


class V:
    __slots__ = ("digest", "version", "previous", "issued", "effective", "status", "keys", "agent")

    def __init__(self, d, f):
        self.digest = d
        self.version = f["version"]
        self.previous = f["previous"]
        self.issued = f["issued"]
        self.effective = f["effective"]
        self.status = f["status"]
        self.keys = f["keys"]
        self.agent = f["agent"]


def children(vs):
    out = {}
    for v in vs:
        out.setdefault(v.previous, []).append(v)
    return out


def links(vs):
    by = {v.digest: v for v in vs}
    out = []
    for v in vs:
        par = by.get(v.previous) if v.previous is not None else None
        if par is not None:
            out.append((v, par))
    return out


def chain_failure(vs, head):
    if not any(v.version == 1 for v in vs):
        return "history_no_genesis"
    if any(len(g) > 1 for g in children(vs).values()):
        return "history_forked"
    supplied = {v.digest for v in vs}
    if any(v.previous is not None and v.previous not in supplied for v in vs):
        return "history_previous_missing"
    for v, p in links(vs):
        if v.version <= p.version:
            return "version_not_incremented"
        if v.version > p.version + 1:
            return "version_gap"
    if any(v.effective < p.effective or v.issued < p.issued for v, p in links(vs)):
        return "history_time_reversed"
    if any(p.status == "revoked" for _, p in links(vs)):
        return "revoked_is_final"
    tips = [v.digest for v in vs if v.digest not in children(vs)]
    if tips != [head]:
        return "history_head_mismatch"
    return None


def in_force(vs, at):
    standing = [v for v in vs if v.effective <= at]
    return max(standing, key=lambda v: v.version) if standing else None


def read(d, name):
    import os
    p = os.path.join(d, name)
    return open(p, "rb").read() if os.path.isfile(p) else None


def decide(d):
    ctx = strict(read(d, "context.json"))
    members(ctx, {"issuerKeys", "agent", "head"})
    ik = ctx["issuerKeys"]
    req(isinstance(ik, list) and ik != [], "issuerKeys")
    h = ctx["head"]
    members(h, {"sha256"})
    req(isinstance(h["sha256"], str) and HEX.fullmatch(h["sha256"]) is not None, "head")
    issuer_keys = [pub(k) for k in ik]
    agent = principal(ctx["agent"])
    head = h["sha256"]

    envs = history(read(d, "history.json"))
    if any(signed_by(issuer_keys, e) is None for e in envs):
        return "reject", "statement_signature"
    parsed, shape = [], None
    for e in envs:
        failure, fields = statement_failure(e.payload)
        if failure:
            if shape is None or CHECKS.index(failure) < CHECKS.index(shape):
                shape = failure
            continue
        parsed.append(V(e.digest, fields))
    if shape:
        return "reject", shape
    if any(v.status == "active" and not v.keys for v in parsed):
        return "reject", "active_without_keys"
    if any(v.effective > v.issued for v in parsed):
        return "reject", "effective_after_issued"
    if any(v.agent != agent for v in parsed):
        return "reject", "agent_mismatch"
    cf = chain_failure(parsed, head)
    if cf:
        return "reject", cf
    try:
        dec = strict(read(d, "decision.json"))
        members(dec, {"at", "envelope"})
        env = envelope(dec["envelope"])
        sigs = dec["envelope"]["signatures"]
        req(len(sigs) == 1 and "keyid" in sigs[0], "one sig")
        keyid = sigs[0]["keyid"]
        req(HEX.fullmatch(keyid) is not None, "keyid")
        at = ptime(dec["at"])
    except (Bad, KeyError, TypeError):
        return "reject", "decision_malformed"
    known = {kid(pub(k)): pub(k) for v in parsed for k in v.keys}
    if keyid not in known:
        return "reject", "key_unknown"
    if signed_by([known[keyid]], env) is None:
        return "reject", "decision_signature"
    cur = in_force(parsed, at)
    if cur is None:
        return "reject", "decision_before_history"
    if cur.status == "suspended":
        return "reject", "agent_suspended"
    if cur.status == "revoked":
        return "reject", "agent_revoked"
    if keyid not in {kid(pub(k)) for k in cur.keys}:
        return "reject", "key_not_in_force"
    return "accept", "key_in_force"


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"decision": "reject", "reason": "history_malformed"}))
        return 1
    if len(args) >= 2 and "/" in args[0] and not args[0].endswith(".json"):
        d = args[1]
    else:
        d = args[0]
    try:
        dec, reason = decide(d)
    except (Bad, KeyError, TypeError, ValueError, IndexError):
        dec, reason = "reject", "history_malformed"
    print(json.dumps({"decision": dec, "reason": reason}, separators=(",", ":")))
    return 0 if dec == "accept" else 1


if __name__ == "__main__":
    sys.exit(main())
