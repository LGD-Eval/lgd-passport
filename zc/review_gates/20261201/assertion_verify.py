#!/usr/bin/env python3
"""Independent verifier for suite assertion-grade/v1.

What grade does a bundle prove for each assertion, per route, from what the relying party
pins? Own code: RFC 8785 bytes, RFC 9162 tree and consistency proofs, a 256-deep sparse
Merkle map, C2SP notes, Ed25519 via aigen_verify. Grade is the lowest cap; a claim above
what was derived is refused.
Contract: <verifier> <case>/case.json --json -> {"assertions":[…],"decision","reason"};
exit 0 accepted, 1 rejected.
"""
import base64, binascii, decimal, hashlib, json, sys

from aigen_verify import ed25519_verify

GRADES = ("none", "S", "W", "W+", "I")
RANK = {g: i for i, g in enumerate(GRADES)}
PARTIES = frozenset({"tenant", "us", "counterparty"})
STAGES = ("accept", "execute", "settle", "final")
RF = ("target_id", "key_id", "request_commitment", "actor_stamp_digest", "permit_id",
      "stage", "outcome", "signed_at")
MAP_KEY_DOMAIN = b"agent-evidence-receipt-map/v1 key"
MAP_COMMIT = "agent-evidence-receipt-map-commitment/v1"
DASH = "\u2014 "
E1, E4 = 0x01, 0x04
TD = "tenant-declared counterparty"
UB = "unbound counterparty key"
STAGING = "staging-grade"
MUTUAL = "mutually signed"
CUSTW = "customer-held witness in quorum"
SELF = "counterparty self-attests"


class Bad(ValueError):
    pass


# --- RFC 8785 ---
def _jstr(x):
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


def _jnum(x):
    if isinstance(x, int):
        return str(x)
    if x != x or x in (float("inf"), float("-inf")):
        raise Bad("nonfinite")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    t = decimal.Decimal(repr(abs(x))).as_tuple()
    s = "".join(str(d) for d in t.digits)
    n = len(s) + t.exponent
    s = s.rstrip("0")
    k = len(s)
    if k <= n <= 21:
        out = s + "0" * (n - k)
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + s
    else:
        e = n - 1
        out = (s if k == 1 else s[0] + "." + s[1:]) + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


def _jdump(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return _jnum(v)
    if isinstance(v, str):
        return _jstr(v)
    if isinstance(v, list):
        return "[" + ",".join(_jdump(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(_jstr(k) + ":" + _jdump(v[k])
                              for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise Bad("type")


def jcs(v):
    return _jdump(v).encode("utf-8")


def sha(b):
    return hashlib.sha256(b).digest()


def kid(pub):
    return sha(pub).hex()


def key(t):
    try:
        raw = bytes.fromhex(str(t))
    except ValueError as e:
        raise Bad("key") from e
    if len(raw) != 32 or raw.hex() != t:
        raise Bad("key")
    return raw


def b64(t):
    try:
        raw = base64.b64decode(t, validate=True)
    except (TypeError, binascii.Error, ValueError) as e:
        raise Bad("b64") from e
    if base64.b64encode(raw).decode("ascii") != t:
        raise Bad("b64")
    return raw


def hashes(items):
    if not isinstance(items, list):
        raise Bad("proof")
    out = [b64(i) for i in items]
    if any(len(h) != 32 for h in out):
        raise Bad("hash size")
    return out


def nonneg(v):
    if type(v) is not int or v < 0:
        raise Bad("int")
    return v


def pins(trust, name):
    v = trust.get(name)
    return v if isinstance(v, dict) else {}


def sigok(pub, msg, sig):
    return len(sig) == 64 and bool(ed25519_verify(pub, msg, sig))


def signed_json(pub, body, sig):
    try:
        return isinstance(body, dict) and sigok(pub, jcs(body), b64(sig))
    except Bad:
        return False


# --- RFC 9162 ---
def leaf_hash(d):
    return sha(b"\x00" + d)


def node_hash(l, r):
    return sha(b"\x01" + l + r)


def shift(fn, sn):
    while fn and not fn & 1:
        fn, sn = fn >> 1, sn >> 1
    return fn, sn


def verify_inclusion(index, size, leaf, proof, root):
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            fn, sn = shift(fn, sn)
        else:
            r = node_hash(r, p)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and r == root


def fold(m, n, proof):
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            fn, sn = shift(fn, sn)
        else:
            sr = node_hash(sr, c)
        fn, sn = fn >> 1, sn >> 1
    return (fr, sr) if sn == 0 else None


def verify_consistency(m, n, first, second, proof):
    if m == 0 or m > n:
        return False
    if m == n:
        return not proof and first == second
    if m & (m - 1) == 0:
        proof = [first, *proof]
    roots = fold(m, n, proof) if proof else None
    return roots == (first, second)


# --- sparse map ---
def u16(d):
    if len(d) > 0xFFFF:
        raise Bad("key field")
    return len(d).to_bytes(2, "big") + d


def map_key(issuer, permit, stage):
    return sha(MAP_KEY_DOMAIN + issuer + u16(permit.encode()) + u16(stage.encode()))


def map_entry(k, index, leaf):
    return sha(b"\x00" + k + index.to_bytes(8, "big") + leaf)


def terminal(t):
    try:
        tk, tl = bytes.fromhex(t["key"]), bytes.fromhex(t["leafHash"])
        ti = nonneg(t["index"])
    except (KeyError, TypeError, ValueError):
        return None
    if len(tk) != 32 or len(tl) != 32 or ti >= 2 ** 64:
        return None
    return tk, ti, tl


def map_holds(proof, root):
    try:
        k = bytes.fromhex(proof["key"])
        sibs = [bytes(32) if s is None else b64(s) for s in proof["siblings"]]
        entry = terminal(proof["terminal"])
    except (KeyError, TypeError, ValueError):
        return None
    if entry is None or len(k) != 32 or len(sibs) > 256 or entry[0] != k:
        return None
    kk, depth = int.from_bytes(k, "big"), len(sibs)
    h = map_entry(*entry)
    for d in range(depth - 1, -1, -1):
        h = node_hash(sibs[d], h) if (kk >> (255 - d)) & 1 else node_hash(h, sibs[d])
    return entry if h == root else None


# --- notes ---
def note_key_hash(name, st, pub):
    return sha(name.encode() + b"\n" + bytes([st]) + pub)[:4]


def parse_note(text):
    if not isinstance(text, str) or not text.endswith("\n") or "\n\n" not in text:
        raise Bad("note")
    split = text.rindex("\n\n")
    body, lines = text[:split + 1], text[split + 2:].split("\n")[:-1]
    sigs = []
    for line in lines:
        if not line.startswith(DASH) or line.count(" ") != 2:
            raise Bad("sig line")
        _, name, blob = line.split(" ")
        sigs.append((name, b64(blob)))
    return body.encode(), sigs


def parse_cp(body):
    lines = body.decode().split("\n")
    if len(lines) != 4 or lines[3] != "":
        raise Bad("checkpoint")
    if not lines[1].isdigit() or str(int(lines[1])) != lines[1]:
        raise Bad("size")
    return lines[0], int(lines[1]), b64(lines[2])


def log_signed(origin, body, sigs, k):
    want = note_key_hash(origin, E1, k)
    return any(n == origin and len(b) == 68 and b[:4] == want and sigok(k, body, b[4:])
               for n, b in sigs)


class CP:
    def __init__(self, text, trust, skip):
        body, sigs = parse_note(text)
        self.origin, self.size, self.root = parse_cp(body)
        self.problems = []
        self.cosigs = {}
        log = pins(trust, "logs").get(self.origin)
        self.log_ok = log is not None and log_signed(self.origin, body, sigs, key(log["key"]))
        wit = pins(trust, "witnesses")
        for name, blob in sigs:
            p = wit.get(name)
            if p is None or name == self.origin or len(blob) != 76:
                continue
            wk = key(p["key"])
            ts = int.from_bytes(blob[4:12], "big")
            msg = f"cosignature/v1\ntime {ts}\n".encode() + body
            if blob[:4] != note_key_hash(name, E4, wk):
                self.problems.append("witness_key_mismatch")
                continue
            if not sigok(wk, msg, blob[12:]):
                self.problems.append("witness_cosignature_invalid")
                continue
            if not (nonneg(p["valid_from"]) <= ts <= nonneg(p["valid_to"])):
                self.problems.append("witness_key_expired")
                continue
            self.cosigs[name] = min(ts, self.cosigs.get(name, ts))


class LogObj:
    def __init__(self, doc, trust):
        if not isinstance(doc, dict):
            raise Bad("log")
        self.origin = doc.get("origin")
        self.pinned = pins(trust, "logs").get(self.origin)
        self.cps = [CP(t, trust, frozenset()) for t in doc.get("checkpoints", [])]
        proofs = doc.get("consistency", [])
        if not isinstance(proofs, list) or len(proofs) != max(len(self.cps) - 1, 0):
            raise Bad("proofs")
        ok = True
        seen = {}
        for a, b, p in zip(self.cps, self.cps[1:], proofs):
            if not verify_consistency(a.size, b.size, a.root, b.root, hashes(p)):
                ok = False
        for cp in self.cps:
            if cp.origin != self.origin or seen.setdefault(cp.size, cp.root) != cp.root:
                ok = False
        self.consistent = ok

    def operator(self):
        return str((self.pinned or {}).get("operator", ""))


class Grade:
    def __init__(self, skip):
        self.skip = skip
        self.ceiling = "I"
        self.caps = []

    def cap(self, rule, grade):
        if rule in self.skip:
            return
        self.caps.append((rule, grade))
        if RANK[grade] < RANK[self.ceiling]:
            self.ceiling = grade


def answer(aid):
    return {"id": aid, "grade": "none", "route": "none", "independentOf": [], "custody": "",
            "boundary": "", "witnesses": [], "anchors": [], "properties": [], "label": "",
            "qualifier": ""}


class Ctx:
    def __init__(self, trust, bundle, skip):
        self.trust, self.bundle, self.skip = trust, bundle, skip
        self.parties = pins(trust, "parties")
        self.log = LogObj(bundle["log"], trust) if "log" in bundle else None

    def cp(self, i):
        if self.log is None or not 0 <= i < len(self.log.cps):
            return None
        return self.log.cps[i]


class A:
    def __init__(self, a, ctx):
        self.a, self.ctx = a, ctx
        self.st, self.about = a["statement"], a.get("about")
        self.ev = a.get("evidence") or {}
        self.g = Grade(ctx.skip)
        self.out = answer(str(a.get("id")))
        self.root_class = "production"
        self.pub, self.operator, self.root = b"", "", ""
        self.validity = None
        self.leaf, self.cp_index = b"", -1
        self.t_incl = None
        self.witnesses = []

    def cap(self, rule, grade):
        self.g.cap(rule, grade)

    def role(self):
        return str(pins(self.ctx.trust, "record_keys").get(self.a.get("key_id"), {}).get("role"))


def claimed_key(b):
    holder = {"tenant-declared": b, "domain-document": b.get("key"),
              "naming-log": b.get("entry"), "rail-operator": b.get("listing")}.get(str(b.get("kind")))
    if not isinstance(holder, dict):
        return None
    try:
        return key(holder.get("key"))
    except Bad:
        return None


def unsigned(c):
    return {k: v for k, v in c.items() if k != "sig"}


def chain_root(chain, trust):
    for child, parent in zip(chain, chain[1:]):
        if child.get("issuer") != parent.get("subject") or not signed_json(
                key(parent["key"]), unsigned(child), child.get("sig")):
            return False
    top = chain[-1]
    rk = pins(trust, "web_roots").get(top.get("issuer"))
    return rk is not None and signed_json(key(rk), unsigned(top), top.get("sig"))


def b_domain(b, trust, target):
    doc, chain, entry = b.get("document"), b.get("chain"), b.get("key")
    if not isinstance(doc, dict) or not isinstance(chain, list) or not chain:
        return None
    if not isinstance(entry, dict) or doc.get("domain") != target or entry not in doc.get("keys", []):
        return None
    if not all(isinstance(c, dict) for c in chain) or chain[0].get("subject") != target:
        return None
    if not signed_json(key(chain[0]["key"]), doc, b.get("document_sig")):
        return None
    if not chain_root(chain, trust):
        return None
    return entry, f"web-root:{chain[-1]['issuer']}"


def b_naming(b, trust, target):
    entry, origin = b.get("entry"), b.get("origin")
    p = pins(trust, "naming_logs").get(origin)
    if p is None or not isinstance(entry, dict) or entry.get("name") != target \
            or entry.get("validation") != "domain-control":
        return None
    body, sigs = parse_note(b.get("checkpoint"))
    found, size, root = parse_cp(body)
    if found != origin or not log_signed(str(origin), body, sigs, key(p["key"])):
        return None
    if not verify_inclusion(nonneg(b.get("leaf_index")), size, leaf_hash(jcs(entry)),
                            hashes(b.get("inclusion")), root):
        return None
    return entry, f"naming-log:{origin}"


def b_rail(b, trust, target):
    rail, listing = b.get("rail"), b.get("listing")
    p = pins(trust, "rail_operators").get(rail)
    if p is None or not isinstance(listing, dict) or listing.get("target") != target:
        return None
    if not signed_json(key(p["key"]), listing, b.get("sig")):
        return None
    return listing, f"rail:{rail}"


BIND = {"domain-document": b_domain, "naming-log": b_naming, "rail-operator": b_rail}


def attested(qdoc, trust):
    if not isinstance(qdoc, dict) or not isinstance(qdoc.get("quote"), dict):
        return None, "", ""
    q = qdoc["quote"]
    root = pins(trust, "attestation_roots").get(q.get("root"))
    if root is None or not signed_json(key(root["key"]), q, qdoc.get("sig")):
        return None, "", ""
    return q, f"attestation-root:{q['root']}", str(root.get("class", ""))


def cpty_label(x, b, pub):
    label = TD if b.get("kind") == "tenant-declared" else ""
    if not label:
        chk = BIND.get(str(b.get("kind")))
        target = str(x.ctx.parties.get("counterparty"))
        bound = chk(b, x.ctx.trust, target) if chk else None
        if bound is None:
            label = UB
        else:
            x.validity = bound[0]
            x.out["anchors"].append(bound[1])
    p = pins(x.ctx.trust, "record_keys").get(kid(pub))
    if p is not None and p.get("operator") == "tenant":
        label = TD
    return label


def resolve_cpty(x):
    b = x.ev.get("binding")
    pub = claimed_key(b) if isinstance(b, dict) else None
    if pub is None or not isinstance(b, dict):
        x.cap("counterparty_key_unbound", "none")
        return False
    label = cpty_label(x, b, pub)
    rule = {TD: "tenant_declared_counterparty", UB: "counterparty_key_unbound"}.get(label)
    if rule is not None:
        x.cap(rule, "W")
        x.out["label"] = label
    x.pub, x.operator, x.root = pub, "counterparty", "counterparty"
    return True


def resolve_enclave(x):
    q, anchor, rc = attested(x.ev["tee_decision"], x.ctx.trust)
    if q is None:
        x.cap("attestation_chain_unverified", "none")
        return False
    x.out["anchors"].append(anchor)
    x.root_class = rc
    x.pub, x.operator, x.root = key(q["enclave_key"]), "enclave", "vendor-attestation"
    return True


def resolve(x):
    if x.about == "counterparty":
        return resolve_cpty(x)
    if "tee_decision" in x.ev:
        return resolve_enclave(x)
    p = pins(x.ctx.trust, "record_keys").get(x.a.get("key_id"))
    if p is None:
        x.cap("record_key_unknown", "none")
        return False
    x.pub, x.operator, x.root = key(p["key"]), str(p["operator"]), str(p["root"])
    return True


def included(x):
    ref, log = x.a.get("log"), x.ctx.log
    if not isinstance(ref, dict) or log is None:
        x.cap("not_witnessed", "S")
        return None
    if log.pinned is None:
        x.cap("log_unknown", "S")
        return None
    x.cp_index = nonneg(ref["checkpoint"])
    cp = x.ctx.cp(x.cp_index)
    if cp is None:
        raise Bad("checkpoint")
    if not cp.log_ok:
        x.cap("checkpoint_signature_invalid", "S")
        return None
    if not verify_inclusion(nonneg(ref["leaf_index"]), cp.size, x.leaf, hashes(ref["inclusion"]), cp.root):
        x.cap("inclusion_proof_invalid", "S")
        return None
    if not log.consistent:
        x.cap("log_history_inconsistent", "S")
        return None
    return cp


def witnessing(x):
    log = x.ctx.log
    if included(x) is None or log is None:
        return
    times = {}
    for cp in log.cps[x.cp_index:]:
        if not cp.log_ok:
            continue
        for p in cp.problems:
            x.cap(p, "S")
        for n, ts in cp.cosigs.items():
            times.setdefault(n, []).append(ts)
    excluded = {x.operator, log.operator()} & PARTIES
    wp = pins(x.ctx.trust, "witnesses")
    x.witnesses = [{"name": n, "operator": str(wp[n]["operator"]), "from": min(t), "to": max(t)}
                   for n, t in sorted(times.items()) if wp[n]["operator"] not in excluded]
    x.out["witnesses"] = x.witnesses
    if not x.witnesses:
        x.cap("not_witnessed", "S")
        return
    timed = [w for w in x.witnesses if w["operator"] == "external"] or x.witnesses
    x.t_incl = min(w["from"] for w in timed)


def receipt_tuple(x):
    st = x.st
    bound = (all(f in st for f in RF) and st.get("stage") in STAGES
             and st.get("target_id") == x.ctx.parties.get("counterparty")
             and st.get("key_id") == kid(x.pub) and type(st.get("signed_at")) is int)
    if not bound:
        x.cap("receipt_tuple_unbound", "W")


def receipt_window(x):
    if x.t_incl is None:
        return
    v = x.validity
    if v is not None and not (nonneg(v["not_before"]) <= x.t_incl <= nonneg(v["not_after"])):
        x.cap("receipt_key_not_valid_at_inclusion", "S")
    w = pins(x.ctx.trust, "receipt_windows").get(x.st.get("stage"))
    sa = x.st.get("signed_at")
    if type(sa) is not int or w is None or not 0 <= x.t_incl - sa <= w:
        x.cap("receipt_window_exceeded", "S")


def map_check(x, proof):
    cp, st = x.ctx.cp(x.cp_index), x.st
    if cp is None or not isinstance(st.get("permit_id"), str) or st.get("stage") not in STAGES:
        return False
    root = bytes.fromhex(str(proof.get("root", "")))
    commit = proof.get("commitment") or {}
    ci, ai = commit.get("leaf_index"), nonneg(x.a["log"]["leaf_index"])
    cleaf = leaf_hash(jcs({"format": MAP_COMMIT, "root": root.hex()}))
    entry = map_holds(proof.get("proof"), root)
    k = map_key(sha(x.pub), st["permit_id"], st["stage"])
    return (type(ci) is int and ci > ai
            and verify_inclusion(ci, cp.size, cleaf, hashes(commit.get("inclusion")), cp.root)
            and entry == (k, ai, x.leaf))


def route_cpty(x):
    receipt_tuple(x)
    receipt_window(x)
    proof = x.ev.get("map")
    if not isinstance(proof, dict):
        x.cap("map_proof_missing", "W")
    elif not map_check(x, proof):
        x.cap("map_proof_mismatch", "W")
    return "I-COUNTERPARTY", ["tenant"], "target"


def route_enclave(x):
    q = x.ev["tee_decision"].get("quote", {})
    allowed = pins(x.ctx.trust, "measurements").get("decision_path", [])
    if q.get("measurement") not in allowed:
        x.cap("measurement_not_allowed", "W")
    if q.get("channel_termination") != "attested-tls":
        x.cap("channel_not_terminated_in_enclave", "W")
    return "I-TEE", ["tenant", "us"], "enclave channel"


def route_notary(x):
    req = x.st.get("request")
    if not isinstance(req, dict) or x.st.get("request_commitment") != sha(jcs(req)).hex():
        x.cap("notary_saw_commitment_only", "W")
    if x.operator != "external":
        x.cap("notary_not_independent", "W")
    return "I-NOTARY", ["tenant", "us"], "notary"


def route(x):
    if x.about == "counterparty":
        return route_cpty(x)
    if x.operator == "enclave":
        return route_enclave(x)
    if x.operator in ("external", "tenant", "us") and x.role() == "notary":
        return route_notary(x)
    if x.about == "gateway":
        x.cap("gateway_self_attested", "W")
        return "I-HOSTED-WITNESS-QUORUM", [], "gateway ingress"
    if x.operator == "tenant":
        x.cap("content_self_attested", "W+")
        return "", [], "tenant signer"
    return "I-HOSTED-WITNESS-QUORUM", ["tenant"], "gateway ingress"


def hsm_audit(x, hsm):
    dev = pins(x.ctx.trust, "hsm_devices").get(hsm.get("device"))
    if dev is None or dev.get("per_key_usage_logging") is not True:
        return None
    x.out["anchors"].append(f"hsm:{dev['model']}")
    ak, entries = key(dev["audit_key"]), hsm.get("audit", [])
    if not entries or not all(signed_json(ak, e.get("entry"), e.get("sig")) for e in entries):
        return None
    return [e["entry"] for e in entries]


def hsm_accounted(x, rows, accounted):
    mine = [r for r in rows if r.get("key_id") == kid(x.pub)]
    cp = x.ctx.cp(x.cp_index)
    leaves = {r.get("leaf_hash") for r in mine}
    if cp is None or len(accounted) != len(mine) or x.leaf.hex() not in leaves:
        return False
    return all(verify_inclusion(nonneg(acc["leaf_index"]), cp.size, bytes.fromhex(r["leaf_hash"]),
                                hashes(acc["inclusion"]), cp.root)
               for r, acc in zip(mine, accounted))


def hsm_route(x, hsm):
    rows = hsm_audit(x, hsm)
    if rows is None:
        x.cap("hsm_counter_not_attested", "W")
        return ""
    seqs = [r.get("seq") for r in rows]
    if any(type(s) is not int for s in seqs) or seqs != list(range(seqs[0], seqs[0] + len(seqs))):
        x.cap("hsm_counter_gap", "W")
    if not hsm_accounted(x, rows, hsm.get("accounted", [])):
        x.cap("hsm_signature_unaccounted", "W")
    return "W+-HSM-STREAM"


def journal_route(x, doc):
    q, anchor, rc = attested(doc, x.ctx.trust)
    if q is None:
        x.cap("attestation_chain_unverified", "W")
        return ""
    x.out["anchors"].append(anchor)
    x.root_class = rc
    allowed = pins(x.ctx.trust, "measurements").get("journal", [])
    if q.get("measurement") not in allowed or q.get("journal_key_id") != kid(x.pub):
        x.cap("measurement_not_allowed", "W")
    if q.get("nonce") != x.ctx.trust.get("challenge"):
        x.cap("stale_challenge", "W")
    cp = x.ctx.cp(x.cp_index)
    if cp is None or q.get("journal_head") != cp.root.hex() or q.get("tree_size") != cp.size:
        x.cap("journal_head_mismatch", "W")
    return "W+-TEE-JOURNAL"


def counter_route(x):
    if "hsm" in x.ev:
        return hsm_route(x, x.ev["hsm"])
    if "tee_journal" in x.ev:
        return journal_route(x, x.ev["tee_journal"])
    x.cap("no_key_use_counter", "W")
    return ""


def mutual(x):
    pop = x.ev.get("pop")
    if not isinstance(pop, dict) or "request_commitment" not in x.st:
        return False
    agent = pins(x.ctx.trust, "agent_keys").get(pop.get("agent_key_id"))
    return agent is not None and signed_json(key(agent["key"]),
                                             {"request_commitment": x.st["request_commitment"]},
                                             pop.get("sig"))


def properties(x):
    if x.about in ("gateway", "tenant") and mutual(x):
        x.out["properties"].append(MUTUAL)
    if x.operator == "us" and any(w["operator"] == "tenant" for w in x.witnesses):
        x.out["properties"].append(CUSTW)
    if x.g.ceiling == "I" and x.about == "counterparty":
        x.out["properties"].append(SELF)


def place(x, route_i, independent, cr):
    final = x.g.ceiling
    if final == "I":
        x.out["route"], x.out["independentOf"] = route_i, independent
    elif final == "W+":
        x.out["route"] = cr
    elif final == "W":
        managed = x.operator == "us" and x.about == "tenant" and CUSTW in x.out["properties"]
        x.out["route"] = "W-MANAGED-CUSTOMER-WITNESS" if managed else "W-WITNESSED"
        x.out["independentOf"] = ["us"] if managed else []
    elif final == "S":
        x.out["route"] = "S-LOCAL"


def qualify(x, external):
    if x.g.ceiling not in ("I", "W+"):
        return
    wp = pins(x.ctx.trust, "witnesses")
    staging = bool(external) and all(wp[w["name"]]["list"] == "staging" for w in external)
    if staging or x.root_class != "production":
        x.out["qualifier"] = STAGING


def finish(x):
    out = x.out
    out["grade"] = x.g.ceiling
    out["properties"] = sorted(set(out["properties"]))
    out["anchors"] = sorted(set(out["anchors"]))
    if out["grade"] == "none":
        out = answer(out["id"])
    return out, x.g.caps


def grade_one(x):
    if not isinstance(x.st, dict) or x.about not in ("tenant", "gateway", "counterparty"):
        raise Bad("about")
    if x.about != "counterparty" and x.st.get("tenant") != x.ctx.parties.get("tenant"):
        x.cap("wrong_tenant", "none")
        return finish(x)
    if not resolve(x):
        return finish(x)
    x.out["custody"] = x.operator
    if not sigok(x.pub, jcs(x.st), b64(x.a.get("sig"))):
        x.cap("record_signature_invalid", "none")
        return finish(x)
    x.leaf = leaf_hash(jcs({"key_id": kid(x.pub), "sig": x.a["sig"], "statement": x.st}))
    witnessing(x)
    route_i, independent, boundary = route(x)
    if x.root == "customer-custody":
        x.cap("customer_custody_root", "W+")
    cr = counter_route(x) if x.g.ceiling == "W+" else ""
    external = [w for w in x.witnesses if w["operator"] == "external"]
    if x.witnesses and not external:
        x.cap("no_external_witness", "W")
    properties(x)
    x.out["boundary"] = boundary
    place(x, route_i, independent, cr)
    qualify(x, external)
    return finish(x)


def grade_assertion(a, ctx):
    try:
        return grade_one(A(a, ctx))
    except (Bad, KeyError, TypeError, ValueError):
        return answer(str(a.get("id"))), [("bundle_malformed", "none")]


def covered(claim, ws):
    want = claim.get("coverage")
    if want is None:
        return True
    for w in ws:
        if w["name"] == want.get("witness"):
            return (type(want.get("from")) is int and type(want.get("to")) is int
                    and w["from"] <= want["from"] and want["to"] <= w["to"])
    return False


def refusal(out, caps, claim):
    cg = claim.get("grade", "S")
    claimed = RANK.get(cg, len(GRADES))
    if out["grade"] == "none" or claimed > RANK[out["grade"]]:
        want = claimed if out["grade"] != "none" else RANK["S"]
        return next((r for r, c in caps if RANK[c] < want), "bundle_malformed")
    if cg == out["grade"] and claim.get("route", out["route"]) != out["route"]:
        return "claim_route_mismatch"
    if not covered(claim, out["witnesses"]):
        return "coverage_overclaimed"
    return None


def malformed():
    return {"assertions": [], "decision": "rejected", "reason": "bundle_malformed"}


def decide(case):
    trust, bundle = case["trust"], case["bundle"]
    try:
        ctx = Ctx(trust, bundle, frozenset())
    except (Bad, KeyError, TypeError, ValueError):
        return malformed()
    listed = bundle.get("assertions", [])
    ids = [str(a.get("id")) for a in listed if isinstance(a, dict)]
    if not listed or len(ids) != len(listed) or len(set(ids)) != len(ids):
        return malformed()
    answers, refuse = [], None
    for a in listed:
        out, caps = grade_assertion(a, ctx)
        answers.append(out)
        if refuse is None:
            refuse = refusal(out, caps, a.get("claim") or {})
    return {"assertions": answers, "decision": "rejected" if refuse else "accepted",
            "reason": refuse or "grades_derived"}


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if not args:
        print(json.dumps(malformed(), separators=(",", ":")))
        return 1
    import os
    p = args[0]
    d = p if os.path.isdir(p) else os.path.dirname(os.path.abspath(p))
    try:
        case = json.load(open(p if p.endswith(".json") else os.path.join(d, "case.json")))
    except (OSError, ValueError):
        print(json.dumps(malformed(), separators=(",", ":")))
        return 1
    ans = decide(case)
    print(json.dumps(ans, separators=(",", ":"), sort_keys=True))
    return 0 if ans["decision"] == "accepted" else 1


if __name__ == "__main__":
    sys.exit(main())
