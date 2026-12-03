#!/usr/bin/env python3
"""Independent verifier for suite actor-marker-survival/v1.

Judges a chain of signed statements: did the acting-agent marker survive every hop?
Own code: RFC 8785 canonical bytes are produced by the local `jcs_strict`, Ed25519
by the local primitive, and the twenty checks below are read off the contract.
Contract: <verifier> <case>/record.json --trust <corpus>/TRUST.json --json
prints {"decision","reason"} and exits 0 for accept, 1 for reject.
"""
import base64, binascii, hashlib, json, re, sys
from collections import Counter
from datetime import datetime, timezone

from aigen_verify import ed25519_verify
import jcs_strict

CONTRACT_ID = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/actor-marker-survival"
ACC, REJ = "accept", "reject"
ACTOR_CLASSES = ("downgraded_to_user_alone", "chain_truncated", "marker_stripped",
                 "agent_replaced", "actor_order_changed", "actor_inserted")
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
B64URL = re.compile(r"[A-Za-z0-9_-]+\Z")


class Malformed(ValueError):
    pass


def need(cond, what):
    if not cond:
        raise Malformed(what)


def b64u(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def unb64(text, length):
    if not isinstance(text, str) or not B64URL.match(text) or len(text) % 4 == 1:
        return None
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    return data if len(data) == length and b64u(data) == text else None


def signing_input(st):
    out = jcs_strict.dumps(st)
    return out.encode() if isinstance(out, str) else out


def secs(t):
    return int(datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def is_time(v):
    return isinstance(v, str) and bool(TIME.match(v))


def sub(holder, where):
    need(isinstance(holder, dict), where + " not object")
    v = holder.get("sub")
    need(isinstance(v, str) and v != "", where + ".sub")
    return v


def decode(part):
    """(subject, actors first-actor-first) of one token holder."""
    need(isinstance(part, dict), "holder")
    proto, token = part.get("protocol"), part.get("token")
    need(isinstance(token, dict), "token")
    if proto == "rfc8693":
        header, claims = token.get("header"), token.get("claims")
        need(isinstance(header, dict) and isinstance(claims, dict), "rfc8693 shape")
        crit = header.get("crit", [])
        need(isinstance(crit, list) and all(isinstance(c, str) for c in crit), "crit")
        exp = claims.get("exp")
        need(exp is None or (isinstance(exp, int) and not isinstance(exp, bool)), "exp")
        subject, actors, act = sub(claims, "claims"), [], claims.get("act")
        while act is not None:
            actors.append(sub(act, "act"))
            act = act.get("act")
        return subject, tuple(reversed(actors))
    if proto == "a2a-actor-chain":
        chain = token.get("actorChain")
        need(isinstance(chain, dict), "actorChain")
        listed = chain.get("actors")
        need(isinstance(listed, list), "actors")
        return sub(chain.get("origin"), "origin"), tuple(sub(a, "actor") for a in listed)
    raise Malformed("protocol")


def critical(part):
    return [] if part["protocol"] != "rfc8693" else list(part["token"]["header"].get("crit", []))


def expiry(part):
    if part["protocol"] != "rfc8693":
        return None
    exp = part["token"]["claims"].get("exp")
    return None if exp is None else int(exp)


def shape_side(side, where, to):
    need(isinstance(side, dict), where)
    need(is_time(side.get("at")), where + ".at")
    if to:
        need(isinstance(side.get("to"), str) and side["to"] != "", where + ".to")
    decode(side)


def shape(rec):
    items = rec.get("statements")
    need(isinstance(items, list) and len(items) >= 2, "statements")
    for i, item in enumerate(items):
        need(isinstance(item, dict), "entry")
        need(isinstance(item.get("signature"), str), "signature")
        st = item.get("statement")
        need(isinstance(st, dict), "statement")
        need(isinstance(st.get("writer"), str), "writer")
        tr = item.get("transport", {"headers": {}})
        need(isinstance(tr, dict) and isinstance(tr.get("headers"), dict), "transport")
        need(all(isinstance(v, str) for v in tr["headers"].values()), "header")
        kind = "origin" if i == 0 else "hop"
        need(st.get("kind") == kind, "kind")
        shape_side(st.get("sent"), "sent", True)
        if kind == "origin":
            ev = st.get("humanEvidence")
            need(ev is None or (isinstance(ev, dict) and isinstance(ev.get("method"), str)
                                and is_time(ev.get("at"))), "humanEvidence")
            continue
        need(isinstance(st.get("prev"), str) and bool(HEX64.match(st["prev"])), "prev")
        shape_side(st.get("received"), "received", False)
        d = st.get("deferred")
        if d is not None:
            need(isinstance(d, dict) and is_time(d.get("enqueuedAt"))
                 and is_time(d.get("dispatchedAt")), "deferred")
            need(d["dispatchedAt"] == st["sent"]["at"], "deferred send")
            need(secs(d["enqueuedAt"]) <= secs(d["dispatchedAt"]), "deferred order")


def token_of(side):
    out = jcs_strict.dumps({"protocol": side["protocol"], "token": side["token"]})
    return out.encode() if isinstance(out, str) else out


def owed(st, role):
    subject, actors = decode(st["received"])
    return subject, actors + ((st["writer"],) if role == "agent" else ())


def is_subseq(short, long):
    it = iter(long)
    return all(any(x == y for y in it) for x in short)


def classify(expected, sent):
    if sent == expected:
        return None
    if not sent:
        return "downgraded_to_user_alone"
    if Counter(sent) == Counter(expected):
        return "actor_order_changed"
    if len(sent) < len(expected) and is_subseq(sent, expected):
        return "chain_truncated" if expected[len(expected) - len(sent):] == sent else "marker_stripped"
    if len(sent) > len(expected) and is_subseq(expected, sent):
        return "actor_inserted"
    return "agent_replaced"


class Chain:
    def __init__(self, rec, trust):
        self.items = rec["statements"]
        self.s = [i["statement"] for i in self.items]
        self.writers = trust["writers"]

    def role(self, st):
        w = self.writers.get(st["writer"])
        return w["role"] if isinstance(w, dict) else None

    def hops(self):
        return list(enumerate(self.s))[1:]

    def writer_unknown(self):
        for i, st in enumerate(self.s):
            r = self.role(st)
            if r is None or (r == "origin") != (i == 0) or (i and r not in ("agent", "relay")):
                return True
        return False

    def sig_invalid(self):
        for item in self.items:
            key = unb64(self.writers[item["statement"]["writer"]].get("key"), 32)
            sig = unb64(item["signature"], 64)
            if key is None or sig is None or not ed25519_verify(key, signing_input(item["statement"]), sig):
                return True
        return False

    def link_broken(self):
        return any(s["prev"] != hashlib.sha256(signing_input(self.s[i - 1])).hexdigest()
                   for i, s in self.hops())

    def audience(self):
        return any(s["writer"] != self.s[i - 1]["sent"]["to"] for i, s in self.hops())

    def recv(self):
        return any(token_of(s["received"]) != token_of(self.s[i - 1]["sent"]) for i, s in self.hops())

    def crit(self):
        return any(set(critical(s["received"])) for _, s in self.hops())

    def expired(self):
        return any(expiry(s["received"]) is not None and secs(s["sent"]["at"]) > expiry(s["received"])
                   for _, s in self.hops())

    def unsigned_marker(self):
        for i, s in self.hops():
            if self.role(s) == "agent" and s["writer"] not in decode(s["sent"])[1]:
                if s["writer"] in self.items[i].get("transport", {"headers": {}})["headers"].values():
                    return True
        return False

    def deferred_changed(self):
        return any("deferred" in s and decode(s["sent"]) != owed(s, str(self.role(s)))
                   for _, s in self.hops())

    def subject_replaced(self):
        return any(decode(s["sent"])[0] != decode(s["received"])[0] for _, s in self.hops())

    def actor_class(self, name):
        return any(classify(owed(s, str(self.role(s)))[1], decode(s["sent"])[1]) == name
                   for _, s in self.hops())

    def user_alone(self):
        if decode(self.s[-1]["sent"])[1]:
            return False
        ev = self.s[0].get("humanEvidence")
        return ev is None or ev["method"] not in ("user-presence",)


def first_failure(rec, trust):
    if "contractId" not in rec:
        return "contract_id_missing"
    if rec.get("contractId", CONTRACT_ID) != CONTRACT_ID:
        return "contract_id_unknown"
    try:
        shape(rec)
    except (Malformed, KeyError, TypeError, ValueError, AttributeError):
        return "record_malformed"
    c = Chain(rec, trust)
    checks = [("statement_writer_unknown", c.writer_unknown), ("statement_signature_invalid", c.sig_invalid),
              ("hop_link_broken", c.link_broken), ("audience_mismatch", c.audience),
              ("received_not_sent", c.recv), ("unknown_critical_attribute_ignored", c.crit),
              ("principals_expired_at_use", c.expired), ("marker_unsigned", c.unsigned_marker),
              ("deferred_dispatch_without_stored_principals", c.deferred_changed),
              ("subject_replaced", c.subject_replaced)]
    checks += [(n, (lambda n=n: c.actor_class(n))) for n in ACTOR_CLASSES]
    checks += [("user_alone_without_human_evidence", c.user_alone)]
    for name, f in checks:
        if f():
            return name
    return None


def main():
    args = sys.argv[1:]
    trust_path = None
    pos = []
    i = 0
    while i < len(args):
        if args[i] == "--trust":
            trust_path = args[i + 1]
            i += 2
        elif args[i] == "--json":
            i += 1
        else:
            pos.append(args[i])
            i += 1
    if not pos:
        print(json.dumps({"decision": REJ, "reason": "record_malformed"}))
        return 1
    import os
    rp = pos[0]
    tp = trust_path or os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(rp)))), "TRUST.json")
    try:
        rec = json.load(open(rp))
    except (ValueError, UnicodeDecodeError):
        print(json.dumps({"decision": REJ, "reason": "record_malformed"}))
        return 1
    if not isinstance(rec, dict):
        print(json.dumps({"decision": REJ, "reason": "record_malformed"}))
        return 1
    trust = json.load(open(tp))
    f = first_failure(rec, trust)
    ans = {"decision": REJ, "reason": f} if f else {"decision": ACC, "reason": "marker_survives"}
    print(json.dumps(ans, separators=(",", ":")))
    return 0 if ans["decision"] == ACC else 1


if __name__ == "__main__":
    sys.exit(main())
