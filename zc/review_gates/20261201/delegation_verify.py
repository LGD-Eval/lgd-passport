#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""delegation-lifecycle/v1 — does this presenter hold this delegated authority
at the instant the relying party observed it?

Contract: `delegation_verify.py <case-dir> --json` prints
`{"decision": "accept" | "reject" | "no_verdict", "reason": "<code>"}`.

A case is a set of DSSE v1 envelopes (registrations, grants, revocations,
disputes, resolutions, links, recoveries, successions, retirements, new-agent
assertions, responsible successions) plus one signed presentation and a policy.
Eight checks run in order and the first failure names the reason:

1. parse — every record is a DSSE envelope over a JSON object of a known type
   with its required text fields and RFC 3339 times (else `no_verdict`
   `malformed_record`);
2. presentation — signed by the presenter's registered key and by the relying
   party's pinned key;
3. chain — each grant verifies under its issuer's registered key, names the one
   before it as parent, and the first is issued by a pinned root;
4. lifespan — the registry had not retired or revoked the presenter at
   `observed_at`, and no parent above it (a parent's recovery or succession
   carries history, not lifespan);
5. holder — the presenter is the last delegate, or reaches it through links that
   are one-to-one, doubly signed, and made while the old identifier was live;
6. revocation — no grant on the chain carries a standing revocation in force at
   the observation (groundless → `revocation_incomplete`, disputed-and-unresolved
   → `grant_revoked_dispute_open`, else `grant_revoked`);
7. recovery — every recovery naming the presenter as its new identifier verifies
   and matches the registry's two registrations under one Responsible entity (or
   a recorded responsible succession) and one software digest;
8. succession — no retired or revoked agent of the presenter's Responsible entity
   and software is left unjoined.

Accepting reasons: `authority_valid`, `authority_valid_via_link`,
`authority_valid_with_history`, `authority_valid_with_history_contested`.

Nothing is imported from the corpus's own reader. DSSE PAE and Ed25519 are
implemented here (hashlib + `cryptography`), times are integer nanoseconds so
instants in different zones compare as instants.
"""
import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ACCEPT, REJECT, NO_VERDICT = "accept", "reject", "no_verdict"
MAX_ENVELOPE = 4 * 1024 * 1024

REQUIRED = {
    "registration": (("identifier", "keyid", "public_key"), ("registered_at",)),
    "retirement": (("identifier",), ("retired_at",)),
    "identifier-revocation": (("identifier",), ("revoked_at",)),
    "grant": (("grant_id", "issuer", "delegate"), ("issued_at",)),
    "revocation": (("revocation_id", "grant_id", "initiator"), ("effective_at", "issued_at")),
    "dispute": (("dispute_id", "revocation_id", "filed_by"), ("filed_at",)),
    "resolution": (("dispute_id", "revocation_id", "decided_by", "outcome"), ("decided_at",)),
    "link": (("link_id", "old", "new"), ("linked_at",)),
    "recovery": (("recovery_id", "old", "new", "responsible"), ("recovered_at",)),
    "succession": (("succession_id", "old", "new", "responsible"), ("recorded_at",)),
    "new-agent-assertion": (("assertion_id", "identifier", "succession_id", "responsible",
                             "grounds"), ("asserted_at",)),
    "responsible-succession": (("record_id", "old_responsible", "new_responsible"),
                               ("succeeded_at",)),
    "presentation": (("presenter",), ("observed_at",)),
}
SELF_SIGNED = {"grant": "issuer", "revocation": "initiator", "dispute": "filed_by",
               "resolution": "decided_by", "new-agent-assertion": "responsible"}
TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
                  r"(?:\.([0-9]+))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def b64(value):
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def loads(raw):
    def no_const(token):
        raise ValueError(token)
    return json.loads(raw.decode("utf-8", errors="replace"), parse_constant=no_const)


def pae(payload_type, body):
    t = payload_type.encode("utf-8")
    return b"DSSEv1 " + str(len(t)).encode() + b" " + t + b" " + str(len(body)).encode() \
        + b" " + body


def ed_verify(key, message, sig):
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(sig, message)
        return True
    except Exception:
        return False


def days_in(year, month):
    if month == 2:
        return 29 if (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)) else 28
    return 30 if month in (4, 6, 9, 11) else 31


def days_from_civil(year, month, day):
    year -= month <= 2
    era = year // 400
    yoe = year - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    return era * 146097 + yoe * 365 + yoe // 4 - yoe // 100 + doy - 719468


def parse_time(text):
    m = TIME.fullmatch(text)
    if m is None:
        return None
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    if not (1 <= month <= 12 and 1 <= day <= days_in(year, month) and hour <= 23
            and minute <= 59 and second <= 59):
        return None
    nanos = int((m.group(7) or "0")[:9].ljust(9, "0"))
    seconds = days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second
    if m.group(8):
        oh, om = int(m.group(9)), int(m.group(10))
        if oh > 23 or om > 59:
            return None
        offset = (oh * 60 + om) * 60
        seconds -= offset if m.group(8) == "+" else -offset
    return seconds * 1000000000 + nanos


class Record:
    def __init__(self, kind, fields, payload, sigs):
        self.kind, self.fields, self.payload, self.sigs = kind, fields, payload, sigs
        self.times = {}
        self.verified = False

    def text(self, name):
        value = self.fields.get(name)
        return value if isinstance(value, str) else ""


def parse_envelope(raw):
    if len(raw) > MAX_ENVELOPE:
        return None
    try:
        doc = loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, dict):
        return None
    payload_type, entries = doc.get("payloadType"), doc.get("signatures")
    if not isinstance(payload_type, str) or not payload_type:
        return None
    if not isinstance(entries, list) or not entries:
        return None
    sigs = []
    for entry in entries:
        keyid = entry.get("keyid") if isinstance(entry, dict) else None
        sig = b64(entry.get("sig")) if isinstance(entry, dict) else None
        if not isinstance(keyid, str) or sig is None:
            return None
        sigs.append((keyid, sig))
    body = b64(doc.get("payload"))
    return None if body is None else (payload_type, body, sigs)


def parse_record(case_dir, name, payload_type):
    try:
        raw = open(os.path.join(case_dir, name), "rb").read()
    except OSError:
        return None
    envelope = parse_envelope(raw)
    if envelope is None or envelope[0] != payload_type:
        return None
    try:
        fields = loads(envelope[1])
    except (ValueError, RecursionError):
        return None
    if not isinstance(fields, dict):
        return None
    record = Record(fields.get("type") if isinstance(fields.get("type"), str) else "",
                    fields, envelope[1], envelope[2])
    required = REQUIRED.get(record.kind)
    if required is None or any(record.text(f) == "" for f in required[0]):
        return None
    for name_ in required[1]:
        parsed = parse_time(record.text(name_))
        if parsed is None:
            return None
        record.times[name_] = parsed
    return record


def public_key(key):
    if not isinstance(key, dict):
        return None
    raw = b64(key.get("public_key"))
    if raw is None or len(raw) != 32 or sha(raw) != key.get("keyid"):
        return None
    return raw


def when(r):
    return r.times[{"recovery": "recovered_at", "succession": "recorded_at"}.get(
        r.kind, "linked_at")]


class State:
    def __init__(self, policy):
        self.policy = policy
        self.payload_type = str(policy.get("payload_type", ""))
        self.records = []
        self.keys = {}
        self.via_link = False

    # signatures
    def signed_by(self, record, keys):
        message = pae(self.payload_type, record.payload)
        for key in keys:
            kid = sha(key)
            for sig_kid, sig in record.sigs:
                if sig_kid == kid and ed_verify(key, message, sig):
                    return True
        return False

    def registry_keys(self):
        key = public_key(self.policy.get("registry_key"))
        return [] if key is None else [key]

    def bind_keys(self):
        self.keys = {}
        registry = self.registry_keys()
        for r in self.records:
            if r.kind != "registration":
                continue
            key = public_key({"keyid": r.text("keyid"), "public_key": r.text("public_key")})
            if key is not None and self.signed_by(r, registry):
                self.keys.setdefault(r.text("identifier"), []).append(key)

    def verify(self, r):
        if r.kind in SELF_SIGNED:
            return self.signed_by(r, self.keys.get(r.text(SELF_SIGNED[r.kind]), []))
        registry = self.signed_by(r, self.registry_keys())
        if r.kind in ("registration", "retirement", "identifier-revocation", "succession"):
            return registry
        if r.kind == "link":
            return (registry and self.signed_by(r, self.keys.get(r.text("old"), []))
                    and self.signed_by(r, self.keys.get(r.text("new"), [])))
        if r.kind == "recovery":
            return registry and self.signed_by(r, self.keys.get(r.text("responsible"), []))
        if r.kind == "responsible-succession":
            return registry and self.signed_by(r, self.keys.get(r.text("old_responsible"), []))
        return False

    # the eight checks
    def decide(self, p):
        self.bind_keys()
        for r in self.records:
            r.verified = self.verify(r)
        if not self.presentation_attested(p):
            return REJECT, "signature_invalid:presentation"
        chain, reason = self.chain(p)
        if reason:
            return REJECT, reason
        reason = self.standing_checks(p, chain)
        if reason:
            return REJECT, reason
        return self.acceptance(p, chain)

    def standing_checks(self, p, chain):
        presenter, observed = p.text("presenter"), p.times["observed_at"]
        if self.inactive(presenter, observed):
            return "presenter_inactive"
        if self.parent_ended(presenter, observed, set()):
            return "parent_inactive"
        self.via_link, reason = self.holder(chain[-1].text("delegate"), presenter)
        return reason or self.revoked(chain, presenter, observed)

    def acceptance(self, p, chain):
        presenter = p.text("presenter")
        history, contested, reason = self.recovered(presenter)
        if reason:
            return REJECT, reason
        inherited, reason = self.parent_history(presenter)
        if reason:
            return REJECT, reason
        history = history or inherited
        if self.unjoined(presenter):
            return REJECT, "succession_unrecorded"
        if self.via_link:
            return ACCEPT, "authority_valid_via_link"
        if contested:
            return ACCEPT, "authority_valid_with_history_contested"
        return ACCEPT, "authority_valid_with_history" if history else "authority_valid"

    def presentation_attested(self, p):
        if not self.signed_by(p, self.keys.get(p.text("presenter"), [])):
            return False
        key = public_key(self.policy.get("relying_party_key"))
        return key is not None and self.signed_by(p, [key])

    def chain(self, p):
        ids = p.fields.get("chain")
        if not isinstance(ids, list) or not ids:
            return [], "chain_broken"
        chain = []
        for raw in ids:
            grant, reason = self.grant(raw if isinstance(raw, str) else "")
            if reason or grant is None:
                return [], reason
            chain.append(grant)
        if not self.linked(chain):
            return [], "chain_broken"
        return chain, ""

    def grant(self, grant_id):
        seen = False
        for r in self.records:
            if r.kind != "grant" or r.text("grant_id") != grant_id:
                continue
            seen = True
            if r.verified:
                return r, ""
        return None, "signature_invalid:grant" if seen else "chain_broken"

    def linked(self, chain):
        roots = self.policy.get("roots")
        root = isinstance(roots, list) and chain[0].text("issuer") in roots
        if not root or chain[0].fields.get("parent") is not None:
            return False
        for i in range(1, len(chain)):
            if (chain[i].text("parent") != chain[i - 1].text("grant_id")
                    or chain[i].text("issuer") != chain[i - 1].text("delegate")):
                return False
        return True

    def inactive(self, identifier, t):
        for r in self.records:
            if not r.verified or r.text("identifier") != identifier:
                continue
            if r.kind == "retirement":
                when_ = r.times["retired_at"]
            elif r.kind == "identifier-revocation":
                when_ = r.times["revoked_at"]
            else:
                continue
            if when_ <= t:
                return True
        return False

    def ended(self, identifier, t):
        return self.inactive(identifier, t) or self.parent_ended(identifier, t, set())

    def parent_ended(self, identifier, t, seen):
        reg = self.registration(identifier)
        if reg is None:
            return False
        parent = reg.text("parent")
        if parent == "" or parent in seen:
            return False
        seen.add(parent)
        if not self.inactive(parent, t) and not self.parent_ended(parent, t, seen):
            return False
        # A recovery or succession of the parent carries history, not lifespan:
        # the sub-agent registered against the old parent is not carried.
        return True

    def registration(self, identifier):
        for r in self.records:
            if r.kind == "registration" and r.verified and r.text("identifier") == identifier:
                return r
        return None

    # links
    def holder(self, delegate, presenter):
        if delegate == presenter:
            return False, ""
        visited = set()
        at = delegate
        while at not in visited:
            visited.add(at)
            following, reason = self.hop(at)
            if reason:
                return False, reason
            if following == "":
                break
            if following == presenter:
                return True, ""
            at = following
        if any(r.kind == "link" and not r.verified and r.text("old") in visited
               for r in self.records):
            return False, "signature_invalid:link"
        return False, "presenter_not_delegate"

    def hop(self, old):
        links = [r for r in self.records if self.carries(r) and r.verified and r.text("old") == old]
        if not links:
            return "", ""
        link = links[0]
        if len(links) > 1 or self.predecessors(link.text("new")) > 1:
            return "", "link_conflict"
        if self.ended(old, when(link)):
            return "", "link_old_inactive"
        return link.text("new"), ""

    def carries(self, r):
        return r.kind == "link"

    def predecessors(self, identifier):
        return sum(1 for r in self.records
                   if r.kind == "link" and r.verified and r.text("new") == identifier)

    # revocation
    def revoked(self, chain, presenter, observed):
        for i, grant in enumerate(chain):
            standing = {g.text("issuer") for g in chain[:i + 1]}
            affected = {presenter, *(g.text("delegate") for g in chain[i:])}
            found = self.in_force(grant.text("grant_id"), standing, observed)
            if found is not None:
                return self.refusal(found, standing, affected, observed)
        return ""

    def in_force(self, grant_id, standing, observed):
        first = None
        for r in self.records:
            if r.kind != "revocation" or not r.verified or r.text("grant_id") != grant_id:
                continue
            if r.text("initiator") not in standing:
                continue
            effective = r.times["effective_at"]
            if effective > observed:
                continue
            if first is None or effective < first.times["effective_at"]:
                first = r
        return first

    def refusal(self, r, standing, affected, observed):
        if r.text("grounds") == "":
            return "revocation_incomplete"
        if self.dispute_open(r.text("revocation_id"), standing, affected, observed):
            return "grant_revoked_dispute_open"
        return "grant_revoked"

    def dispute_open(self, revocation_id, standing, affected, observed):
        for d in self.records:
            if (d.kind != "dispute" or not d.verified
                    or d.text("revocation_id") != revocation_id
                    or d.text("filed_by") not in affected or d.times["filed_at"] > observed):
                continue
            if not self.resolved(d, standing, observed):
                return True
        return False

    def resolved(self, d, standing, observed):
        for r in self.records:
            if (r.kind != "resolution" or not r.verified
                    or r.text("dispute_id") != d.text("dispute_id")
                    or r.text("revocation_id") != d.text("revocation_id")
                    or r.times["decided_at"] > observed):
                continue
            if r.text("decided_by") in standing:
                return True
        return False

    # history
    def joins(self, r):
        return r.kind == "recovery" or (r.kind == "succession" and r.verified)

    def recovered(self, presenter):
        history = contested = False
        visited = set()
        queue = [presenter]
        while queue:
            at = queue.pop(0)
            if at in visited:
                continue
            visited.add(at)
            for r in self.records:
                if not self.joins(r) or r.text("new") != at:
                    continue
                if not r.verified:
                    return False, False, "signature_invalid:recovery"
                if not self.recovery_matches(r):
                    return False, False, "recovery_mismatch"
                old = r.text("old")
                history = history or self.adverse(old)
                contested = contested or self.asserted_new(r)
                queue.append(old)
        return history, contested, ""

    def asserted_new(self, succession):
        if succession.kind != "succession":
            return False
        return any(a.kind == "new-agent-assertion" and a.verified
                   and a.text("succession_id") == succession.text("succession_id")
                   and a.text("identifier") == succession.text("new")
                   and a.text("responsible") == succession.text("responsible")
                   for a in self.records)

    def recovery_matches(self, r):
        old, new = self.registration(r.text("old")), self.registration(r.text("new"))
        if old is None or new is None:
            return False
        responsible = r.text("responsible")
        return (self.covers(old.text("responsible"), responsible, when(r))
                and new.text("responsible") == responsible
                and old.text("software") != "" and old.text("software") == new.text("software"))

    def covers(self, from_, successor, t):
        if from_ == "" or successor == "":
            return False
        reached = {from_}
        grew = True
        while grew:
            grew = False
            for r in self.records:
                if (r.kind == "responsible-succession" and r.verified
                        and r.text("old_responsible") in reached
                        and r.text("new_responsible") not in reached
                        and not r.times["succeeded_at"] > t):
                    reached.add(r.text("new_responsible"))
                    grew = True
        return successor in reached

    def adverse(self, identifier):
        delegated = {r.text("grant_id") for r in self.records
                     if r.kind == "grant" and r.verified and r.text("delegate") == identifier}
        for r in self.records:
            if not r.verified:
                continue
            if ((r.kind == "identifier-revocation" and r.text("identifier") == identifier)
                    or (r.kind == "revocation" and r.text("grant_id") in delegated)
                    or (r.kind == "dispute" and r.text("filed_by") == identifier)):
                return True
        return False

    def unjoined(self, presenter):
        new = self.registration(presenter)
        if new is None or new.text("software") == "":
            return False
        registered = new.times["registered_at"]
        for old in self.records:
            if (old.kind != "registration" or not old.verified
                    or old.text("identifier") == presenter
                    or old.text("software") != new.text("software")
                    or not self.covers(old.text("responsible"), new.text("responsible"), registered)
                    or not self.ended(old.text("identifier"), registered)):
                continue
            if not any(self.joins(r) and r.verified and r.text("old") == old.text("identifier")
                       and r.text("new") == presenter for r in self.records):
                return True
        return False

    def parent_history(self, presenter):
        seen = {presenter}
        at = presenter
        while True:
            reg = self.registration(at)
            if reg is None or reg.text("parent") == "" or reg.text("parent") in seen:
                return False, ""
            at = reg.text("parent")
            seen.add(at)
            history, _, reason = self.recovered(at)
            if reason or history:
                return history, reason


def decide_dir(case_dir):
    try:
        raw = open(os.path.join(case_dir, "case.json"), "rb").read()
        case = loads(raw)
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(case, dict) or not isinstance(case.get("policy"), dict):
        raise ValueError("no policy object")
    state = State(case["policy"])
    names = case.get("records") or []
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise ValueError("records is not a list of names")
    presentation = case.get("presentation")
    if not isinstance(presentation, str):
        raise ValueError("presentation is not a file name")
    for name in names:
        record = parse_record(case_dir, name, state.payload_type)
        if record is None:
            return NO_VERDICT, "malformed_record"
        state.records.append(record)
    final = parse_record(case_dir, presentation, state.payload_type)
    if final is None or final.kind != "presentation":
        return NO_VERDICT, "malformed_record"
    return state.decide(final)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="delegation_verify")
    parser.add_argument("case_dir")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        decision, reason = decide_dir(args.case_dir)
    except ValueError:
        decision, reason = NO_VERDICT, "malformed_record"
    sys.stdout.write(json.dumps({"decision": decision, "reason": reason}, sort_keys=True) + "\n")
    return 0 if decision == ACCEPT else 1


if __name__ == "__main__":
    raise SystemExit(main())
