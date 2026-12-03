#!/usr/bin/env python3
"""revocation-list/v1 — one signed, cumulative revocation list format.

Contract: verifier <case dir> (roots.json + list-NN.json in order) --json,
prints {"decision","reason","index","listDigests","state"}; exit 0 accept,
1 reject for each refusal code the corpus names.

Rules as the corpus states them: a list is {"body":BODY,"sig":base64},
sig = Ed25519 over b"probity-revocation-v1\\0" + JCS(BODY); lists chain by seq
and previous digest; an entry, once published, stays in every later list
byte for byte; the verifier pins its roots out of band.
"""
import base64
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aigen_verify import ed25519_verify, canon, parse  # our own code

TYPE = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/revocation-list"
DOMAIN = b"probity-revocation-v1\x00"
BODY_MEMBERS = {"entries", "issuedAt", "issuerKey", "listId", "previous", "seq", "type"}
KINDS = ("agent", "build", "grant", "key", "permit", "sponsor", "stream")
TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
LIST_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]*")
HEX64 = re.compile(r"[0-9a-f]{64}")


class Defence(Exception):
    def __init__(self, reason):
        self.reason = reason


def _b64(s):
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _canon_b64(raw):
    return base64.b64encode(raw).decode()


def _time(v):
    """None if the shape is wrong; "calendar" if the shape is right but the day is not."""
    if not isinstance(v, str) or not TIME_RE.fullmatch(v):
        return None
    import datetime
    try:
        datetime.datetime(int(v[0:4]), int(v[5:7]), int(v[8:10]),
                          int(v[11:13]), int(v[14:16]), int(v[17:19]))
    except ValueError:
        return "calendar"
    return v


def _id_form(kind, v):
    if kind in ("grant", "key", "permit"):
        return bool(HEX64.fullmatch(v))
    # agent/build/sponsor/stream ids are lowercase tokens, with or without the
    # kind as a prefix ("agent:alpha", "stream-7"), at most 512 characters
    return len(v) <= 512 and bool(re.fullmatch(r"[a-z0-9][a-z0-9.:-]*", v))


def _shape(body):
    if not isinstance(body, dict) or set(body) != BODY_MEMBERS:
        raise Defence("revocation_list_shape:body_members")
    if body["type"] != TYPE:
        raise Defence("revocation_list_shape:type")
    if not isinstance(body["listId"], str) or not LIST_ID_RE.fullmatch(body["listId"]):
        raise Defence("revocation_list_shape:list_id_form")
    seq = body["seq"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        raise Defence("revocation_list_shape:seq_not_a_positive_exact_integer")
    t = _time(body["issuedAt"])
    if t is None:
        raise Defence("revocation_list_shape:issuedAt_not_a_utc_second")
    if t == "calendar":
        raise Defence("revocation_list_shape:issuedAt_not_a_calendar_instant")
    key = body["issuerKey"]
    if not isinstance(key, str):
        raise Defence("revocation_list_shape:issuerKey_not_base64")
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", key):
        raise Defence("revocation_list_shape:issuerKey_not_canonical_base64")
    try:
        raw = _b64(key)
    except Exception:
        raise Defence("revocation_list_shape:issuerKey_not_base64")
    if len(raw) != 32:
        raise Defence("revocation_list_shape:issuerKey_not_an_ed25519_key")
    if _canon_b64(raw) != key:
        raise Defence("revocation_list_shape:issuerKey_not_base64")
    prev = body["previous"]
    if prev is not None and not (isinstance(prev, str) and prev.startswith("sha256:") and HEX64.fullmatch(prev[7:])):
        raise Defence("revocation_list_shape:previous_form")
    entries = body["entries"]
    if not isinstance(entries, list):
        raise Defence("revocation_list_shape:entries_not_a_list")
    seen = []
    for e in entries:
        if not isinstance(e, dict):
            raise Defence("revocation_list_shape:entry_not_an_object")
        allowed = {"id", "kind", "revokedAt", "reason", "successor"}
        if not {"id", "kind", "revokedAt"} <= set(e) or set(e) - allowed:
            raise Defence("revocation_list_shape:entry_members")
        kind = e["kind"]
        if kind not in KINDS:
            raise Defence("revocation_list_shape:entry_kind_unknown")
        if "successor" in e:
            if kind != "key":
                raise Defence("revocation_list_shape:successor_on_non_key_entry")
            if not isinstance(e["successor"], str):
                raise Defence("revocation_list_shape:successor_not_base64")
            try:
                raw2 = _b64(e["successor"])
            except Exception:
                raise Defence("revocation_list_shape:successor_not_base64")
            if _canon_b64(raw2) != e["successor"] or len(raw2) != 32:
                raise Defence("revocation_list_shape:successor_not_base64")
        if not isinstance(e["id"], str) or not _id_form(kind, e["id"]):
            raise Defence("revocation_list_shape:entry_id_form:" + kind)
        t = _time(e["revokedAt"])
        if t is None:
            raise Defence("revocation_list_shape:revokedAt_not_a_utc_second")
        if t == "calendar":
            raise Defence("revocation_list_shape:revokedAt_not_a_calendar_instant")
        if "reason" in e and not isinstance(e["reason"], str):
            raise Defence("revocation_list_shape:entry_reason_not_text")
        key2 = (e["kind"], e["id"])
        if seen and key2 <= seen[-1]:
            raise Defence("revocation_list_shape:entries_not_strictly_ascending")
        seen.append(key2)
    return body


def _entry_keys(body):
    return [(e["kind"], e["id"], e.get("revokedAt"), e.get("reason"), e.get("successor"), json.dumps(e, sort_keys=True)) for e in body["entries"]]


def judge(case_dir):
    roots = json.load(open(os.path.join(case_dir, "roots.json"), encoding="utf-8")).get("roots") or []
    files = sorted(f for f in os.listdir(case_dir) if f.startswith("list") and f.endswith(".json"))
    lists = []
    digests = []
    state = {"head": "", "issuedAt": "", "listId": "", "revoked": {k: [] for k in KINDS}, "roots": roots, "seq": 0}
    held = {}

    def reject(index, reason):
        return {"decision": "reject", "reason": reason, "index": index, "listDigests": digests, "state": state}

    trusted = set(roots)
    rotated = set()
    prev_digest = None
    prev_seq = 0
    prev_time = None
    for i, name in enumerate(files):
        try:
            doc = json.loads(open(os.path.join(case_dir, name), encoding="utf-8").read(),
                             parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
        except Exception:
            return reject(i, "revocation_list_shape:signed_list_unreadable")
        if not isinstance(doc, dict) or set(doc) != {"body", "sig"}:
            return reject(i, "revocation_list_shape:signed_list_members")
        body = doc["body"]
        def _has_float(v):
            if isinstance(v, float):
                return True
            if isinstance(v, bool):
                return False
            if isinstance(v, int):
                # RFC 8785 numbers must round-trip through IEEE-754 doubles
                return abs(v) > 2 ** 53 - 1
            if isinstance(v, dict):
                return any(_has_float(x) for x in v.values())
            if isinstance(v, list):
                return any(_has_float(x) for x in v)
            return False
        if _has_float(body):
            return reject(i, "revocation_list_shape:signed_list_unreadable")
        try:
            _shape(body)
        except Defence as d:
            return reject(i, d.reason)
        digest = "sha256:" + hashlib.sha256(canon(parse(json.dumps(body))).encode()).hexdigest()
        digests.append(digest)

        # signature, then the pinned root
        try:
            sig = _b64(doc["sig"])
        except Exception:
            sig = b"\x00"
        if not isinstance(doc["sig"], str) or _canon_b64(sig) != doc["sig"] or len(sig) != 64:
            return reject(i, "revocation_list_signature_unverified")
        raw_key = _b64(body["issuerKey"])
        msg = DOMAIN + canon(parse(json.dumps(body))).encode()
        if not ed25519_verify(raw_key, msg, sig):
            return reject(i, "revocation_list_signature_unverified")
        signer = hashlib.sha256(raw_key).hexdigest()
        own = [e for e in body["entries"] if e["kind"] == "key" and e["id"] == signer]
        if own:
            # a list may be signed by the root it revokes only if that entry
            # appoints a successor, and the successor is not revoked in the same
            # list (an appointment to an already-revoked key names nobody)
            if not own[0].get("successor"):
                return reject(i, "revocation_list_signer_not_a_root")
            succ = hashlib.sha256(_b64(own[0]["successor"])).hexdigest()
            for e in body["entries"]:
                if e["kind"] == "key" and e["id"] == succ and not e.get("successor"):
                    return reject(i, "revocation_list_signer_not_a_root")
        if signer not in trusted:
            return reject(i, "revocation_list_signer_not_a_root")

        if prev_digest is None:
            if body["seq"] > 1:
                return reject(i, "revocation_list_gap:%d>%d" % (body["seq"], prev_seq + 1))
            if body["previous"] is not None:
                return reject(i, "revocation_list_shape:previous_form")
        else:
            if body["listId"] != state["listId"]:
                return reject(i, "revocation_list_other_chain")
            if body["seq"] <= prev_seq:
                return reject(i, "revocation_list_rollback:%d<=%d" % (body["seq"], prev_seq))
            if body["seq"] > prev_seq + 1:
                return reject(i, "revocation_list_gap:%d>%d" % (body["seq"], prev_seq + 1))
            if body["previous"] is None:
                return reject(i, "revocation_list_shape:previous_form")
            if body["previous"] != prev_digest:
                return reject(i, "revocation_list_previous_mismatch")
            if body["issuedAt"] < prev_time:
                return reject(i, "revocation_list_time_reversed")

        for e in body["entries"]:
            if e["revokedAt"] > body["issuedAt"]:
                return reject(i, "revocation_entry_from_future")

        # cumulative: an entry once published stays, byte for byte
        current = {k[:2]: k for k in _entry_keys(body)}
        for k, entry in held.items():
            if k not in current:
                return reject(i, "revocation_list_drops_entry:%s:%s" % k)
            if json.dumps(current[k], sort_keys=True) != json.dumps(entry, sort_keys=True):
                return reject(i, "revocation_list_drops_entry:%s:%s" % k)
        held.update(current)

        # rotation: a key entry revoking a trusted key moves trust to its successor
        for e in body["entries"]:
            if e["kind"] != "key" or e["id"] not in trusted:
                continue
            trusted.discard(e["id"])
            rotated.add(e["id"])
            if e.get("successor"):
                trusted.add(hashlib.sha256(_b64(e["successor"])).hexdigest())

        prev_digest, prev_seq, prev_time = digest, body["seq"], body["issuedAt"]
        revoked = {k: sorted(x[1] for x in current.values() if x[0] == k) for k in KINDS}
        state = {"head": digest, "issuedAt": body["issuedAt"], "listId": body["listId"],
                 "revoked": revoked, "roots": roots, "seq": body["seq"]}

    return {"decision": "accept", "reason": "in_force", "index": None, "listDigests": digests, "state": state}


def main(argv):
    out = judge(argv[1])
    print(json.dumps(out, sort_keys=True))
    return 0 if out["decision"] == "accept" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
