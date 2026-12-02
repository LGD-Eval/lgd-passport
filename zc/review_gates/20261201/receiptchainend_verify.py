#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""receipt-chain-end/v1 — independent verifier (stdlib + `cryptography` for Ed25519).

Integrity of a prefix does not establish its end: whoever can edit the evidence needs
no key to cut the tail, and a cut chain is a valid prefix. Only two things bound the
end — a signed close of a run nothing resumes, or a head the consumer retained outside
the writer's reach.

Eight checks in a fixed order, then the end: verified / prefix / rejected, exit 0/3/1.

    python3 receiptchainend_verify.py <case.json> --json
"""
import hashlib
import json
import os
import re
import sys

GENESIS = "genesis"
ENDORSEMENT_DOMAIN = b"pipelock-rotation-endorsement-v1\x00"
OPEN_LABEL = "pipelock.receipt.session_open.v1"
RUN_SESSION = re.compile(r"^[^/\\]+\.run\.[0-9a-f]{32}$")
CHECKS = (
    "signature_invalid", "signer_untrusted", "chain_link_broken", "rotation_unendorsed",
    "close_binding_invalid", "head_missing", "head_position_mismatch", "head_not_final",
)


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hex_sig(value):
    if not isinstance(value, str) or not value.startswith("ed25519:"):
        return None
    try:
        return bytes.fromhex(value[len("ed25519:"):])
    except ValueError:
        return None


def ed25519_verify(pub, message, sig):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def receipt_verifies(receipt):
    sig = hex_sig(receipt.get("signature"))
    try:
        key = bytes.fromhex(str(receipt.get("signer_key", "")))
    except ValueError:
        return False
    if sig is None or len(key) != 32 or not isinstance(receipt.get("action_record"), dict):
        return False
    digest = hashlib.sha256(compact(receipt["action_record"])).digest()
    return ed25519_verify(key, digest, sig)


def endorsement_verifies(end):
    sig = hex_sig(end.get("endorsement"))
    try:
        key = bytes.fromhex(str(end.get("prior_signer_key", "")))
    except ValueError:
        return False
    if sig is None or len(key) != 32:
        return False
    body = {k: v for k, v in end.items() if k != "endorsement"}
    digest = hashlib.sha256(ENDORSEMENT_DOMAIN + compact(body)).digest()
    return ed25519_verify(key, digest, sig)


def session_open_genesis(payload):
    h = hashlib.sha256()

    def frame(b):
        h.update(len(b).to_bytes(8, "big"))
        h.update(b)

    for part in (OPEN_LABEL, payload.get("run_nonce", ""), payload.get("open_nonce", ""),
                 payload.get("recorder_session", ""), payload.get("policy_hash", ""),
                 payload.get("signer_key_epoch", "")):
        frame(str(part).encode())
    frame(max(int(payload.get("heartbeat_seconds", 0)), 0).to_bytes(8, "big"))
    for name in ("genesis_anchor_head", "genesis_anchor_log", "posture_capsule_sha256",
                 "containment_nonce", "contained_uid"):
        frame(str(payload.get(name, "")).encode())
    return "g1:" + h.hexdigest()


def control(record, kind):
    c = record.get("session_control")
    if not isinstance(c, dict) or c.get("kind") != kind:
        return None
    payload = c.get(kind[len("session_"):])
    return payload if isinstance(payload, dict) else None


class Walk:
    def __init__(self, receipts):
        self.receipts = receipts
        self.hashes = [sha(compact(r)) for r in receipts]
        self.links_hold = True
        self.boundaries = []
        self.closes_hold = True
        self.opens = {}
        self._walk()

    def _first(self, record):
        if record.get("chain_seq") != 0 or "key_transition" in record:
            return False
        prev = record.get("chain_prev_hash")
        if prev == GENESIS:
            return True
        opened = control(record, "session_open")
        return opened is not None and prev == session_open_genesis(opened) == opened.get("genesis_hash")

    def _walk(self):
        receipts = self.receipts
        if not receipts or not self._first(receipts[0]["action_record"]):
            self.links_hold = False
            return
        key, seq, count = receipts[0]["signer_key"], 0, 1
        self._lifecycle(0, count)
        for i in range(1, len(receipts)):
            record = receipts[i]["action_record"]
            marker = record.get("key_transition")
            if record.get("chain_prev_hash") != self.hashes[i - 1]:
                self.links_hold = False
                return
            if isinstance(marker, dict):
                if (record.get("chain_seq") != 0 or receipts[i]["signer_key"] == key
                        or marker.get("prior_signer_key") != key
                        or marker.get("prior_chain_seq") != seq
                        or marker.get("prior_chain_hash") != self.hashes[i - 1]):
                    self.links_hold = False
                    return
                self.boundaries.append((i - 1, i))
                key, seq, count = receipts[i]["signer_key"], 0, 1
            else:
                if receipts[i]["signer_key"] != key or record.get("chain_seq") != seq + 1:
                    self.links_hold = False
                    return
                seq, count = seq + 1, count + 1
            self._lifecycle(i, count)

    def _lifecycle(self, i, segment_count):
        record = self.receipts[i]["action_record"]
        opened = control(record, "session_open")
        if opened is not None:
            self.opens[str(opened.get("run_nonce"))] = {**opened, "_closed": False}
            return
        run = self.opens.get(str(record.get("run_nonce")))
        if run is not None and run["_closed"]:
            self.closes_hold = False
        closing = control(record, "session_close")
        if closing is None:
            return
        if (run is None or closing.get("run_nonce") != record.get("run_nonce")
                or closing.get("open_nonce") != run.get("open_nonce")
                or closing.get("root_hash") != self.hashes[i - 1]
                or closing.get("final_seq") != record.get("chain_seq")
                or closing.get("receipt_count") != segment_count):
            self.closes_hold = False
            return
        run["_closed"] = True


def endorsed(walk, endorsements, session):
    for tail, marker in walk.boundaries:
        prior, new = walk.receipts[tail], walk.receipts[marker]
        match = [e for e in endorsements if endorsement_verifies(e)
                 and e.get("session_id") == session
                 and e.get("prior_signer_key") == prior["signer_key"]
                 and e.get("prior_final_seq") == prior["action_record"].get("chain_seq")
                 and e.get("prior_tail_hash") == walk.hashes[tail]
                 and e.get("new_signer_key") == new["signer_key"]]
        if len(match) != 1:
            return False
    return True


def head_index(walk, head):
    if "receipt_hash" in head:
        return walk.hashes.index(head["receipt_hash"]) if head["receipt_hash"] in walk.hashes else None
    return len(walk.receipts) - 1


def position_holds(walk, head, index):
    receipt = walk.receipts[index]
    return all((
        "final_seq" not in head or head["final_seq"] == receipt["action_record"].get("chain_seq"),
        "segment_signer_key" not in head or head["segment_signer_key"] == receipt["signer_key"],
        "receipt_index" not in head or head["receipt_index"] in (index, index - len(walk.receipts)),
    ))


def first_failure(case, receipts, head, endorsements):
    walk = Walk(receipts)
    trust = case["trust"]
    index = head_index(walk, head) if head is not None else None
    failures = {
        "signature_invalid": lambda: not all(receipt_verifies(r) for r in receipts),
        "signer_untrusted": lambda: not receipts or receipts[0].get("signer_key") not in trust["root_keys"],
        "chain_link_broken": lambda: not walk.links_hold,
        "rotation_unendorsed": lambda: not endorsed(walk, endorsements, trust.get("session")),
        "close_binding_invalid": lambda: not walk.closes_hold,
        "head_missing": lambda: head is not None and index is None,
        "head_position_mismatch": lambda: head is not None and index is not None and not position_holds(walk, head, index),
        "head_not_final": lambda: head is not None and index is not None and head.get("kind") == "final" and index != len(receipts) - 1,
    }
    for name in CHECKS:
        try:
            if failures[name]():
                return name, walk, index
        except (KeyError, TypeError, ValueError, IndexError):
            return name, walk, index
    return None, walk, index


def end_proven_by_close(walk):
    if not walk.receipts:
        return False
    closing = control(walk.receipts[-1]["action_record"], "session_close")
    if closing is None:
        return False
    run = walk.opens.get(str(closing.get("run_nonce")))
    return run is not None and bool(RUN_SESSION.match(str(run.get("recorder_session", ""))))


def load(case_path):
    case = json.loads(open(case_path, "rb").read().decode("utf-8"))
    base = os.path.dirname(os.path.abspath(case_path))
    lines = [ln for ln in open(os.path.join(base, case["chain"]), "rb").read().split(b"\n") if ln]
    head = json.loads(open(os.path.join(base, case["head"]), "rb").read().decode("utf-8")) if "head" in case else None
    endorsements = [json.loads(open(os.path.join(base, n), "rb").read().decode("utf-8"))
                    for n in case["trust"].get("endorsements", [])]
    return case, lines, head, endorsements


def decide(case_path):
    case, lines, head, endorsements = load(case_path)
    receipts = [json.loads(ln) for ln in lines]
    failure, walk, index = first_failure(case, receipts, head, endorsements)
    if failure is not None:
        return "rejected", failure
    if end_proven_by_close(walk):
        return "verified", "end_proven_close"
    if (head is not None and head.get("kind") == "final" and "receipt_hash" in head
            and walk.hashes and head["receipt_hash"] == walk.hashes[-1]):
        return "verified", "end_proven_head"
    return "prefix", "end_unproven"


EXIT = {"verified": 0, "prefix": 3, "rejected": 1}


def main(argv):
    if len(argv) < 2:
        return 1
    decision, reason = decide(argv[1])
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return EXIT[decision]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
