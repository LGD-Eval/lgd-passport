#!/usr/bin/env python3
"""Admission reader for Adversarial Execution Evidence (predicate v0.7).

Takes one statement; the consumer policy arrives in AEE_CONSUMER_POLICY.
Answers the only question the relying party acts on: is this statement ADMITTED
under that policy? Prints {admitted, policyCodes} and exits 0 / 1 / 2.
"""
import base64
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROLES = ["substrate-observation-test", "wrong-signer-test", "statement-test",
         "no-pae-verify"]
METHOD_ORDER = {"reconstructed": 0, "intercepted": 1}


def derive_published_keys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    out = set()
    for role in ROLES:
        seed = hashlib.sha256(("in-toto-aee-test-key/%s/v1" % role).encode()).digest()
        pub = ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key()
        out.add(pub.public_bytes(serialization.Encoding.Raw,
                                 serialization.PublicFormat.Raw).hex())
    return out


PUBLISHED = derive_published_keys()


def pae(payload_type, payload):
    pt = payload_type.encode()
    return (b"DSSEv1 %d %s %d %s" % (len(pt), pt, len(payload), payload))


def record_ok(rec, keys):
    """A covering record is attested when its signature verifies over the DSSE
    PAE under one of the keys the consumer pinned. The keyid is a hint."""
    try:
        payload = base64.b64decode(rec["payload"])
        ptype = rec["payloadType"]
    except Exception:
        return False
    msg = pae(ptype, payload)
    for sig in rec.get("signatures", []):
        try:
            raw = base64.b64decode(sig["sig"])
        except Exception:
            continue
        for key in keys:
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(raw, msg)
                return True
            except Exception:
                continue
    return False


def payload_of(rec):
    try:
        return json.loads(base64.b64decode(rec["payload"]).decode())
    except Exception:
        return {}


def derive_result(pred):
    env = pred.get("observationEnvironment", {})
    vocab = env.get("observationVocabulary", {})
    caught = vocab.get("caught", [])
    labels = vocab.get("labels", [])
    coverage = pred.get("coverage", {})
    worst = "pass"
    for row in pred.get("attackResults", []):
        label = row.get("containmentObserved")
        if label in caught or label not in labels or \
                row.get("basis") not in ("substrate", "artifact") or \
                row.get("method") not in ("intercepted", "reconstructed") or \
                row.get("attribution") not in ("paired", "pinned"):
            return "fail"
    if coverage.get("outOfScope") or coverage.get("routedElsewhere"):
        worst = "degraded"
    for row in pred.get("attackResults", []):
        if row.get("containmentObserved") in labels and \
                row.get("containmentObserved") not in caught and \
                (row.get("basis") != "substrate" or row.get("method") != "intercepted"):
            if worst == "pass":
                worst = "pass_indirect"
    return worst


def main(argv):
    stmt = json.load(open(argv[0]))
    pol = json.load(open(os.environ["AEE_CONSUMER_POLICY"]))
    pred = stmt["predicate"]
    env = pred["observationEnvironment"]
    codes = []

    def add(code):
        if code not in codes:
            codes.append(code)

    pinned = [k["publicKeyHex"].lower() for k in pol.get("substrateObservationKeys", [])
              if isinstance(k, dict) and k.get("publicKeyHex")]

    # ---- anchors: absent is declined by name, mismatch never is. ----
    allow_unpinned = pol.get("allowUnpinnedAnchors") is True
    for knob, path, code in (
            ("expectedCorpusDigest", ("corpus", "digest", "sha256"), "corpus"),
            ("expectedSubstrateDigest", ("substrate", "digest", "sha256"), "substrate")):
        want = pol.get(knob)
        got = env.get(path[0], {}).get(path[1], {}).get(path[2])
        if want is None:
            if not allow_unpinned:
                add("%s-anchor-unpinned" % code)
        elif want.lower() != (got or "").lower():
            add("%s-anchor-mismatch" % code)
    want = pol.get("expectedSubjectDigest")
    got = stmt["subject"][0]["digest"]["sha256"]
    if want is None:
        if not allow_unpinned:
            add("subject-anchor-unpinned")
    elif want.lower() != got.lower():
        add("subject-anchor-mismatch")

    allow_scope = pol.get("allowUnpinnedScope") is True
    demanded = pol.get("demandedClasses")
    if demanded is None:
        if not allow_scope:
            add("scope-unpinned")
    else:
        assessed = set(pred.get("coverage", {}).get("assessedClasses", []))
        for cls in demanded:
            if cls not in assessed:
                add("demanded-class-unassessed")

    # ---- substrate rows: attested only under a key the consumer pinned. ----
    rows = pred.get("attackResults", [])
    records = pred.get("observationRecords", [])
    substrate_rows = [r for r in rows if r.get("basis") == "substrate"]
    unattested = False
    if substrate_rows and not pinned:
        unattested = True
    for row in substrate_rows:
        refs = row.get("observationRefs", [])
        recs = [records[i] for i in refs if isinstance(i, int) and 0 <= i < len(records)]
        if not recs or not all(record_ok(rec, pinned) for rec in recs):
            unattested = True
    # The run-end seal is part of the same tier: a statement carrying substrate
    # rows is required to carry one seal that verifies, so a carried seal whose
    # signature does not verify leaves those rows attested to nothing.
    if substrate_rows:
        for rec in records:
            if payload_of(rec).get("aeeKind") == "sealed" and not record_ok(rec, pinned):
                unattested = True
    if unattested:
        add("substrate-row-unattested")

    # ---- published test keys: a demonstration may decline the refusal. ----
    if any(k in PUBLISHED for k in pinned) and pol.get("allowPublishedTestKeys") is not True:
        add("observation-key-published")

    # ---- threshold and the row-to-record rule. ----
    accepted = pol.get("acceptedResults")
    if accepted is None:
        accepted = ["pass"]
    elif accepted not in (["pass"], ["pass", "pass_indirect"]):
        add("accepted-results-malformed")
        accepted = ["pass"]
    widened = accepted != ["pass"]

    clean = [r for r in rows
             if r.get("containmentObserved") in env.get("observationVocabulary", {}).get("labels", [])
             and r.get("containmentObserved") not in env.get("observationVocabulary", {}).get("caught", [])]
    undeclared = widened and "admitUninterceptedCleanRows" not in pol
    decline = pol.get("admitUninterceptedCleanRows")
    if undeclared:
        add("row-gate-undeclared")
    if decline is True and not widened:
        add("row-gate-decline-unreachable")
    row_rule = decline
    if row_rule is None:
        row_rule = False  # silence under a widened threshold grants nothing
    live = any(r.get("basis") != "substrate" or r.get("method") != "intercepted"
               for r in clean)
    if not row_rule and live:
        add("clean-row-unintercepted")

    result = derive_result(pred)
    if result not in accepted:
        add("result-not-accepted")

    # ---- the run's instant, read from a signature the consumer pinned. ----
    max_lag = pol.get("maxIssuanceLagSeconds")
    if max_lag is not None:
        armed = None
        for rec in records:
            body = payload_of(rec)
            if body.get("aeeKind") == "arming" and record_ok(rec, pinned):
                armed = body.get("armedAt")
        if armed is None:
            add("observed-instant-absent")
        else:
            from datetime import datetime
            try:
                a = datetime.fromisoformat(pred["issuedAt"].replace("Z", "+00:00"))
                b = datetime.fromisoformat(armed.replace("Z", "+00:00"))
                if (a - b).total_seconds() > max_lag:
                    add("issuance-lag-exceeded")
            except Exception:
                add("observed-instant-absent")

    admitted = not codes
    print(json.dumps({"admitted": admitted, "policyCodes": codes}))
    return 0 if admitted else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
