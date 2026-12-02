#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent-change-admission/v1 — independent verifier (stdlib + `cryptography` for Ed25519).

One signed decision about whether a proposed change to an agent's harness was admitted,
with the evidence it names, judged under a pinned consumer policy.

Nine checks in fixed order, first failure named.

    python3 changeadmission_verify.py <case-dir>/case.json --json
    exit 0 supported, 1 contradicted/not_established, 2 no verdict
"""
import base64
import binascii
import hashlib
import json
import re
import sys
import os

SUPPORTED, CONTRADICTED, NOT_ESTABLISHED, NO_VERDICT = (
    "supported", "contradicted", "not_established", "no_verdict")
STATEMENT_V1 = "https://in-toto.io/Statement/v1"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
NAME = re.compile(r"^[^\x00-\x1f\x7f]{1,200}$")
MAX_ENVELOPE = 4 * 1024 * 1024
FIELDS = ("parent", "candidate", "candidate_digest", "evaluator",
          "evaluator.components.suite_file", "exceptions", "admitted", "checks",
          "corpus_digests", "report_digests")


class Refusal(Exception):
    def __init__(self, decision, reason):
        super().__init__(reason)
        self.decision, self.reason = decision, reason


def ed25519_verify(pub, message, sig):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def pae(payload_type, body):
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def b64(value):
    if not isinstance(value, str):
        raise Refusal(NO_VERDICT, "malformed_envelope")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise Refusal(NO_VERDICT, "malformed_envelope")


def parse_envelope(raw):
    if len(raw) > MAX_ENVELOPE:
        raise Refusal(NO_VERDICT, "malformed_envelope")
    try:
        doc = json.loads(raw)
    except (UnicodeDecodeError, ValueError):
        raise Refusal(NO_VERDICT, "malformed_envelope")
    if not isinstance(doc, dict):
        raise Refusal(NO_VERDICT, "malformed_envelope")
    pt, entries = doc.get("payloadType"), doc.get("signatures")
    if not isinstance(pt, str) or not pt:
        raise Refusal(NO_VERDICT, "malformed_envelope")
    if not isinstance(entries, list) or not entries:
        raise Refusal(NO_VERDICT, "malformed_envelope")
    sigs = []
    for e in entries:
        if not isinstance(e, dict) or not isinstance(e.get("keyid"), str):
            raise Refusal(NO_VERDICT, "malformed_envelope")
        sigs.append((e["keyid"], b64(e.get("sig"))))
    return pt, b64(doc.get("payload")), sigs


def signed_by(payload_type, body, sigs, trusted):
    message = pae(payload_type, body)
    named = False
    for kid, sig in sigs:
        key = trusted.get(kid)
        if key is None:
            continue
        named = True
        if ed25519_verify(key, message, sig):
            return
    raise Refusal(CONTRADICTED, "signature_invalid" if named else "untrusted_key")


def digest_map(value, nonempty):
    return (isinstance(value, dict) and (bool(value) or not nonempty)
            and all(isinstance(k, str) and NAME.fullmatch(k) and isinstance(v, str)
                    and HEX64.fullmatch(v) for k, v in value.items()))


def field_ok(field, d):
    value = d.get(field.split(".")[0])
    if field in ("parent", "candidate"):
        return isinstance(value, str) and bool(value)
    if field == "candidate_digest":
        return isinstance(value, str) and bool(HEX64.fullmatch(value))
    if field == "evaluator":
        return isinstance(value, dict) and isinstance(value.get("version"), str) and bool(value["version"])
    if field == "evaluator.components.suite_file":
        comp = value.get("components") if isinstance(value, dict) else None
        suite = comp.get("suite_file") if isinstance(comp, dict) else None
        return isinstance(suite, str) and bool(HEX64.fullmatch(suite))
    if field == "exceptions":
        return isinstance(value, list) and all(isinstance(e, str) for e in value)
    if field == "admitted":
        return isinstance(value, bool)
    if field == "checks":
        return isinstance(value, list) and all(
            isinstance(c, dict) and isinstance(c.get("name"), str)
            and isinstance(c.get("passed"), bool) for c in value)
    return digest_map(value, nonempty=field == "report_digests")


def carried(payload, carriage):
    if carriage != "dsse-intoto":
        return payload.get("predicateType"), payload
    if payload.get("_type") != STATEMENT_V1:
        raise Refusal(NOT_ESTABLISHED, "unsupported_statement_type")
    return payload.get("predicateType"), payload.get("predicate")


def subject_matches(payload, candidate):
    subjects = payload.get("subject")
    return isinstance(subjects, list) and any(
        isinstance(s, dict) and isinstance(s.get("digest"), dict)
        and s["digest"].get("sha256") == candidate for s in subjects)


def decision_object(payload, carriage, policy):
    if not isinstance(payload, dict):
        raise Refusal(NOT_ESTABLISHED, "payload_not_json_object")
    ptype, d = carried(payload, carriage)
    if ptype != policy["predicate_type"]:
        raise Refusal(NOT_ESTABLISHED, "unsupported_predicate")
    if not isinstance(d, dict):
        raise Refusal(NOT_ESTABLISHED, "payload_field_invalid:predicate")
    for field in FIELDS:
        if not field_ok(field, d):
            raise Refusal(NOT_ESTABLISHED, "payload_field_invalid:%s" % field)
    if carriage == "dsse-intoto" and not subject_matches(payload, d.get("candidate_digest")):
        raise Refusal(CONTRADICTED, "subject_digest_mismatch")
    return d


def gates(d, required):
    checks = [c for c in d.get("checks") or [] if isinstance(c, dict)]
    passed = {c.get("name"): c.get("passed") is True for c in checks}
    missing = [g for g in required if g not in passed]
    if missing:
        raise Refusal(NOT_ESTABLISHED, "gate_missing:%s" % missing[0])
    failed = [g for g in required if not passed.get(g, False)]
    if d.get("admitted") is True and failed:
        raise Refusal(CONTRADICTED, "admitted_with_failed_gate:%s" % failed[0])
    if d.get("admitted") is False and not failed:
        raise Refusal(CONTRADICTED, "rejected_with_all_gates_passed")


def reports(d, supplied, require):
    digests = d.get("report_digests")
    named = digests if isinstance(digests, dict) else {}
    unnamed = sorted(set(supplied) - set(named))
    if unnamed:
        raise Refusal(CONTRADICTED, "report_not_named:%s" % unnamed[0])
    for name in sorted(set(supplied) & set(named)):
        if hashlib.sha256(supplied[name]).hexdigest() != named[name]:
            raise Refusal(CONTRADICTED, "report_digest_mismatch:%s" % name)
    unverified = sorted(set(named) - set(supplied))
    if require and unverified:
        raise Refusal(NOT_ESTABLISHED, "report_not_supplied:%s" % unverified[0])


def judge(envelope, policy, carriage, supplied):
    trusted = {str(k): base64.b64decode(v) for k, v in policy["trusted_keys"].items()}
    try:
        pt, body, sigs = parse_envelope(envelope)
        if pt != policy["payload_type"]:
            raise Refusal(NOT_ESTABLISHED, "unsupported_payload_type")
        signed_by(pt, body, sigs, trusted)
        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, ValueError):
            payload = None
        d = decision_object(payload, carriage, policy)
        gates(d, list(policy["required_gates"]))
        reports(d, supplied, bool(policy["require_reports"]))
    except Refusal as stop:
        return {"decision": stop.decision, "reason": stop.reason}
    admitted = d.get("admitted") is True
    return {"decision": SUPPORTED,
            "reason": "admitted_receipt_verified" if admitted else "rejection_receipt_verified"}


def verify(case_path):
    case = json.loads(open(case_path, "rb").read().decode("utf-8"))
    base = os.path.dirname(case_path)
    supplied = {n: open(os.path.join(base, f), "rb").read() for n, f in case["reports"].items()}
    envelope = open(os.path.join(base, case["envelope"]), "rb").read()
    return judge(envelope, case["policy"], case["carriage"], supplied)


EXIT_FOR = {SUPPORTED: 0, CONTRADICTED: 1, NOT_ESTABLISHED: 1, NO_VERDICT: 2}


def main(argv):
    if len(argv) < 2:
        return 1
    answer = verify(argv[1])
    print(json.dumps(answer, separators=(",", ":"), sort_keys=True))
    return EXIT_FOR[answer["decision"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
