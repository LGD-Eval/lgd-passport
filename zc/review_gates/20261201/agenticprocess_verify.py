#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agentic-process-evidence/v0.1 — independent verifier (stdlib + `cryptography`).

One DSSE v1 envelope over an in-toto Statement v1 whose predicate records an agentic
process. The consumer policy pins the payload type, the predicate type and the keys.

Six checks in fixed order, first failure named.

    python3 agenticprocess_verify.py <case-dir>/case.json --json
    exit 0 supported, 1 contradicted/not_established, 2 no verdict
"""
import base64
import binascii
import json
import re
import sys
import os

SUPPORTED, CONTRADICTED, NOT_ESTABLISHED, NO_VERDICT = (
    "supported", "contradicted", "not_established", "no_verdict")
VERIFIED = "process_evidence_verified"
STATEMENT_V1 = "https://in-toto.io/Statement/v1"
MAX_ENVELOPE = 4 * 1024 * 1024
RESULTS = ("COMPLETED", "FAILED", "CANCELLED", "APPROVED", "REJECTED", "ALIGNED", "MISALIGNED")
TIMESTAMP = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?"
    r"(Z|[+-][0-9]{2}:[0-9]{2})$")
URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:[^\x00-\x20\x7f]+$")
HEX = re.compile(r"^[0-9a-f]+$")
DIGEST_LENGTHS = {"sha256": (64,), "sha512": (128,), "sha1": (40,), "gitCommit": (40, 64)}
FIELDS = ("createdAt", "createdBy", "subject", "predicate",
          "predicate.processType", "predicate.providers", "predicate.providers[].harness",
          "predicate.providers[].agent", "predicate.providers[].languageModels",
          "predicate.result", "predicate.owner", "predicate.startTimestamp",
          "predicate.endTimestamp", "predicate.traceId", "predicate.sessionsLogs",
          "predicate.tools", "predicate.contextArtifacts", "predicate.custom",
          "predicate.intents", "predicate.processSummary", "predicate.reviewers")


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


def pae(pt, body):
    t = pt.encode("utf-8")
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


def signed_by(pt, body, sigs, trusted):
    message = pae(pt, body)
    named = False
    for kid, sig in sigs:
        key = trusted.get(kid)
        if key is None:
            continue
        named = True
        if ed25519_verify(key, message, sig):
            return
    raise Refusal(CONTRADICTED, "signature_invalid" if named else "untrusted_key")


def text(v):
    return isinstance(v, str) and v != ""


def optional_text(d, key):
    return key not in d or text(d[key])


def timestamp(v):
    return isinstance(v, str) and bool(TIMESTAMP.fullmatch(v))


def uri(v):
    return isinstance(v, str) and bool(URI.fullmatch(v))


def digest_set(v):
    if not isinstance(v, dict) or not v:
        return False
    for alg, dig in v.items():
        if not text(dig):
            return False
        lengths = DIGEST_LENGTHS.get(alg)
        if lengths is not None and (len(dig) not in lengths or not HEX.fullmatch(dig)):
            return False
    return True


def descriptor(v):
    return isinstance(v, dict) and uri(v.get("uri")) and digest_set(v.get("digest"))


def objects(v, nonempty=False):
    if not isinstance(v, list) or (nonempty and not v):
        return None
    if not all(isinstance(i, dict) for i in v):
        return None
    return v


def strings(v):
    return isinstance(v, list) and all(isinstance(i, str) for i in v)


def providers(d):
    return objects(d.get("providers")) or []


def harness_ok(p):
    h = p.get("harness")
    return isinstance(h, dict) and text(h.get("name")) and text(h.get("version"))


def agent_ok(p):
    if "agent" not in p:
        return True
    a = p["agent"]
    return isinstance(a, dict) and all(optional_text(a, k) for k in ("id", "name", "version"))


def models_ok(p):
    if "languageModels" not in p:
        return True
    models = objects(p["languageModels"])
    return models is not None and all(optional_text(m, "inferenceProvider")
                                      and optional_text(m, "resolved") for m in models)


def tools_ok(v):
    tools = objects(v)
    return tools is not None and all(text(t.get("name")) and optional_text(t, "version")
                                     for t in tools)


def artifact_ok(a):
    has_uri, has_data = "uri" in a, "data" in a
    if has_uri == has_data:
        return False
    if has_uri and not uri(a["uri"]):
        return False
    if has_data and not isinstance(a["data"], str):
        return False
    if "digest" in a and not digest_set(a["digest"]):
        return False
    return "tags" not in a or strings(a["tags"])


def optional(d, key, ok):
    return key not in d or bool(ok(d[key]))


def field_ok(field, st):
    if field in ("createdAt", "createdBy", "subject", "predicate"):
        v = st.get(field)
        if field == "createdAt":
            return timestamp(v)
        if field == "createdBy":
            return text(v)
        if field == "subject":
            subs = objects(v, nonempty=True)
            return subs is not None and all(descriptor(s) for s in subs)
        return isinstance(v, dict)
    d = st.get("predicate")
    if not isinstance(d, dict):
        d = {}
    name = field[len("predicate."):]
    checks = {
        "processType": lambda: text(d.get("processType")),
        "providers": lambda: objects(d.get("providers"), nonempty=True) is not None,
        "providers[].harness": lambda: all(harness_ok(p) for p in providers(d)),
        "providers[].agent": lambda: all(agent_ok(p) for p in providers(d)),
        "providers[].languageModels": lambda: all(models_ok(p) for p in providers(d)),
        "result": lambda: d.get("result") in RESULTS,
        "owner": lambda: text(d.get("owner")),
        "startTimestamp": lambda: timestamp(d.get("startTimestamp")),
        "endTimestamp": lambda: timestamp(d.get("endTimestamp")),
        "traceId": lambda: optional_text(d, "traceId"),
        "sessionsLogs": lambda: optional(
            d, "sessionsLogs", lambda v: objects(v) is not None and all(descriptor(e) for e in v)),
        "tools": lambda: optional(d, "tools", tools_ok),
        "contextArtifacts": lambda: optional(
            d, "contextArtifacts",
            lambda v: objects(v) is not None and all(artifact_ok(a) for a in v)),
        "custom": lambda: optional(d, "custom", lambda v: isinstance(v, dict)),
        "intents": lambda: optional(d, "intents", strings),
        "processSummary": lambda: optional(d, "processSummary", lambda v: isinstance(v, str)),
        "reviewers": lambda: optional(d, "reviewers", strings),
    }
    return bool(checks[name]())


def statement(payload, policy):
    if not isinstance(payload, dict):
        raise Refusal(NOT_ESTABLISHED, "payload_not_json_object")
    if payload.get("_type") != STATEMENT_V1:
        raise Refusal(NOT_ESTABLISHED, "unsupported_statement_type")
    if payload.get("predicateType") != policy["predicate_type"]:
        raise Refusal(NOT_ESTABLISHED, "unsupported_predicate")
    for field in FIELDS:
        try:
            ok = field_ok(field, payload)
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            raise Refusal(NOT_ESTABLISHED, "field_invalid:%s" % field)


def judge(envelope, policy):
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
        statement(payload, policy)
    except Refusal as stop:
        return {"decision": stop.decision, "reason": stop.reason}
    return {"decision": SUPPORTED, "reason": VERIFIED}


def verify(case_path):
    case = json.loads(open(case_path, "rb").read().decode("utf-8"))
    base = os.path.dirname(case_path)
    envelope = open(os.path.join(base, case["envelope"]), "rb").read()
    return judge(envelope, case["policy"])


EXIT_FOR = {SUPPORTED: 0, CONTRADICTED: 1, NOT_ESTABLISHED: 1, NO_VERDICT: 2}


def main(argv):
    if len(argv) < 2:
        return 1
    answer = verify(argv[1])
    print(json.dumps(answer, separators=(",", ":"), sort_keys=True))
    return EXIT_FOR[answer["decision"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
