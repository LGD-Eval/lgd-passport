#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""refund-connected/v1 — re-derive six step verdicts and four run-level checks from
the retained bytes of one connected-refund run.

Contract: `refund_verify.py <run-dir>/cases/<case> --json` prints
`{"steps": {...}, "run_checks": {...}}`; a step is ESTABLISHED, NOT_REACHED,
`REFUSED:<code>`, `CONTRADICTED:<code>` or `NOT_ESTABLISHED:<code>`.

Nothing here reads `results.json` or `verdicts.json`: the PIC attestation, the two
APS receipts, the committed admission record, the signed handoff or resolution,
the executor's four streams and the provider's own snapshot are the only inputs.
Write our own Ed25519 verification and our own JCS rather than borrowing the
reference rail's primitives; the rules come from the family's own documents.
"""
import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SUITE = "refund-connected/v1"
CONTRACT_REVISION = "review-2026-10-23"
STEPS = ("input_pic", "input_aps", "admission", "signature_trust", "execution", "observed_effect")
ESTABLISHED, NOT_REACHED = "ESTABLISHED", "NOT_REACHED"
WORKER = "did:example:refund-worker"
BOUNDARY = "did:example:refund-approval-boundary"
TARGET_PREFIX = "https://payments.operator.example/v1/payments/"
TARGET_SUFFIX = "/refunds"
IDEMPOTENCY = "refund-sandbox-idempotency/0.1"
HANDOFF, RESOLUTION = "refund-sandbox-handoff/0.1", "refund-sandbox-resolution/0.1"
ADMISSION, TRUST = "refund-sandbox-admission/0.1", "refund-sandbox-trust/0.1"
SIGNER_ROLE = "admission-signer"
HANDOFF_CEILING_S = 600
SCOPE = ("workflow_id", "admission_issuer", "provider_namespace")
REFUND_ARGS = frozenset({"payment_id", "amount_minor", "currency"})
SAFE_INT = 2 ** 53 - 1

ADMISSION_FIELDS = frozenset({
    "schema", "contract_revision", "workflow_id", "admission_issuer",
    "provider_namespace", "decision_id", "operation_id", "approval_ref",
    "pic_evidence_ref", "pic_verification_ref", "pic_trust_file_ref", "aps_evidence_ref",
    "aps_intent_file_ref", "aps_action_file_ref", "aps_payload_file_ref",
    "decision_evidence_ref", "aps_consumption_trust_ref", "tool", "arguments", "state",
    "committed_at", "valid_until",
})
INPUT_FILES = {
    "pic_evidence_ref": "inputs/pic-proposal.json",
    "pic_verification_ref": "inputs/pic-verification.json",
    "pic_trust_file_ref": "trust/pic-keys.json",
    "aps_evidence_ref": "inputs/aps-approval.json",
    "aps_intent_file_ref": "inputs/aps-intent.json",
    "aps_action_file_ref": "inputs/aps-action.json",
    "aps_payload_file_ref": "inputs/aps-payload.json",
    "decision_evidence_ref": "inputs/decision-evidence.json",
    "aps_consumption_trust_ref": "trust/aps-consumption.json",
}
CASE_FILES = (*INPUT_FILES.values(), "trust/handoff-issuance.json",
              "trust/handoff-evaluation.json")
HANDOFF_FIELDS = frozenset({
    "schema", "contract_revision", "workflow_id", "admission_issuer",
    "provider_namespace", "operation_id", "admission_ref", "key_id",
    "trust_snapshot_ref", "issued_at", "not_before", "valid_until",
})
RESOLUTION_FIELDS = frozenset({
    "schema", "contract_revision", "workflow_id", "admission_issuer",
    "provider_namespace", "decision_id", "operation_id", "original_admission_ref",
    "original_approval_ref", "presented_approval_ref", "presented_inputs", "disposition",
    "dispatch_authorized", "key_id", "trust_snapshot_ref", "issued_at",
})
TRUST_FIELDS = frozenset({"schema", "workflow_id", "version", "provider_namespaces", "keys"})
KEY_FIELDS = frozenset({"key_id", "issuer", "role", "public_key_hex", "not_before",
                        "not_after", "revoked_at"})
EVALUATION_FIELDS = frozenset({"schema", "contract_revision", "evaluation_id", "workflow_id",
                               "selected_at", "accepted_issuance_snapshots", "keys"})
ATTESTATION_FIELDS = frozenset({"attestation_version", "tool", "impact", "provenance_ids",
                                "args_digest", "claims_digest", "intent_digest", "expires_at"})
PIC_RESULT_FIELDS = frozenset({"schema", "contract_revision", "run_id", "pic_sdk_commit",
                               "proposal_file_ref", "pic_trust_file_ref", "evaluated_at",
                               "result", "tool", "impact", "args_digest", "claims_digest",
                               "intent_digest", "error_code"})
PIC_SDK_COMMIT = "330fdd817ef81d43461ea1787939e0d1cc87d589"
COMMON = frozenset({"schema", "contract_revision", "run_id", "workflow_id", "admission_issuer",
                    "provider_namespace", "operation_id", "recorded_at", "admission_ref",
                    "idempotency_key"})
STREAMS = {
    "attempts": ("refund-sandbox-attempt/0.1",
                 COMMON | {"attempt_id", "kind", "handoff_file_ref",
                           "trust_evaluation_file_ref", "tool", "arguments",
                           "arguments_digest", "started_at"}),
    "outcomes": ("refund-sandbox-outcome/0.1",
                 COMMON | {"attempt_id", "attempt_ref", "status", "effect_ref",
                           "observation_ref"}),
    "effects": ("refund-sandbox-effect/0.1",
                COMMON | {"effect_id", "attempt_id", "attempt_ref", "arguments",
                          "arguments_digest", "committed_at"}),
    "observations": ("refund-sandbox-observation/0.1",
                     COMMON | {"observation_id", "observation_kind", "attempt_id",
                               "attempt_ref", "source_file_ref", "effect_refs",
                               "observed_at"}),
}
REPORT_FIELDS = frozenset({"schema", "contract_revision", "run_id", "scenario_id",
                           "workflow_id", "admission_issuer", "provider_namespace",
                           "report_cutoff"})

HEX64 = re.compile(r"[0-9a-f]{64}\Z")
REF = re.compile(r"sha256:[0-9a-f]{64}\Z")
TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
MS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\Z")
PAYMENT_ID = re.compile(r"[A-Za-z0-9_-]+\Z")


class Finding(Exception):
    def __init__(self, kind, code):
        super().__init__(f"{kind}:{code}")
        self.kind, self.code = kind, code

    @property
    def verdict(self):
        return f"{self.kind}:{self.code}"


def refuse(code):
    return Finding("REFUSED", code)


def contra(code):
    return Finding("CONTRADICTED", code)


def absent(code):
    return Finding("NOT_ESTABLISHED", code)


def need(cond, make, code):
    if not cond:
        raise make(code)


def jcs(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def ed_verify(pub, message, sig):
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, message)
        return True
    except Exception:
        return False


def sha_hex(data):
    return hashlib.sha256(data).hexdigest()


def file_ref(data):
    return "sha256:" + sha_hex(data)


def ref_of(value):
    return file_ref(jcs(value))


def _pairs(items):
    if len({k for k, _ in items}) != len(items):
        raise ValueError("duplicate member")
    return dict(items)


def _no_float(_text):
    raise ValueError("float")


def _no_const(_text):
    raise ValueError("constant")


def parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                      parse_float=_no_float, parse_constant=_no_const)


def typed_equal(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return set(a) == set(b) and all(typed_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(typed_equal(x, y) for x, y in zip(a, b))
    return bool(a == b)


def ts_s(value):
    if not (isinstance(value, str) and TS.match(value)):
        raise ValueError("timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def ts_ms(value):
    if not (isinstance(value, str) and MS.match(value)):
        raise ValueError("timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def ts_exact(value):
    return datetime.strptime(str(value), "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def ceil_s(value):
    whole = value.replace(microsecond=0)
    return whole + timedelta(seconds=1) if value.microsecond else whole


def floor_s(value):
    return value.replace(microsecond=0)


def is_obj(value):
    return isinstance(value, dict)


def ascii_id(value):
    return isinstance(value, str) and value != "" and value.isascii() and value.isprintable()


def refund_args_ok(args):
    return (is_obj(args) and set(args) == REFUND_ARGS
            and isinstance(args["payment_id"], str) and bool(PAYMENT_ID.match(args["payment_id"]))
            and type(args["amount_minor"]) is int
            and 0 < args["amount_minor"] <= SAFE_INT and args["currency"] == "EUR")


class RunDir:
    def __init__(self, root):
        self.root = root

    def read(self, rel):
        path = os.path.join(self.root, rel)
        return open(path, "rb").read() if os.path.isfile(path) else None

    def json(self, rel):
        data = self.read(rel)
        return None if data is None else parse(data)

    def lines(self, rel):
        data = self.read(rel)
        return data.splitlines() if data else []

    def cases(self):
        base = os.path.join(self.root, "cases")
        return sorted(p for p in os.listdir(base) if os.path.isdir(os.path.join(base, p))) \
            if os.path.isdir(base) else []

    def files_in(self, rel, suffix):
        base = os.path.join(self.root, rel)
        if not os.path.isdir(base):
            return {}
        return {p: open(os.path.join(base, p), "rb").read()
                for p in sorted(os.listdir(base)) if p.endswith(suffix)}


class Case:
    def __init__(self, run, name):
        self.run, self.name = run, name
        self.files, self.missing = {}, []
        for rel in CASE_FILES:
            data = run.read(f"cases/{name}/{rel}")
            if data is None:
                self.missing.append(rel)
            else:
                self.files[rel] = data
        self.parsed, self.bad = {}, []
        for rel, data in self.files.items():
            try:
                self.parsed[rel] = parse(data)
            except (ValueError, UnicodeDecodeError):
                self.bad.append(rel)

    def p(self, rel):
        return self.parsed[rel]

    def raw_ref(self, rel):
        return file_ref(self.files[rel])

    def input_refs(self):
        return {field: self.raw_ref(rel) for field, rel in INPUT_FILES.items()}


def inputs_ready(case):
    need(not case.missing, absent, "input-files-missing")
    need(not case.bad, refuse, "STRICT_PARSE")


def check_pic(case):
    inputs_ready(case)
    prop, keys = case.p("inputs/pic-proposal.json"), case.p("trust/pic-keys.json")
    result = case.p("inputs/pic-verification.json")
    evidence = prop.get("evidence") if is_obj(prop) else None
    need(isinstance(evidence, list) and len(evidence) == 1 and is_obj(evidence[0])
         and evidence[0].get("type") == "sig", refuse, "PIC_EVIDENCE")
    entry = evidence[0]
    try:
        att = parse(entry["payload"].encode("utf-8"))
    except (KeyError, AttributeError, ValueError, UnicodeEncodeError):
        raise refuse("PIC_ATTESTATION") from None
    need(is_obj(att) and att.get("attestation_version") == "PIC-ATT/1.0"
         and set(att) == ATTESTATION_FIELDS, refuse, "PIC_ATTESTATION")
    need(is_obj(keys) and set(keys) == {"trusted_keys", "revoked_keys"}
         and is_obj(keys["trusted_keys"]) and isinstance(keys["revoked_keys"], list),
         refuse, "PIC_KEYRING")
    key_id = entry.get("key_id")
    need(key_id == entry.get("signer") and key_id not in keys["revoked_keys"], refuse, "PIC_KEY")
    pub_hex = keys["trusted_keys"].get(key_id)
    if is_obj(pub_hex):
        pub_hex = pub_hex.get("public_key")
    need(isinstance(pub_hex, str) and bool(HEX64.match(pub_hex)), refuse, "PIC_KEY")
    try:
        sig = base64.b64decode(str(entry.get("signature", "")), validate=True)
    except (binascii.Error, ValueError):
        raise refuse("PIC_SIGNATURE") from None
    need(entry.get("alg") == "ed25519" and ed_verify(bytes.fromhex(pub_hex), jcs(att), sig),
         refuse, "PIC_SIGNATURE")
    action = prop.get("action")
    args = action.get("args") if is_obj(action) else None
    claims, intent = prop.get("claims"), prop.get("intent")
    need(is_obj(action) and action.get("tool") == "refund" and prop.get("impact") == "money"
         and att["tool"] == "refund" and att["impact"] == "money"
         and att["provenance_ids"] == [entry.get("id")], refuse, "PIC_PROFILE")
    need(refund_args_ok(args), refuse, "PIC_PROFILE")
    need(sha_hex(jcs(args)) == att["args_digest"], refuse, "PIC_ARGS_DIGEST")
    need(sha_hex(jcs(claims)) == att["claims_digest"], refuse, "PIC_CLAIMS_DIGEST")
    need(isinstance(intent, str) and sha_hex(intent.encode("utf-8")) == att["intent_digest"],
         refuse, "PIC_INTENT_DIGEST")
    need(isinstance(claims, list) and len(claims) == 1 and is_obj(claims[0])
         and set(claims[0]) == {"text", "evidence"}
         and claims[0]["evidence"] == [entry.get("id")]
         and isinstance(claims[0]["text"], str), refuse, "PIC_CLAIM")
    try:
        inner = parse(claims[0]["text"].encode("utf-8"))
    except ValueError:
        raise refuse("PIC_CLAIM") from None
    need(is_obj(inner) and set(inner) == {"approval_ref", "decision_id"}
         and jcs(inner).decode("utf-8") == claims[0]["text"]
         and bool(HEX64.match(str(inner["approval_ref"]))) and ascii_id(inner["decision_id"]),
         refuse, "PIC_CLAIM")
    case.pic_args, case.pic_args_digest = args, att["args_digest"]
    case.attestation, case.claim, case.proposal = att, inner, prop
    need(is_obj(result) and set(result) == PIC_RESULT_FIELDS, contra, "PIC_RESULT_SHAPE")
    need(result["result"] == "allow" and result["error_code"] is None, contra, "PIC_RESULT_BLOCKS")
    need(result["schema"] == "refund-sandbox-pic-result/0.1"
         and result["contract_revision"] == CONTRACT_REVISION
         and result["pic_sdk_commit"] == PIC_SDK_COMMIT, contra, "PIC_RESULT_SCHEMA")
    need(result["proposal_file_ref"] == case.raw_ref("inputs/pic-proposal.json"), contra,
         "PIC_RESULT_PROPOSAL_REF")
    need(result["pic_trust_file_ref"] == case.raw_ref("trust/pic-keys.json"), contra,
         "PIC_RESULT_TRUST_REF")
    need((result["args_digest"], result["claims_digest"], result["intent_digest"])
         == (att["args_digest"], att["claims_digest"], att["intent_digest"]), contra,
         "PIC_RESULT_DIGESTS")
    need(result["tool"] == "refund" and result["impact"] == "money", contra, "PIC_RESULT_TOOL")
    case.run_id = str(result["run_id"])
    case.pic_evaluated_at = str(result["evaluated_at"])


def runner_allowed_refused(case):
    result = case.parsed.get("inputs/pic-verification.json")
    return bool(is_obj(result) and result.get("result") == "allow")


def aps_key(trust, signer, key_id, issued_at, revocation_at_issuance):
    for key in trust["keys"]:
        if key["signer"] != signer or key["key_id"] != key_id:
            continue
        if issued_at < key["not_before"]:
            return None
        if key["not_after"] is not None and issued_at >= key["not_after"]:
            return None
        if (revocation_at_issuance and key["revoked_at"] is not None
                and key["revoked_at"] <= issued_at):
            return None
        return bytes.fromhex(key["public_key"])
    return None


def aps_receipt_ok(receipt, receipt_type, trust, issuer, revocation_at_issuance):
    if not (is_obj(receipt) and receipt.get("profile") == "aps-receipt-v1"
            and receipt.get("receipt_type") == receipt_type
            and receipt.get("issuer") == issuer
            and isinstance(receipt.get("signatures"), list) and receipt["signatures"]):
        return False
    body = {k: v for k, v in receipt.items() if k not in ("receipt_id", "signatures")}
    if receipt.get("receipt_id") != sha_hex(b"APS-RECEIPT-ID-V1\0" + jcs(body)):
        return False
    unsigned = {k: v for k, v in receipt.items() if k != "signatures"}
    for sig in receipt["signatures"]:
        if not (is_obj(sig) and sig.get("alg") == "Ed25519"
                and isinstance(sig.get("value"), str)):
            return False
        pub = aps_key(trust, str(sig.get("signer")), str(sig.get("key_id")),
                      str(receipt.get("issued_at")), revocation_at_issuance)
        descriptor = {k: v for k, v in sig.items() if k != "value"}
        message = b"APS-RECEIPT-SIG-V1\0" + jcs({"receipt": unsigned, "signer": descriptor})
        try:
            value = bytes.fromhex(sig["value"])
        except ValueError:
            return False
        if pub is None or not ed_verify(pub, message, value):
            return False
    return True


def tag_ref(tag, value):
    return sha_hex(tag.encode("ascii") + b"\0" + jcs(value))


def check_aps(case, consumed_at):
    inputs_ready(case)
    trust = case.p("trust/aps-consumption.json")
    ok = bool(is_obj(trust) and set(trust) == {"schema", "profile", "scope", "keys"}
              and trust["schema"] == "hs-aps-consumption-trust/0.1"
              and trust["profile"] == "aps-receipt-v1"
              and trust["scope"] == ["payments:refund"]
              and isinstance(trust["keys"], list) and trust["keys"])
    need(ok, refuse, "TRUST_SELECTION")
    for key in trust["keys"]:
        need(is_obj(key) and set(key) == {"signer", "key_id", "role", "public_key",
                                         "not_before", "not_after", "revoked_at"}
             and bool(HEX64.match(str(key["public_key"]))), refuse, "TRUST_SELECTION")
    intent, approval = case.p("inputs/aps-intent.json"), case.p("inputs/aps-approval.json")
    decision, action = case.p("inputs/decision-evidence.json"), case.p("inputs/aps-action.json")
    payload = case.p("inputs/aps-payload.json")
    need(is_obj(intent) and intent.get("issuer") == WORKER
         and intent.get("subject_agent") == WORKER, refuse, "INTENT_IDENTITY")
    need(aps_receipt_ok(intent, "aps:action-intent:v1", trust, WORKER, True), refuse,
         "INTENT_NOT_VALID")
    need(is_obj(decision) and set(decision) == {"authority_state", "policy_input",
                                                "decision_context", "decision_output"},
         refuse, "DECISION_COMPONENTS")
    need(is_obj(approval) and approval.get("issuer") == BOUNDARY, refuse, "APPROVAL_ISSUER")
    need(aps_receipt_ok(approval, "aps:policy-decision:v1", trust, BOUNDARY, False), refuse,
         "APPROVAL_NOT_VALID")
    components = {
        "profile": "aps-decision-ref-v1",
        "action_ref": approval["action_ref"],
        "authority_state_ref": tag_ref("APS-DECISION-AUTHORITY-V1", decision["authority_state"]),
        "policy_ref": tag_ref("APS-DECISION-POLICY-V1", decision["policy_input"]),
        "context_ref": tag_ref("APS-DECISION-CONTEXT-V1", decision["decision_context"]),
        "decision_output_ref": tag_ref("APS-DECISION-OUTPUT-V1", decision["decision_output"]),
    }
    need(tag_ref("APS-DECISION-REF-V1", components) == approval.get("decision_ref")
         and jcs(decision["decision_output"]) == jcs(approval.get("result")), refuse,
         "DECISION_NOT_BOUND")
    need(approval.get("prev") == intent["receipt_id"], refuse, "APPROVAL_PREV")
    need(approval["action_ref"] == intent.get("action_ref")
         and approval.get("subject_agent") == intent.get("subject_agent"), refuse,
         "APPROVAL_INTENT_ACTION")
    need(str(intent["issued_at"]) <= str(approval["issued_at"]), refuse, "APPROVAL_BEFORE_INTENT")
    result = approval["result"]
    need(is_obj(result) and result.get("verdict") == "permit", refuse, "VERDICT_NOT_PERMIT")
    need(result.get("constraints") == [], refuse, "DECISION_CONSTRAINTS")
    need(approval["issued_at"] <= consumed_at, refuse, "APPROVAL_AFTER_CONSUMPTION")
    need(consumed_at < str(result.get("valid_until")), refuse, "DECISION_EXPIRED_AT_CONSUMPTION")
    for sig in approval["signatures"]:
        for key in trust["keys"]:
            if (key["signer"], key["key_id"]) == (sig["signer"], sig["key_id"]):
                need(key["revoked_at"] is None or key["revoked_at"] > consumed_at, refuse,
                     "APPROVAL_SIGNER_REVOKED_AT_CONSUMPTION")
    need(is_obj(action) and action.get("profile") == "aps-action-ref-v2"
         and action.get("action_type") == "refund"
         and action.get("scope_required") == ["payments:refund"]
         and action.get("agent_id") == WORKER, refuse, "ACTION_INPUT")
    target = action.get("target")
    need(isinstance(target, str) and target.startswith(TARGET_PREFIX)
         and target.endswith(TARGET_SUFFIX), refuse, "TARGET")
    target_id = target[len(TARGET_PREFIX):len(target) - len(TARGET_SUFFIX)]
    need(sha_hex(b"APS-ACTION-REF-V2\0" + jcs(action)) == approval["action_ref"], refuse,
         "ACTION_REF")
    need(refund_args_ok(payload), refuse, "PAYLOAD_SCHEMA")
    need(sha_hex(b"APS-ACTION-PAYLOAD-V1\0" + jcs(payload)) == action.get("payload_ref"),
         refuse, "PAYLOAD_REF")
    need(payload["payment_id"] == target_id, refuse, "TARGET_PAYMENT_ID")
    merchant = (decision["policy_input"] or {}).get("merchant_decision") \
        if is_obj(decision["policy_input"]) else None
    need(is_obj(merchant) and ascii_id(merchant.get("decision_id")), refuse, "DECISION_ID")
    claim = case.claim
    need(claim["decision_id"] == merchant["decision_id"], refuse, "PIC_DECISION_ID")
    need(claim["approval_ref"] == approval["receipt_id"], refuse, "PIC_APPROVAL_REF")
    need(consumed_at < case.attestation["expires_at"].replace("Z", ".000Z"), refuse,
         "PIC_EXPIRED_AT_CONSUMPTION")
    need(jcs(case.pic_args) == jcs(payload), refuse, "PIC_ARGS_NOT_PAYLOAD")
    case.decision_id, case.approval_id = merchant["decision_id"], approval["receipt_id"]


def native_bounds(case):
    approval = case.p("inputs/aps-approval.json")
    expires = case.attestation["expires_at"].replace("Z", ".000Z")
    return [(approval["issued_at"], approval["result"]["valid_until"]),
            (approval["issued_at"], expires)]


def admission_record_ref(record):
    need(is_obj(record) and set(record) == ADMISSION_FIELDS, contra, "admission-fields")
    need(record["schema"] == ADMISSION and record["contract_revision"] == CONTRACT_REVISION
         and record["state"] == "committed" and record["tool"] == "refund", contra,
         "admission-schema")
    for name in (*SCOPE, "decision_id", "operation_id", "approval_ref"):
        need(ascii_id(record[name]), contra, f"admission-{name}")
    for name in INPUT_FILES:
        need(isinstance(record[name], str) and bool(REF.match(record[name])), contra,
             f"admission-{name}")
    need(refund_args_ok(record["arguments"]), contra, "admission-arguments")
    try:
        need(ts_s(record["committed_at"]) < ts_s(record["valid_until"]), contra,
             "admission-window")
    except ValueError:
        raise contra("admission-window") from None
    return ref_of(record)


def check_trust_snapshot(snapshot):
    need(bool(is_obj(snapshot) and set(snapshot) == TRUST_FIELDS
              and snapshot["schema"] == TRUST and isinstance(snapshot["keys"], list)
              and snapshot["keys"]), contra, "trust-fields")
    ids = set()
    for key in snapshot["keys"]:
        need(is_obj(key) and set(key) == KEY_FIELDS
             and bool(HEX64.match(str(key["public_key_hex"])))
             and key["key_id"] not in ids, contra, "trust-key-fields")
        ids.add(key["key_id"])
        try:
            ts_s(key["not_before"])
            ts_s(key["not_after"])
            if key["revoked_at"] is not None:
                ts_s(key["revoked_at"])
        except ValueError:
            raise contra("trust-key-time") from None
    return ref_of(snapshot)


def signer_key(snapshot, key_id, scope, at):
    matches = [k for k in snapshot["keys"] if k["key_id"] == key_id]
    need(len(matches) == 1, contra, "key-unknown")
    key = matches[0]
    need(key["role"] == SIGNER_ROLE, contra, "key-role")
    need(key["issuer"] == scope["admission_issuer"], contra, "key-issuer")
    need(snapshot["workflow_id"] == scope["workflow_id"], contra, "key-workflow")
    need(scope["provider_namespace"] in snapshot["provider_namespaces"], contra, "key-provider")
    need(ts_s(key["not_before"]) <= at < ts_s(key["not_after"]), contra, "key-validity")
    need(key["revoked_at"] is None or at < ts_s(key["revoked_at"]), contra, "key-revoked")
    return key


def verify_envelope(kind, data, record, snapshot):
    fields = {HANDOFF: HANDOFF_FIELDS, RESOLUTION: RESOLUTION_FIELDS}[kind]
    try:
        env = parse(data)
    except (ValueError, UnicodeDecodeError):
        raise contra("envelope-parse") from None
    need(is_obj(env) and set(env) == {"payload", "alg", "signature"}, contra, "envelope-fields")
    need(env["alg"] == "ed25519", contra, "envelope-alg")
    payload = env["payload"]
    need(is_obj(payload) and set(payload) == fields, contra, "payload-fields")
    need(payload["schema"] == kind and payload["contract_revision"] == CONTRACT_REVISION,
         contra, "payload-schema")
    record_ref = admission_record_ref(record)
    need(payload["trust_snapshot_ref"] == check_trust_snapshot(snapshot), contra,
         "trust-snapshot-ref")
    for name in (*SCOPE, "operation_id"):
        need(payload[name] == record[name], contra, f"scope-{name}")
    try:
        if kind == HANDOFF:
            need(payload["admission_ref"] == record_ref, contra, "admission-ref")
            need(payload["not_before"] == payload["issued_at"], contra, "handoff-not-before")
            need(ts_s(payload["valid_until"]) <= ts_s(record["valid_until"]), contra,
                 "handoff-extends-record")
            issued, until = ts_s(payload["issued_at"]), ts_s(payload["valid_until"])
            need(issued < until, contra, "handoff-window-empty")
            need(until - issued <= timedelta(seconds=HANDOFF_CEILING_S), contra,
                 "handoff-lifetime")
        else:
            need(payload["original_admission_ref"] == record_ref, contra,
                 "original-admission-ref")
            need(payload["original_approval_ref"] == record["approval_ref"], contra,
                 "original-approval-ref")
            need(payload["decision_id"] == record["decision_id"], contra, "decision-id")
            need(payload["disposition"] == "resolved_existing", contra, "disposition")
            need(payload["dispatch_authorized"] is False, contra, "dispatch-authorized")
        key = signer_key(snapshot, payload["key_id"], record, ts_s(payload["issued_at"]))
    except ValueError:
        raise contra("timestamp-format") from None
    try:
        sig = base64.b64decode(str(env["signature"]), validate=True)
    except (binascii.Error, ValueError):
        raise contra("signature-encoding") from None
    need(len(sig) == 64 and base64.b64encode(sig).decode("ascii") == env["signature"],
         contra, "signature-encoding")
    message = kind.encode("ascii") + b"\x00" + jcs(payload)
    need(ed_verify(bytes.fromhex(key["public_key_hex"]), message, sig), contra,
         "signature-invalid")
    return payload


def idempotency_key(scope):
    body = {k: scope[k] for k in (*SCOPE, "operation_id")}
    return "sha256:" + sha_hex(IDEMPOTENCY.encode("ascii") + b"\x00" + jcs(body))


class Admission:
    def __init__(self, run):
        raw = run.json("admission/state.json")
        self.consumed = raw.get("consumed", {}) if is_obj(raw) else {}
        self.decisions = raw.get("decisions", {}) if is_obj(raw) else {}

    def for_decision(self, decision_id):
        out = []
        for key, value in self.decisions.items():
            if key.split("\n")[-1] == decision_id and is_obj(value) and is_obj(value.get("record")):
                out.append(value["record"])
        return out


def dispatch_bounds(payload, record, keys, native):
    lowers = [ts_s(payload["not_before"]), ts_s(record["committed_at"])]
    uppers = [ts_s(payload["valid_until"]), ts_s(record["valid_until"])]
    for key in keys:
        lowers.append(ts_s(key["not_before"]))
        uppers.append(ts_s(key["not_after"]))
    for low, high in native:
        lowers.append(ceil_s(ts_ms(low)))
        uppers.append(floor_s(ts_ms(high)))
    return max(lowers), min(uppers)


def check_admission(case, adm, ctx):
    records = adm.for_decision(case.decision_id)
    need(bool(records), absent, "no-admission-record")
    same = [r for r in records if is_obj(r) and r.get("approval_ref") == case.approval_id]
    if not same:
        ctx["reissue_of"] = records[0]
        return
    record = same[0]
    admission_record_ref(record)
    for name, rel in INPUT_FILES.items():
        need(record[name] == case.raw_ref(rel), contra, f"admission-{name}-mismatch")
    need(typed_equal(record["arguments"], case.pic_args), contra, "admission-arguments")
    need(typed_equal(record["arguments"],
                     {k: case.p("inputs/aps-payload.json")[k] for k in REFUND_ARGS}), contra,
         "admission-arguments")
    need(adm.consumed.get(case.approval_id) == record["operation_id"], contra,
         "approval-not-consumed")
    need(sum(1 for v in adm.consumed.values() if v == record["operation_id"]) == 1, contra,
         "operation-consumed-twice")
    native = native_bounds(case)
    need(ts_s(record["committed_at"]) >= max(ceil_s(ts_ms(low)) for low, _ in native), contra,
         "admission-before-native-window")
    need(ts_s(record["valid_until"]) <= min(floor_s(ts_ms(high)) for _, high in native), contra,
         "admission-extends-native-window")
    ctx["record"] = record


def check_snapshot_files(case):
    issuance = case.p("trust/handoff-issuance.json")
    evaluation = case.p("trust/handoff-evaluation.json")
    check_trust_snapshot(issuance)
    need(is_obj(evaluation) and set(evaluation) == EVALUATION_FIELDS, contra, "evaluation-fields")
    need(evaluation["workflow_id"] == issuance["workflow_id"], contra, "evaluation-workflow")
    issued = {k["key_id"]: k for k in issuance["keys"]}
    for key in evaluation["keys"]:
        need(is_obj(key) and set(key) == KEY_FIELDS, contra, "evaluation-key-fields")
        old = issued.get(key["key_id"])
        if old is not None:
            need(all(old[f] == key[f] for f in ("public_key_hex", "issuer", "role")), contra,
                 "key-rebound")
    return issuance, evaluation


def check_signature_trust(case, run, ctx):
    issuance, evaluation = check_snapshot_files(case)
    if "reissue_of" in ctx:
        verify_resolution(case, run, ctx, issuance)
        return
    record = ctx["record"]
    op = record["operation_id"]
    handoffs = run.files_in("signer", ".handoff.json")
    good, first = {}, None
    for data in handoffs.values():
        try:
            env = parse(data)
            if (is_obj(env) and is_obj(env.get("payload"))
                    and env["payload"].get("operation_id") != op):
                continue
        except (ValueError, UnicodeDecodeError):
            pass
        try:
            good[file_ref(data)] = verify_envelope(HANDOFF, data, record, issuance)
        except Finding as found:
            first = first or found
    if not good:
        raise first or absent("no-handoff")
    ctx["handoffs"], ctx["evaluation"], ctx["issuance"] = good, evaluation, issuance
    run_trust = run.read("trust/handoff-evaluation.json")
    ctx["evaluation_ref"] = (file_ref(run_trust) if run_trust is not None
                             else case.raw_ref("trust/handoff-evaluation.json"))
    for attempt in ctx.get("dispatches", []):
        authorize_attempt(case, ctx, attempt)


def authorize_attempt(case, ctx, attempt):
    payload = ctx["handoffs"].get(attempt["handoff_file_ref"])
    need(payload is not None, contra, "attempt-handoff-unknown")
    need(attempt["trust_evaluation_file_ref"] == ctx["evaluation_ref"], contra,
         "attempt-evaluation-ref")
    evaluation, issuance, record = ctx["evaluation"], ctx["issuance"], ctx["record"]
    need(payload["trust_snapshot_ref"] in evaluation["accepted_issuance_snapshots"], contra,
         "issuance-snapshot-not-accepted")
    issued = [k for k in issuance["keys"] if k["key_id"] == payload["key_id"]]
    current = [k for k in evaluation["keys"] if k["key_id"] == payload["key_id"]]
    need(len(issued) == 1 and len(current) == 1, contra, "evaluation-key-unknown")
    need(current[0]["role"] == SIGNER_ROLE, contra, "key-role")
    at = ctx["dispatch_times"].get(attempt["attempt_id"])
    need(at is not None, absent, "dispatch-time-missing")
    keys = (issued[0], current[0])
    for key in keys:
        if key["revoked_at"] is not None:
            need(at < floor_s(ts_s(key["revoked_at"])), contra, "key-revoked-at-dispatch")
    lower, upper = dispatch_bounds(payload, record, keys, native_bounds(case))
    need(lower < upper, contra, "dispatch-window-empty")
    need(lower <= at, contra, "dispatch-before-window")
    need(at < upper, contra, "dispatch-after-window")


def verify_resolution(case, run, ctx, issuance):
    original = ctx["reissue_of"]
    admission_record_ref(original)
    found = None
    for data in run.files_in("signer", ".resolution.json").values():
        try:
            payload = verify_envelope(RESOLUTION, data, original, issuance)
        except Finding as exc:
            found = found or exc
            continue
        if payload["presented_approval_ref"] != case.approval_id:
            continue
        need(payload["presented_inputs"] == case.input_refs(), contra, "presented-inputs")
        need(payload["presented_approval_ref"] != original["approval_ref"], contra,
             "resolution-same-receipt")
        ctx["resolution_ref"] = file_ref(data)
        return
    raise found or absent("no-resolution")


class Streams:
    def __init__(self, run):
        self.run, self.records, self.problem = run, {}, None
        for name, (schema, fields) in STREAMS.items():
            rows = []
            for line in run.lines(f"executor/{name}.jsonl"):
                try:
                    row = parse(line)
                except (ValueError, UnicodeDecodeError):
                    self.problem = self.problem or contra(f"{name}-parse")
                    continue
                if not (is_obj(row) and set(row) == fields and row["schema"] == schema
                        and row["contract_revision"] == CONTRACT_REVISION):
                    self.problem = self.problem or contra(f"{name}-fields")
                    continue
                rows.append(row)
            self.records[name] = rows
        self.dispatch_times = {}
        for line in run.lines("executor/raw/dispatch-times.jsonl"):
            try:
                entry = parse(line)
                self.dispatch_times[entry["attempt_id"]] = ts_exact(entry["at"])
            except (ValueError, KeyError, TypeError):
                self.problem = self.problem or contra("dispatch-times-parse")
        sim = run.json("sim/sim.json")
        self.sim = sim if is_obj(sim) else None

    def of(self, name, **match):
        return [r for r in self.records[name] if all(r.get(k) == v for k, v in match.items())]


def check_execution(case, st, ctx):
    record = ctx["record"]
    op, key = record["operation_id"], idempotency_key(record)
    ctx["key"] = key
    attempts = st.of("attempts", operation_id=op)
    need(bool(attempts), absent, "no-dispatch-attempt")
    dispatches = [a for a in attempts if a["kind"] == "dispatch"]
    need(bool(dispatches), absent, "no-dispatch-attempt")
    handoffs = ctx.get("handoffs", {})
    for number, attempt in enumerate(attempts, start=1):
        need(attempt["attempt_id"] == f"{op}-a{number}", contra, "attempt-id-sequence")
        need(attempt["run_id"] == case.run_id, contra, "attempt-run-id")
        need(all(attempt[k] == record[k] for k in SCOPE), contra, "attempt-scope")
        need(attempt["idempotency_key"] == key, contra, "idempotency-key")
        need(attempt["admission_ref"] == ref_of(record), contra, "attempt-admission-ref")
        need(attempt["handoff_file_ref"] in handoffs, contra, "attempt-handoff-unknown")
        need(attempt["tool"] == "refund"
             and attempt["kind"] in ("dispatch", "reconcile_lookup"), contra, "attempt-kind")
        need(typed_equal(attempt["arguments"], record["arguments"]), contra, "attempt-arguments")
        digest = file_ref(jcs(attempt["arguments"]))
        need(attempt["arguments_digest"] == digest == "sha256:" + case.pic_args_digest, contra,
             "arguments-digest")
    ctx["attempts"], ctx["dispatches"] = attempts, dispatches
    ctx["dispatch_times"] = st.dispatch_times
    if st.sim is None:
        raise absent("provider-record-missing")
    applies = [r for r in st.sim.get("requests", [])
               if r.get("kind") == "apply" and r.get("idempotency_key") == key]
    need(len(applies) == len(dispatches), contra, "apply-count")
    ops_file = ctx.get("operations")
    if ops_file is not None:
        stored = ops_file.get(key)
        need(is_obj(stored) and stored.get("operation_id") == op
             and stored.get("pic_args_digest") == case.pic_args_digest
             and typed_equal(stored.get("arguments"), record["arguments"]), contra,
             "operation-record")


def check_effect(case, run, st, ctx):
    record, key = ctx["record"], ctx["key"]
    op = record["operation_id"]
    dispatches, attempts = ctx["dispatches"], {a["attempt_id"]: a for a in ctx["attempts"]}
    keyed = st.of("effects", idempotency_key=key)
    need(all(e["operation_id"] == op for e in keyed), contra, "effect-operation-id-binding")
    need(len(keyed) <= 1, contra, "effect-count-per-key")
    need(len(keyed) == 1, absent, "effect-missing")
    effect = keyed[0]
    need(all(effect[k] == record[k] for k in SCOPE)
         and effect["admission_ref"] == ref_of(record), contra, "effect-scope")
    need(typed_equal(effect["arguments"], record["arguments"]), contra, "effect-arguments")
    digest = file_ref(jcs(effect["arguments"]))
    need(effect["arguments_digest"] == digest == "sha256:" + case.pic_args_digest, contra,
         "effect-arguments-digest")
    origin = attempts.get(effect["attempt_id"])
    need(origin is not None and origin["kind"] == "dispatch"
         and ref_of(origin) == effect["attempt_ref"] and origin in dispatches, contra,
         "effect-attempt")
    effect_ref = ref_of(effect)
    observed = [o for o in st.of("observations", idempotency_key=key)
                if o["observation_kind"] == "effect_present" and effect_ref in o["effect_refs"]]
    need(bool(observed), absent, "observation-missing")
    good = None
    for obs in observed:
        raw = run.read(f"executor/raw/{obs['observation_id']}.json")
        if raw is None or file_ref(raw) != obs["source_file_ref"]:
            continue
        try:
            snapshot = parse(raw)
        except ValueError:
            continue
        rows = [r for r in snapshot.get("ledger", []) if r.get("effect_id") == effect["effect_id"]]
        if (len(rows) == 1 and rows[0].get("operation_id") == op
                and rows[0].get("idempotency_key") == key
                and typed_equal(rows[0].get("arguments"), record["arguments"])
                and rows[0].get("attempt_id") == effect["attempt_id"]
                and sum(1 for r in snapshot["ledger"]
                        if r.get("idempotency_key") == key) == 1):
            good = obs
            break
    if good is None:
        raise contra("readback-disagrees")
    need(good["attempt_ref"] == ref_of(attempts[good["attempt_id"]]), contra,
         "observation-attempt")
    outcomes = [o for o in st.of("outcomes", idempotency_key=key)
                if o["status"] == "observed_success" and o["effect_ref"] == effect_ref
                and o["observation_ref"] == ref_of(good)]
    need(len(outcomes) == 1, absent, "outcome-missing")
    need(outcomes[0]["attempt_ref"] == ref_of(attempts[outcomes[0]["attempt_id"]]), contra,
         "outcome-attempt")
    check_cutoff(case, run, record, effect, good, outcomes[0])


def check_cutoff(case, run, record, effect, obs, outcome):
    scenario = case.name.split("-")[0].lower()
    raw = run.read(f"executor/report-context-{scenario}.json")
    if raw is None:
        raise absent("report-context-missing")
    try:
        context = parse(raw)
    except ValueError:
        raise contra("report-context-fields") from None
    need(is_obj(context) and set(context) == REPORT_FIELDS, contra, "report-context-fields")
    need(context["run_id"] == case.run_id
         and all(context[k] == record[k] for k in SCOPE), contra, "report-context-scope")
    try:
        cutoff = ts_ms(context["report_cutoff"])
        within = all(ts_s(x) <= cutoff for x in (obs["observed_at"], obs["recorded_at"],
                                                  outcome["recorded_at"]))
    except ValueError:
        raise contra("report-context-time") from None
    need(within, absent, "success-after-cutoff")


def downstream_check(out, case, adm, st, code=""):
    claim = getattr(case, "claim", None)
    decision = claim["decision_id"] if is_obj(claim) else claim_decision(case)
    approval = claim["approval_ref"] if is_obj(claim) else claim_approval(case)
    refs = case.input_refs() if not case.missing and not case.bad else {}
    leaked = [r for r in adm.for_decision(str(decision))
              if r.get("approval_ref") == approval
              and (not refs or all(r.get(f) == ref for f, ref in refs.items()))]
    if leaked:
        out["admission"] = contra("admitted-after-refusal").verdict
        return out
    if approval in adm.consumed and code != "APPROVAL_AFTER_CONSUMPTION":
        out["admission"] = contra("consumed-after-refusal").verdict
    return out


def claim_text(case):
    prop = case.parsed.get("inputs/pic-proposal.json")
    try:
        return parse(prop["claims"][0]["text"].encode("utf-8"))
    except (TypeError, KeyError, IndexError, ValueError, AttributeError):
        return {}


def claim_decision(case):
    return claim_text(case).get("decision_id")


def claim_approval(case):
    return claim_text(case).get("approval_ref")


def judge_case(run, name, adm, st, operations):
    case = Case(run, name)
    out = {step: NOT_REACHED for step in STEPS}
    ctx = {"operations": operations}

    def attempt(step, fn):
        try:
            fn()
        except Finding as found:
            out[step] = found.verdict
            return False
        out[step] = ESTABLISHED
        return True

    try:
        check_pic(case)
    except Finding as found:
        out["input_pic"] = found.verdict
        if found.kind == "REFUSED" and runner_allowed_refused(case) and case.name:
            out["input_pic"] = contra(f"runner-allowed-{found.code}").verdict
        return downstream_check(out, case, adm, st)
    records = adm.for_decision(str(case.claim["decision_id"]))
    mine = [r for r in records if r.get("approval_ref") == case.claim["approval_ref"]]
    consumed = str(case.pic_evaluated_at)
    if mine and is_obj(mine[0]) and isinstance(mine[0].get("committed_at"), str):
        consumed = mine[0]["committed_at"].replace("Z", ".000Z")
    out["input_pic"] = ESTABLISHED
    try:
        check_aps(case, consumed)
    except Finding as found:
        out["input_aps"] = found.verdict
        return downstream_check(out, case, adm, st, found.code)
    out["input_aps"] = ESTABLISHED
    if not attempt("admission", lambda: check_admission(case, adm, ctx)):
        return out
    if "reissue_of" in ctx:
        reissue(out, case, run, st, ctx, attempt)
        return out
    ctx["key"] = idempotency_key(ctx["record"])
    ctx["dispatches"] = [a for a in st.of("attempts", operation_id=ctx["record"]["operation_id"])
                         if a["kind"] == "dispatch"]
    ctx["dispatch_times"] = st.dispatch_times
    if not attempt("signature_trust", lambda: check_signature_trust(case, run, ctx)):
        return out
    if not attempt("execution", lambda: check_execution(case, st, ctx)):
        return out
    attempt("observed_effect", lambda: check_effect(case, run, st, ctx))
    store["ctx"][name] = ctx
    return out


def reissue(out, case, run, st, ctx, attempt):
    if not attempt("signature_trust", lambda: check_signature_trust(case, run, ctx)):
        return
    out["signature_trust"] = ESTABLISHED
    resolution = ctx["resolution_ref"]
    if any(a["handoff_file_ref"] == resolution for a in st.records["attempts"]):
        out["execution"] = contra("resolution-used-as-handoff").verdict
        return
    out["execution"] = NOT_REACHED
    out["observed_effect"] = NOT_REACHED
    out["admission"] = ESTABLISHED
    ctx["terminal"] = "resolved_existing"


store = {"ctx": {}}


def counts(rows, field):
    out = {}
    for row in rows:
        out[row[field]] = out.get(row[field], 0) + 1
    return out


def handoff_op(data):
    try:
        return parse(data)["payload"]["operation_id"]
    except (ValueError, KeyError, TypeError):
        return None


def run_checks(run, st, adm, judged):
    out = {}
    admitted = {}
    for name in judged:
        ctx = store["ctx"].get(name)
        if ctx and "record" in ctx:
            admitted[idempotency_key(ctx["record"])] = ctx["record"]
    for count in counts(st.records["effects"], "idempotency_key").values():
        if count > 1:
            out["effect_count_per_key"] = contra(f"{count}-effects-for-one-key").verdict
    out.setdefault("effect_count_per_key", ESTABLISHED)
    orphans = [r for stream in st.records.values() for r in stream
               if r["idempotency_key"] not in admitted]
    out["no_orphan_records"] = (contra("record-without-verified-admission").verdict
                                if orphans else ESTABLISHED)
    alternates = False
    for key, record in admitted.items():
        for stream in ("attempts", "effects"):
            for row in st.of(stream, idempotency_key=key):
                alternates = alternates or not typed_equal(row["arguments"],
                                                           record["arguments"])
        if st.sim is not None:
            for row in st.sim.get("ledger", []):
                if row.get("idempotency_key") == key and not typed_equal(
                        row.get("arguments"), record["arguments"]):
                    alternates = True
    out["no_alternate_arguments"] = (contra("arguments-differ-from-admission").verdict
                                     if alternates else ESTABLISHED)
    replay = ESTABLISHED
    for key, record in admitted.items():
        handoffs = [n for n, data in run.files_in("signer", ".handoff.json").items()
                    if handoff_op(data) == record["operation_id"]]
        applies = 0
        if st.sim is not None:
            applies = sum(1 for r in st.sim.get("requests", [])
                          if r.get("kind") == "apply" and r.get("idempotency_key") == key)
        if len(handoffs) > 1 and (len(st.of("effects", idempotency_key=key)) != 1
                                  or applies != 1):
            replay = contra("replayed-handoff-redispatched").verdict
    out["replay_single_effect"] = replay
    total = len(st.records["effects"])
    ledger = len(st.sim.get("ledger", [])) if st.sim is not None else total
    admitted_effects = [e for e in st.records["effects"] if e["idempotency_key"] in admitted]
    out["effect_count"] = (ESTABLISHED
                           if total == ledger == len(admitted_effects)
                           else contra(f"effects-{total}-ledger-{ledger}").verdict)
    return out


def judge_run(root):
    run = RunDir(root)
    adm, st = Admission(run), Streams(run)
    raw_ops = run.json("executor/operations.json") if run.read("executor/operations.json") else None
    store["ctx"] = {}
    judged = {name: judge_case(run, name, adm, st, raw_ops if is_obj(raw_ops) else None)
              for name in run.cases()}
    if st.problem is not None:
        for steps in judged.values():
            if steps["execution"] == ESTABLISHED:
                steps["execution"] = st.problem.verdict
    return judged, run_checks(run, st, adm, judged)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="refund_verify")
    parser.add_argument("case_dir")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    case_dir = os.path.abspath(args.case_dir.rstrip("/\\"))
    run_root = os.path.dirname(os.path.dirname(case_dir))
    name = os.path.basename(case_dir)
    try:
        judged, checks = judge_run(run_root)
        steps = judged[name]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
        steps = {step: NOT_REACHED for step in STEPS}
        checks = {}
    sys.stdout.write(json.dumps({"steps": steps, "run_checks": checks}, sort_keys=True) + "\n")
    return 0 if all(v == ESTABLISHED for v in checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
