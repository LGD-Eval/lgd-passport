#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent-audit-record-conformance — independent verifier (stdlib + `cryptography`).

One in-toto Statement in a DSSE envelope: seventeen required predicate members
carrying the seven minimum audit fields, and the recomputes that make them
checkable. Twenty-eight rules run in the draft's own order, because the manifest
pins one code per reject member and that code is the FIRST refusal.

Also judged: retained records (envelope beside a Section 4.7 retention entry, and
the dating check), set members (every record alone, then the records together
under one ledger), and the within-limit derivation consumption records declare.

Usage:
    auditrecord_verify.py <member.json> --manifest <MANIFEST.json> --entry <id> --json
Answers one JSON line with the verdict, the first code, the recomputed tier, the
derived within-limit, and the set and dating results where they apply.

Not copied from and not importing the reference reader: every rule below is
written from the draft's sentences, and disagreement with the corpus is the only
thing that can tell which side is wrong.
"""
import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
IJSON_LIMIT = 2 ** 53
MAX_DEPTH = 128
GLOB = frozenset("*?[]{}")
UNATTRIBUTED = "unattributed"
EMPTY_TREE = {
    "sha1": hashlib.sha1(b"tree 0\x00", usedforsecurity=False).hexdigest(),
    "sha256": hashlib.sha256(b"tree 0\x00").hexdigest(),
}
VOCABULARIES = {
    "tier": frozenset({"voluntary", "authoritative"}),
    "hashAlgorithm": frozenset({"sha256"}),
    "agent.authentication": frozenset({"wimse-wpt", "http-message-signature", "mtls",
                                       "oauth-access-token", "api-key", "none"}),
    "delegation.subjectKind": frozenset({"user", "system", "none"}),
    "resource.kind": frozenset({"path", "uri", "tool"}),
    "resource.binding": frozenset({"digest-bound", "not-bindable"}),
    "decision.reported": frozenset({"permit", "deny", "permit-with-conditions"}),
    "effect.observed": frozenset({"occurred", "none", "unknown"}),
    "effect.interval.baseResolution": frozenset({"supplied", "empty-tree"}),
    "agreement": frozenset({"agree", "disagree", "not-exercised", "indeterminate", "one-sided"}),
    "correlation.scope": frozenset({"producer", "cross-party"}),
    "correlation.timeBasis": frozenset({"beacon-anchored", "asserted"}),
    "correlation.externalAnchor.kind": frozenset({"rfc3161", "transparency-log", "opentimestamps"}),
    "posture.reported": frozenset({"no_network", "allowlist", "sinkhole", "unsafe_bypass_egress"}),
    "posture.observed": frozenset({"no_network", "allowlist", "sinkhole", "unsafe_bypass_egress"}),
    "posture.agreement": frozenset({"agree", "disagree"}),
    "remediation[].cause": frozenset({"session-revoked", "risk-elevated", "subject-disabled",
                                     "token-replay-suspected", "policy-changed", "operator-action"}),
    "remediation[].enforcement": frozenset({"access-attenuated", "session-terminated",
                                          "tokens-discarded", "privileges-reduced",
                                          "reevaluated", "not-enforced"}),
    "remediation[].postEnforcementEffect": frozenset({"occurred", "none", "unknown"}),
    "observation.vantage": frozenset({"below-observed", "peer", "self"}),
    "evaluation.status": frozenset({"evaluated", "not-evaluated"}),
    "oversight.act": frozenset({"observation", "check", "decision", "release"}),
}
EVALUATION_INPUTS = frozenset({"standing-source", "key-source", "consumption-state",
                               "policy-source"})
PREDICATE_TYPE_V1 = ("https://probityai.github.io/agent-evidence-vectors/"
                     "predicate/v1/agent-audit-record")
PREDICATE_TYPE_V2 = ("https://probityai.github.io/agent-evidence-vectors/"
                     "predicate/v2/agent-audit-record")
V2_INPUTS = frozenset({"principal-standing-source"})
ENTRY_MEMBERS = frozenset({"input", "lastResult", "maxAge"})
ENTRY_OPTIONAL = frozenset({"consumption"})
CONSUMPTION_INPUT = "consumption-state"
CONSUMPTION_MEMBERS = ("limitDigest", "unit", "limit", "consumed", "reserved", "requested",
                       "held", "stateRevision")
CONSUMPTION_OPTIONAL = ("supersedes", "asset", "payee", "settled")
ASSET_MEMBERS = ("id", "decimals")
ASSET_DECIMALS_MAX = 255
CAIP19 = re.compile(r"[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}/[-a-z0-9]{3,8}:"
                    r"[-.%a-zA-Z0-9]{1,128}(/[-.%a-zA-Z0-9]{1,78})?")
CONSUMPTION_COUNTS = ("limit", "consumed", "reserved", "requested", "stateRevision")
HELD_MEMBERS = ("operationKey", "requestDigest", "amount")
HELD_OPTIONAL = ("payee",)
SETTLED_MEMBERS = ("amount", "asset", "payee", "source", "transaction")
SETTLED_SOURCES = frozenset({"chain"})
PERMITS = frozenset({"permit", "permit-with-conditions"})
NEVER_HELD = "none"
SKEW = timedelta(seconds=300)
OTS_TOLERANCE = timedelta(seconds=7200)
EVALUATION_MEMBERS = frozenset({"status", "inputs", "unavailableInput"})
OVERSIGHT_MEMBERS = frozenset({"act", "recordDigest"})
TOP_MEMBERS = ("recordId", "tier", "hashAlgorithm", "agent", "delegation", "resource",
               "decision", "effect", "agreement", "correlation", "posture", "remediation",
               "observation", "fieldEvidence", "doesNotAssert", "issuedAt", "evaluation")
NESTED_MEMBERS = {
    "agent": ("id", "credentialDigest", "authentication", "signers"),
    "delegation": ("subject", "subjectKind", "authorityDigest"),
    "resource": ("kind", "id", "binding"),
    "decision": ("action", "requestDigest", "reported", "decisionPointId", "policyDigest",
                 "reportedAt"),
    "effect": ("observed", "interval", "pathScope", "writes"),
    "effect.interval": ("beforeRoot", "afterRoot", "baseResolution", "openedAt", "sealedAt"),
    "correlation": ("id", "scope", "timeBasis"),
    "posture": ("reported", "reportedDigest", "observed", "observedDigest", "assessedAt",
                "agreement"),
    "observation": ("vantage", "coverage"),
    "observation.coverage": ("scopeComplete", "gaps"),
    "evaluation": ("status", "inputs"),
}
WRITE_MEMBERS = ("path", "preStateDigest", "postStateDigest", "requestDigest", "inScope")
REMEDIATION_MEMBERS = ("cause", "signalReceivedAt", "enforcedAt", "enforcement",
                       "postEnforcementEffect", "postEnforcementRoot")
COMMITMENT_MEMBERS = ("committedAt", "witnessNonce", "commitmentDigest", "keyid", "sig")
FIELD_EVIDENCE_KEYS = frozenset({"agent", "correlation", "decision", "delegation", "posture",
                                 "remediation", "resource"})
FIELD_EVIDENCE_VALUES = frozenset({"substrate-covered", "producer-asserted"})
SEQUENCE_MEMBERS = frozenset({"boundary", "seq"})


class Malformed(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def canonical(node):
    if node is None:
        return "null"
    if node is True:
        return "true"
    if node is False:
        return "false"
    if isinstance(node, str):
        return json.dumps(node, ensure_ascii=False, separators=(",", ":"))
    if isinstance(node, int):
        if abs(node) >= IJSON_LIMIT:
            raise Malformed("unsafe-integer")
        return str(node)
    if isinstance(node, list):
        return "[" + ",".join(canonical(i) for i in node) + "]"
    if isinstance(node, dict):
        pairs = sorted(node.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(canonical(k) + ":" + canonical(v) for k, v in pairs) + "}"
    raise Malformed("value-not-representable")


def digest_of(node):
    return hashlib.sha256(canonical(node).encode("utf-8")).hexdigest()


def no_dupes(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise Malformed("duplicate-member")
        out[key] = value
    return out


def safe_int(text):
    value = int(text)
    if abs(value) >= IJSON_LIMIT:
        raise Malformed("unsafe-integer")
    return value


def no_float(text):
    raise Malformed("value-not-representable")


def depth(node):
    if isinstance(node, dict):
        return 1 + max((depth(v) for v in node.values()), default=0)
    if isinstance(node, list):
        return 1 + max((depth(v) for v in node), default=0)
    return 0


def parse_profile(payload):
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Malformed("not-parseable") from exc
    try:
        value = json.loads(text, object_pairs_hook=no_dupes, parse_int=safe_int,
                           parse_float=no_float)
    except Malformed:
        raise
    except (ValueError, RecursionError) as exc:
        raise Malformed("not-parseable") from exc
    if depth(value) > MAX_DEPTH:
        raise Malformed("nesting-too-deep")
    return value


def at(pred, dotted):
    node = pred
    for part in dotted.split("."):
        node = node[part]
    return node


def instant(value):
    if not isinstance(value, str):
        raise Malformed("timestamp-malformed")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Malformed("timestamp-malformed") from exc
    if parsed.tzinfo is None:
        raise Malformed("timestamp-malformed")
    return parsed


def under(path, scope):
    if scope == "/":
        return path.startswith("/")
    base = scope if scope.endswith("/") else scope + "/"
    return path == scope.rstrip("/") or path.startswith(base)


def is_digest(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def pae(payload_type, payload):
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def ed25519(public, message, signature):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except Exception:
        return False


def envelope_payload(raw):
    try:
        envelope = json.loads(raw, object_pairs_hook=no_dupes)
        payload = base64.b64decode(envelope["payload"], validate=True)
    except Malformed:
        raise
    except Exception as exc:
        raise Malformed("envelope-unreadable") from exc
    if not isinstance(envelope, dict) or envelope.get("payloadType") != PAYLOAD_TYPE:
        raise Malformed("envelope-unreadable")
    return envelope, payload


def signature_holds(envelope, canonical_bytes, observer):
    try:
        key = bytes.fromhex(observer)
        signatures = envelope["signatures"]
    except (KeyError, ValueError):
        return False
    message = pae(PAYLOAD_TYPE, canonical_bytes)
    for entry in signatures if isinstance(signatures, list) else []:
        try:
            sig = base64.b64decode(entry["sig"], validate=True)
        except Exception:
            continue
        if len(key) == 32 and ed25519(key, message, sig):
            return True
    return False


# ---------------------------------------------------------------------------
# The derivations
# ---------------------------------------------------------------------------

def request_digest(pred):
    resource = pred["resource"]
    body = {"action": pred["decision"]["action"], "resourceId": resource["id"],
            "resourceKind": resource["kind"]}
    if resource["binding"] == "digest-bound":
        body["argumentsDigest"] = resource["argumentsDigest"]
    return digest_of(body)


def commitment_digest(pred, commitment):
    return digest_of({"authorityDigest": pred["delegation"]["authorityDigest"],
                      "beforeRoot": pred["effect"]["interval"]["beforeRoot"],
                      "recordId": pred["recordId"],
                      "witnessNonce": commitment["witnessNonce"]})


def derive_observed(pred):
    own = pred["decision"]["requestDigest"]
    writes = pred["effect"]["writes"]
    if any(w["requestDigest"] == own for w in writes):
        return "occurred"
    scope = pred["effect"]["pathScope"]
    if any(w["requestDigest"] == UNATTRIBUTED and any(under(w["path"], s) for s in scope)
           for w in writes):
        return "unknown"
    return "none"


def derive_agreement(reported, observed):
    if observed == "unknown":
        return "indeterminate"
    if reported == "deny":
        return "agree" if observed == "none" else "disagree"
    return "agree" if observed == "occurred" else "not-exercised"


def commitment_of(pred):
    value = pred["observation"].get("priorCommitment")
    return value if isinstance(value, dict) else None


def commitment_complete(pred):
    value = commitment_of(pred)
    return value is not None and all(m in value for m in COMMITMENT_MEMBERS)


def gaps_inside_scope(pred):
    scope = pred["effect"]["pathScope"]
    gaps = pred["observation"]["coverage"]["gaps"]
    return any(any(under(g, s) for s in scope) for g in gaps)


def tier_failures(pred):
    failed = []
    if pred["observation"]["vantage"] != "below-observed":
        failed.append("tier-overclaim-vantage")
    if not commitment_complete(pred):
        failed.append("tier-overclaim-commitment")
    if not pred["effect"]["pathScope"]:
        failed.append("tier-overclaim-scope")
    if pred["observation"]["coverage"]["scopeComplete"] is not True:
        failed.append("tier-overclaim-coverage")
    if pred["resource"]["binding"] != "digest-bound":
        failed.append("tier-overclaim-binding")
    return failed


def inputs_of(predicate_type):
    return EVALUATION_INPUTS | V2_INPUTS if predicate_type == PREDICATE_TYPE_V2 else EVALUATION_INPUTS


def entry_unavailable(entry, reported_at):
    if entry["lastResult"] == NEVER_HELD:
        return True
    produced = instant(entry["lastResult"])
    if produced - reported_at > SKEW:
        raise Malformed("evaluation-result-after-decision")
    return bool((reported_at - produced).total_seconds() > entry["maxAge"])


def entry_shape(entry, allowed):
    if not isinstance(entry, dict):
        raise Malformed("evaluation-entry-malformed")
    if not ENTRY_MEMBERS <= set(entry):
        raise Malformed("member-missing")
    if set(entry) - ENTRY_MEMBERS - ENTRY_OPTIONAL:
        raise Malformed("evaluation-entry-malformed")
    if entry["input"] not in allowed:
        raise Malformed("value-outside-vocabulary")
    max_age = entry["maxAge"]
    if isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0:
        raise Malformed("evaluation-entry-malformed")


def derive_unavailable(pred, predicate_type):
    allowed = inputs_of(predicate_type)
    entries = pred["evaluation"]["inputs"]
    if not isinstance(entries, list):
        raise Malformed("evaluation-entry-malformed")
    reported_at = instant(pred["decision"]["reportedAt"])
    seen, unavailable = set(), []
    for entry in entries:
        entry_shape(entry, allowed)
        if entry["input"] in seen:
            raise Malformed("evaluation-input-repeated")
        seen.add(entry["input"])
        if entry_unavailable(entry, reported_at):
            unavailable.append(entry["input"])
    return unavailable


def consumption_of(pred):
    for entry in pred["evaluation"]["inputs"]:
        if isinstance(entry, dict) and entry.get("input") == CONSUMPTION_INPUT:
            found = entry.get("consumption")
            return found if isinstance(found, dict) else None
    return None


def held_for(consumption, decision):
    for held in consumption["held"]:
        if isinstance(held, dict) and held["operationKey"] == decision.get("operationKey"):
            return held
    return None


def within_limit(pred):
    consumption = consumption_of(pred)
    if consumption is None:
        return None
    counted = consumption["consumed"] + consumption["reserved"]
    if held_for(consumption, pred["decision"]) is None:
        counted += consumption["requested"]
    return bool(counted <= consumption["limit"])


def payee_shape(container):
    if "payee" in container and not is_digest(container["payee"]):
        raise Malformed("consumption-value-invalid")


def held_shape(item):
    if not isinstance(item, dict):
        raise Malformed("consumption-malformed")
    if any(name not in item for name in HELD_MEMBERS):
        raise Malformed("member-missing")
    if set(item) - set(HELD_MEMBERS) - set(HELD_OPTIONAL):
        raise Malformed("consumption-malformed")
    payee_shape(item)
    key = item["operationKey"]
    if not isinstance(key, str) or not key or not is_digest(item["requestDigest"]):
        raise Malformed("consumption-value-invalid")
    if not is_count(item["amount"]):
        raise Malformed("consumption-value-invalid")


def asset_shape(asset):
    if not isinstance(asset, dict):
        raise Malformed("consumption-malformed")
    if any(name not in asset for name in ASSET_MEMBERS):
        raise Malformed("member-missing")
    if set(asset) - set(ASSET_MEMBERS):
        raise Malformed("consumption-malformed")
    asset_id = asset["id"]
    if not (isinstance(asset_id, str) and CAIP19.fullmatch(asset_id)):
        raise Malformed("consumption-value-invalid")
    decimals = asset["decimals"]
    if not (is_count(decimals) and decimals <= ASSET_DECIMALS_MAX):
        raise Malformed("consumption-value-invalid")


def settled_shape(settled):
    if not isinstance(settled, dict):
        raise Malformed("consumption-malformed")
    if any(name not in settled for name in SETTLED_MEMBERS):
        raise Malformed("member-missing")
    if set(settled) - set(SETTLED_MEMBERS):
        raise Malformed("consumption-malformed")
    asset_shape(settled["asset"])
    if not is_count(settled["amount"]) or not is_digest(settled["payee"]):
        raise Malformed("consumption-value-invalid")
    if settled["source"] not in SETTLED_SOURCES:
        raise Malformed("consumption-value-invalid")
    transaction = settled["transaction"]
    if not isinstance(transaction, str) or not transaction:
        raise Malformed("consumption-value-invalid")


def consumption_shape(consumption):
    if not isinstance(consumption, dict):
        raise Malformed("consumption-malformed")
    required = [n for n in CONSUMPTION_MEMBERS
                if n != "unit" or "asset" not in consumption]
    if any(n not in consumption for n in required):
        raise Malformed("member-missing")
    if set(consumption) - set(CONSUMPTION_MEMBERS) - set(CONSUMPTION_OPTIONAL):
        raise Malformed("consumption-malformed")
    if "asset" in consumption and "unit" in consumption:
        raise Malformed("consumption-unit-ambiguous")
    unit = consumption.get("unit", "-")
    if not is_digest(consumption["limitDigest"]) or not isinstance(unit, str) or not unit:
        raise Malformed("consumption-value-invalid")
    if "asset" in consumption:
        asset_shape(consumption["asset"])
    payee_shape(consumption)
    if "settled" in consumption:
        settled_shape(consumption["settled"])
    if "supersedes" in consumption:
        replaced = consumption["supersedes"]
        if not is_digest(replaced):
            raise Malformed("consumption-value-invalid")
        if replaced == consumption["limitDigest"]:
            raise Malformed("consumption-supersedes-self")
    if not all(is_count(consumption[n]) for n in CONSUMPTION_COUNTS if n in consumption):
        raise Malformed("consumption-value-invalid")
    held = consumption["held"]
    if not isinstance(held, list):
        raise Malformed("consumption-malformed")
    for item in held:
        held_shape(item)


def settled_against_approved(consumption):
    settled = consumption.get("settled")
    if settled is None:
        return
    if settled["amount"] > consumption["requested"]:
        raise Malformed("consumption-settled-exceeds")
    if settled["asset"] != consumption.get("asset") or settled["payee"] != consumption.get("payee"):
        raise Malformed("consumption-settled-differs")


# ---------------------------------------------------------------------------
# The authenticated principal and the data subject (revision 04)
# ---------------------------------------------------------------------------

PRINCIPAL_MEMBERS = ("issuer", "subject", "clientId", "audience", "authMethod", "source",
                     "tokenDigest", "issuedAt", "expiresAt", "kid", "key", "keyThumbprint",
                     "jwksDigest")
PRINCIPAL_OPTIONAL = ("tenant",)
PRINCIPAL_AUTH_METHODS = frozenset({"none", "client_secret_post", "client_secret_basic",
                                    "client_secret_jwt", "private_key_jwt", "tls_client_auth",
                                    "self_signed_tls_client_auth"})
PRINCIPAL_SOURCES = frozenset({"jwt-access-token", "id-token", "jwt-assertion"})
THUMBPRINT_MEMBERS = {"RSA": ("e", "kty", "n"), "EC": ("crv", "kty", "x", "y"),
                      "OKP": ("crv", "kty", "x")}
JWK_PRIVATE = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
DATA_SUBJECT_MEMBERS = ("scheme", "saltId", "reference", "relation", "purpose", "purposes",
                        "purposesDigest")
DATA_SUBJECT_OPTIONAL = ("delegateReference",)
DATA_SUBJECT_SCHEME = "salted-sha256-jcs"
DATA_SUBJECT_RELATIONS = frozenset({"delegate", "other"})


def thumbprint(key):
    body = {name: key[name] for name in THUMBPRINT_MEMBERS[key["kty"]]}
    return base64.urlsafe_b64encode(hashlib.sha256(canonical(body).encode()).digest()) \
        .rstrip(b"=").decode("ascii")


def text(value):
    return isinstance(value, str) and value != ""


def principal_key_shape(key):
    if not isinstance(key, dict) or key.get("kty") not in THUMBPRINT_MEMBERS:
        raise Malformed("principal-malformed")
    if set(key) & JWK_PRIVATE:
        raise Malformed("principal-malformed")
    if not all(text(key.get(n)) for n in THUMBPRINT_MEMBERS[key["kty"]]):
        raise Malformed("principal-malformed")


def principal_issuer_audience(principal):
    issuer = principal["issuer"]
    if not isinstance(issuer, str) or not issuer.startswith("https://") or len(issuer) == 8:
        raise Malformed("principal-malformed")
    audience = principal["audience"]
    if (not isinstance(audience, list) or not audience
            or not all(text(i) for i in audience) or len(set(audience)) != len(audience)):
        raise Malformed("principal-malformed")


def principal_shape(principal):
    if not isinstance(principal, dict):
        raise Malformed("principal-malformed")
    if any(n not in principal for n in PRINCIPAL_MEMBERS):
        raise Malformed("principal-member-missing")
    if set(principal) - set(PRINCIPAL_MEMBERS) - set(PRINCIPAL_OPTIONAL):
        raise Malformed("principal-member-unknown")
    if not all(text(principal[n]) for n in ("subject", "clientId", "kid", "keyThumbprint")):
        raise Malformed("principal-malformed")
    principal_issuer_audience(principal)
    if principal["authMethod"] not in PRINCIPAL_AUTH_METHODS:
        raise Malformed("principal-malformed")
    if principal["source"] not in PRINCIPAL_SOURCES:
        raise Malformed("principal-malformed")
    if not is_digest(principal["tokenDigest"]) or not is_digest(principal["jwksDigest"]):
        raise Malformed("principal-malformed")
    if "tenant" in principal and not text(principal["tenant"]):
        raise Malformed("principal-malformed")
    principal_key_shape(principal["key"])


def principal_lifetime(principal, reported_at):
    try:
        issued = instant(principal["issuedAt"])
        expires = instant(principal["expiresAt"])
    except Malformed as exc:
        raise Malformed("principal-malformed") from exc
    if expires <= issued:
        raise Malformed("principal-malformed")
    decided = instant(reported_at)
    if issued - decided > SKEW:
        raise Malformed("principal-not-yet-valid")
    if decided - expires > SKEW:
        raise Malformed("principal-expired")


def data_subject_shape(value):
    if not isinstance(value, dict):
        raise Malformed("data-subject-malformed")
    if any(n not in value for n in DATA_SUBJECT_MEMBERS):
        raise Malformed("data-subject-member-missing")
    if set(value) - set(DATA_SUBJECT_MEMBERS) - set(DATA_SUBJECT_OPTIONAL):
        raise Malformed("data-subject-member-unknown")
    purposes = value["purposes"]
    digests = [value["reference"], value["purposesDigest"]]
    if "delegateReference" in value:
        digests.append(value["delegateReference"])
    if (value["scheme"] != DATA_SUBJECT_SCHEME
            or value["relation"] not in DATA_SUBJECT_RELATIONS
            or not text(value["saltId"]) or not text(value["purpose"])
            or not all(is_digest(i) for i in digests)
            or not isinstance(purposes, list) or not purposes
            or not all(text(i) for i in purposes)
            or len(set(purposes)) != len(purposes)):
        raise Malformed("data-subject-malformed")


def data_subject_relation(value, delegation):
    is_user = delegation["subjectKind"] == "user"
    has_delegate = "delegateReference" in value
    if value["relation"] == "delegate":
        if not is_user or has_delegate:
            raise Malformed("data-subject-relation-mismatch")
    elif has_delegate != is_user:
        raise Malformed("data-subject-relation-mismatch")
    if has_delegate and value["delegateReference"] == value["reference"]:
        raise Malformed("data-subject-merged")


# ---------------------------------------------------------------------------
# The twenty-eight rules, in the draft's "Verifying a record" order
# ---------------------------------------------------------------------------

class State:
    def __init__(self, statement, predicate, predicate_type):
        self.statement = statement
        self.predicate = predicate
        self.predicate_type = predicate_type
        self.derived_tier = ""


def rule_statement(state):
    st = state.statement
    if st.get("_type") != STATEMENT_TYPE:
        raise Malformed("statement-type-unexpected")
    if st.get("predicateType") != state.predicate_type:
        raise Malformed("predicate-type-mismatch")


def rule_subject_interval(state):
    effect = state.predicate.get("effect")
    has_interval = isinstance(effect, dict) and "interval" in effect
    if len(state.statement["subject"]) != (2 if has_interval else 1):
        raise Malformed("subject-interval-mismatch")


def rule_required_members(state):
    pred = state.predicate
    for name in TOP_MEMBERS:
        if name not in pred:
            raise Malformed("member-missing")
    for dotted, names in NESTED_MEMBERS.items():
        node = at(pred, dotted)
        if not isinstance(node, dict) or any(n not in node for n in names):
            raise Malformed("member-missing")
    rows = [(w, WRITE_MEMBERS) for w in pred["effect"]["writes"]]
    rows += [(r, REMEDIATION_MEMBERS) for r in pred["remediation"]]
    for row, names in rows:
        if not isinstance(row, dict) or any(n not in row for n in names):
            raise Malformed("member-missing")


def rule_closed_vocabularies(state):
    pred = state.predicate
    for dotted, allowed in VOCABULARIES.items():
        if dotted.startswith("remediation[]."):
            values = [row[dotted.split(".", 1)[1]] for row in pred["remediation"]]
        else:
            try:
                values = [at(pred, dotted)]
            except (KeyError, TypeError):
                values = []
        for value in values:
            if value not in allowed:
                raise Malformed("value-outside-vocabulary")
    for value in pred["fieldEvidence"].values():
        if value not in FIELD_EVIDENCE_VALUES:
            raise Malformed("value-outside-vocabulary")


def rule_evaluation(state):
    evaluation = state.predicate["evaluation"]
    if set(evaluation) - EVALUATION_MEMBERS:
        raise Malformed("evaluation-malformed")
    derived = derive_unavailable(state.predicate, state.predicate_type)
    if evaluation["status"] == "evaluated":
        if "unavailableInput" in evaluation or derived:
            raise Malformed("evaluation-inconsistent")
        return
    inputs = evaluation.get("unavailableInput")
    if not isinstance(inputs, list) or not inputs:
        raise Malformed("evaluation-inconsistent")
    allowed = inputs_of(state.predicate_type) | (V2_INPUTS if state.predicate_type == PREDICATE_TYPE_V2 else frozenset())
    for value in inputs:
        if value not in allowed:
            raise Malformed("value-outside-vocabulary")
    if len(set(inputs)) != len(inputs) or set(inputs) != set(derived):
        raise Malformed("evaluation-inconsistent")


def rule_oversight(state):
    if "oversight" not in state.predicate:
        return
    oversight = state.predicate["oversight"]
    if not isinstance(oversight, dict):
        raise Malformed("oversight-malformed")
    if "act" not in oversight:
        raise Malformed("member-missing")
    if set(oversight) - OVERSIGHT_MEMBERS:
        raise Malformed("oversight-malformed")
    if "recordDigest" in oversight and not is_digest(oversight["recordDigest"]):
        raise Malformed("oversight-malformed")


def rule_sequence(state):
    if "sequence" not in state.predicate:
        return
    sequence = state.predicate["sequence"]
    if not isinstance(sequence, dict) or set(sequence) != SEQUENCE_MEMBERS:
        raise Malformed("sequence-malformed")
    seq = sequence["seq"]
    if not isinstance(sequence["boundary"], str) or not sequence["boundary"]:
        raise Malformed("sequence-malformed")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise Malformed("sequence-malformed")


def rule_consumption(state):
    pred = state.predicate
    for entry in pred["evaluation"]["inputs"]:
        if "consumption" in entry and entry["input"] != CONSUMPTION_INPUT:
            raise Malformed("consumption-misplaced")
    decision = pred["decision"]
    key = decision.get("operationKey")
    if "operationKey" in decision and (not isinstance(key, str) or not key):
        raise Malformed("operation-key-invalid")
    consumption = consumption_of(pred)
    if consumption is None:
        return
    consumption_shape(consumption)
    keys = [held["operationKey"] for held in consumption["held"]]
    if len(set(keys)) != len(keys):
        raise Malformed("consumption-held-key-repeated")
    if sum(held["amount"] for held in consumption["held"]) != consumption["reserved"]:
        raise Malformed("consumption-reserved-mismatch")
    if "operationKey" not in decision:
        raise Malformed("member-missing")
    retried = held_for(consumption, decision)
    if retried is not None and (retried["requestDigest"] != decision["requestDigest"]
                                or retried["amount"] != consumption["requested"]):
        raise Malformed("consumption-key-reused")
    if retried is not None and retried.get("payee") != consumption.get("payee"):
        raise Malformed("consumption-key-reused")
    settled_against_approved(consumption)


def rule_delegation(state):
    delegation = state.predicate["delegation"]
    if delegation["subjectKind"] == "none" and delegation["subject"] != "none":
        raise Malformed("delegation-subject-inconsistent")


def rule_principal(state):
    pred = state.predicate
    if "principal" not in pred:
        return
    principal = pred["principal"]
    principal_shape(principal)
    delegation = pred["delegation"]
    if delegation["subjectKind"] == "user" and principal["subject"] != delegation["subject"]:
        raise Malformed("principal-subject-mismatch")
    if principal["tokenDigest"] != pred["agent"]["credentialDigest"]:
        raise Malformed("principal-credential-unbound")
    principal_lifetime(principal, pred["decision"]["reportedAt"])
    if principal["key"].get("kid") != principal["kid"]:
        raise Malformed("principal-kid-mismatch")
    if principal["keyThumbprint"] != thumbprint(principal["key"]):
        raise Malformed("principal-thumbprint-mismatch")


def rule_data_subject(state):
    pred = state.predicate
    if "dataSubject" not in pred:
        return
    value = pred["dataSubject"]
    data_subject_shape(value)
    data_subject_relation(value, pred["delegation"])
    if value["purposesDigest"] != hashlib.sha256(canonical(value["purposes"]).encode()).hexdigest():
        raise Malformed("data-subject-purposes-digest-mismatch")
    if value["purpose"] not in value["purposes"]:
        raise Malformed("data-subject-purpose-undeclared")


def rule_binding(state):
    resource = state.predicate["resource"]
    if resource["binding"] == "digest-bound" and "argumentsDigest" not in resource:
        raise Malformed("arguments-digest-missing")
    if resource["binding"] == "not-bindable" and "argumentsDigest" in resource:
        raise Malformed("arguments-digest-forbidden")


def rule_request_digest(state):
    pred = state.predicate
    recomputed = request_digest(pred)
    if pred["decision"]["requestDigest"] != recomputed:
        raise Malformed("request-digest-mismatch")
    if state.statement["subject"][0].get("digest", {}).get("sha256") != recomputed:
        raise Malformed("subject-request-mismatch")


def rule_subject_after_root(state):
    after = state.predicate["effect"]["interval"]["afterRoot"]
    if state.statement["subject"][1].get("digest", {}).get("sha256") != after:
        raise Malformed("subject-after-root-mismatch")


def rule_external_anchor(state):
    correlation = state.predicate["correlation"]
    anchored = correlation["timeBasis"] == "beacon-anchored"
    if anchored != ("externalAnchor" in correlation):
        raise Malformed("external-anchor-inconsistent")


def rule_remediation_order(state):
    for row in state.predicate["remediation"]:
        if instant(row["enforcedAt"]) < instant(row["signalReceivedAt"]):
            raise Malformed("remediation-order")


def rule_issued_after_sealed(state):
    pred = state.predicate
    if instant(pred["issuedAt"]) < instant(pred["effect"]["interval"]["sealedAt"]):
        raise Malformed("issued-before-sealed")


def rule_empty_tree(state):
    pred = state.predicate
    interval = pred["effect"]["interval"]
    if interval["baseResolution"] != "empty-tree":
        return
    if interval["beforeRoot"] != EMPTY_TREE[pred["hashAlgorithm"]]:
        raise Malformed("empty-tree-constant-mismatch")


def rule_commitment(state):
    pred = state.predicate
    if not commitment_complete(pred):
        return
    commitment = commitment_of(pred)
    if not instant(commitment["committedAt"]) < instant(pred["effect"]["interval"]["openedAt"]):
        raise Malformed("commitment-order")
    if commitment["commitmentDigest"] != commitment_digest(pred, commitment):
        raise Malformed("commitment-digest-mismatch")
    if commitment["keyid"] in pred["agent"]["signers"]:
        raise Malformed("commitment-key-is-agent-signer")


def rule_write_chain(state):
    interval = state.predicate["effect"]["interval"]
    current = interval["beforeRoot"]
    for write in state.predicate["effect"]["writes"]:
        if write["preStateDigest"] != current:
            raise Malformed("write-chain-broken")
        current = write["postStateDigest"]
    if current != interval["afterRoot"]:
        raise Malformed("write-chain-broken")


def rule_path_scope_literal(state):
    for scope in state.predicate["effect"]["pathScope"]:
        if not isinstance(scope, str) or GLOB & set(scope):
            raise Malformed("path-scope-glob")


def rule_coverage(state):
    pred = state.predicate
    if pred["observation"]["coverage"]["scopeComplete"] is True and gaps_inside_scope(pred):
        raise Malformed("coverage-inconsistent")


def rule_tier(state):
    pred = state.predicate
    failed = tier_failures(pred)
    state.derived_tier = "voluntary" if failed else "authoritative"
    if pred["tier"] == "authoritative" and failed:
        raise Malformed(failed[0])


def rule_write_scope(state):
    scope = state.predicate["effect"]["pathScope"]
    for write in state.predicate["effect"]["writes"]:
        if write["inScope"] is not any(under(write["path"], s) for s in scope):
            raise Malformed("write-scope-mismatch")


def rule_observed(state):
    if state.predicate["effect"]["observed"] != derive_observed(state.predicate):
        raise Malformed("effect-observed-underivable")


def rule_agreement(state):
    pred = state.predicate
    if pred["agreement"] == "one-sided":
        raise Malformed("agreement-reserved-value")
    if pred["agreement"] != derive_agreement(pred["decision"]["reported"],
                                             pred["effect"]["observed"]):
        raise Malformed("agreement-underivable")


def rule_posture_agreement(state):
    posture = state.predicate["posture"]
    equal = (canonical([posture["reported"], posture["reportedDigest"]])
             == canonical([posture["observed"], posture["observedDigest"]]))
    if posture["agreement"] != ("agree" if equal else "disagree"):
        raise Malformed("posture-agreement-underivable")


def rule_field_evidence(state):
    pred = state.predicate
    evidence = pred["fieldEvidence"]
    if set(evidence) != FIELD_EVIDENCE_KEYS:
        raise Malformed("field-evidence-keys")
    if pred["observation"]["vantage"] == "self" and "substrate-covered" in evidence.values():
        raise Malformed("field-evidence-self-substrate")


RULES = [
    ("statement", rule_statement), ("subject-interval", rule_subject_interval),
    ("required-members", rule_required_members),
    ("closed-vocabularies", rule_closed_vocabularies), ("evaluation", rule_evaluation),
    ("oversight", rule_oversight), ("sequence", rule_sequence),
    ("consumption", rule_consumption), ("delegation", rule_delegation),
    ("principal", rule_principal), ("data-subject", rule_data_subject),
    ("binding", rule_binding), ("request-digest", rule_request_digest),
    ("subject-after-root", rule_subject_after_root),
    ("external-anchor", rule_external_anchor),
    ("remediation-order", rule_remediation_order),
    ("issued-after-sealed", rule_issued_after_sealed), ("empty-tree", rule_empty_tree),
    ("commitment", rule_commitment), ("write-chain", rule_write_chain),
    ("path-scope-literal", rule_path_scope_literal), ("coverage", rule_coverage),
    ("tier", rule_tier), ("write-scope", rule_write_scope), ("observed", rule_observed),
    ("agreement", rule_agreement), ("posture-agreement", rule_posture_agreement),
    ("field-evidence", rule_field_evidence),
]


def verify(raw, predicate_type, observer):
    """The verdict, the first refusal, and the recomputed tier."""
    state = State(None, None, predicate_type)
    try:
        envelope, payload = envelope_payload(raw)
        statement = parse_profile(payload)
        if not isinstance(statement, dict):
            raise Malformed("statement-shape")
        canonical_bytes = canonical(statement).encode("utf-8")
    except Malformed as exc:
        return {"decision": "malformed", "codes": [exc.code]}
    if not signature_holds(envelope, canonical_bytes, observer):
        return {"decision": "malformed", "codes": ["signature-invalid"]}
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict) or not isinstance(statement.get("subject"), list):
        return {"decision": "malformed", "codes": ["statement-shape"]}
    state.statement, state.predicate = statement, predicate
    try:
        for _, rule in RULES:
            rule(state)
    except Malformed as exc:
        return {"decision": "malformed", "codes": [exc.code], "tier": state.derived_tier}
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        return {"decision": "malformed",
                "codes": ["unhandled-shape:%s" % exc.__class__.__name__]}
    return {"decision": "valid", "codes": [], "tier": state.derived_tier}


# ---------------------------------------------------------------------------
# Retained records: Section 4.7, judged beside the record's own verdict
# ---------------------------------------------------------------------------

OTS_MAGIC = bytes.fromhex("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294")
OTS_BITCOIN = bytes.fromhex("0588960d73d71901")
OTS_SHA256, OTS_APPEND, OTS_PREPEND = 0x08, 0xF0, 0xF1
OTS_MAX_BYTES, OTS_MAX_DEPTH = 4096, 256
INCLUSION_V2 = 0x0106
ANCHOR_KINDS = frozenset({"rfc3161", "transparency-log", "opentimestamps"})
ANCHOR_ORIGINS = frozenset({"retainer", "received"})
JWK_ALGORITHMS = {("OKP", "Ed25519"): "Ed25519", ("OKP", "Ed448"): "Ed448",
                  ("EC", "P-256"): "P-256", ("EC", "P-384"): "P-384",
                  ("EC", "P-521"): "P-521"}


class Trust:
    """The tree heads and block headers a manifest hands a verifier."""

    def __init__(self):
        self.heads = []
        self.blocks = []

    @classmethod
    def from_manifest(cls, manifest):
        trust = cls()
        for h in (manifest.get("anchorTrust") or {}).get("treeHeads") or []:
            trust.heads.append((bytes.fromhex(h["logId"]), int(h["treeSize"]),
                                bytes.fromhex(h["rootHash"]), h["timestamp"]))
        for b in (manifest.get("anchorTrust") or {}).get("blockHeaders") or []:
            header = bytes.fromhex(b["header"])
            if len(header) != 80:
                continue
            seconds = int.from_bytes(header[68:72], "little")
            moment = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            trust.blocks.append((int(b["height"]), header[36:68], moment))
        return trust


class Cursor:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        if self.at + n > len(self.data):
            raise ValueError("truncated")
        out = self.data[self.at:self.at + n]
        self.at += n
        return out

    def uint(self, n):
        return int.from_bytes(self.take(n), "big")

    def varuint(self):
        value, shift = 0, 0
        while True:
            byte = self.take(1)[0]
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
            if shift > 56:
                raise ValueError("varuint too long")

    def varbytes(self, limit=OTS_MAX_BYTES):
        n = self.varuint()
        if n > limit:
            raise ValueError("varbytes too long")
        return self.take(n)


def inclusion_proof(proof):
    reader = Cursor(proof)
    if reader.uint(2) != INCLUSION_V2:
        raise ValueError("not an inclusion proof")
    log_id = reader.take(reader.uint(1))
    if not 2 <= len(log_id) <= 127:
        raise ValueError("log id length")
    tree_size, leaf_index = reader.uint(8), reader.uint(8)
    nodes = Cursor(reader.take(reader.uint(2)))
    path = []
    while nodes.at < len(nodes.data):
        node = nodes.take(nodes.uint(1))
        if len(node) < 32:
            raise ValueError("node length")
        path.append(node)
    if reader.at != len(proof):
        raise ValueError("trailing bytes")
    return log_id, tree_size, leaf_index, path


def inclusion_root(leaf, leaf_index, tree_size, path):
    """RFC 9162 2.1.3.2: fn walks the leaf index, sn the last index."""
    if leaf_index >= tree_size:
        return None
    fn, sn = leaf_index, tree_size - 1
    node = hashlib.sha256(b"\x00" + leaf).digest()
    for sibling in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            node = hashlib.sha256(b"\x01" + sibling + node).digest()
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            node = hashlib.sha256(b"\x01" + node + sibling).digest()
        fn >>= 1
        sn >>= 1
    return node if sn == 0 else None


def ots_timestamp(reader, message, out, depth):
    if depth > OTS_MAX_DEPTH:
        raise ValueError("too deep")
    while True:
        tag = reader.take(1)[0]
        more = tag == 0xFF
        if more:
            tag = reader.take(1)[0]
        ots_item(reader, tag, message, out, depth)
        if not more:
            return


def ots_item(reader, tag, message, out, depth):
    if tag == 0x00:
        out.append((message, reader.take(8), reader.varbytes()))
        return
    if tag == OTS_SHA256:
        result = hashlib.sha256(message).digest()
    elif tag in (OTS_APPEND, OTS_PREPEND):
        argument = reader.varbytes()
        result = message + argument if tag == OTS_APPEND else argument + message
    else:
        raise ValueError("unknown operation")
    if len(result) > OTS_MAX_BYTES:
        raise ValueError("message too long")
    ots_timestamp(reader, result, out, depth + 1)


def ots_attestations(proof, envelope_digest):
    reader = Cursor(proof)
    if reader.take(len(OTS_MAGIC)) != OTS_MAGIC or reader.varuint() != 1:
        raise ValueError("not a detached proof")
    if reader.take(1)[0] != OTS_SHA256 or reader.take(32) != envelope_digest:
        raise ValueError("proof over another digest")
    out = []
    ots_timestamp(reader, envelope_digest, out, 0)
    if reader.at != len(proof):
        raise ValueError("trailing bytes")
    return out


def ots_moment(proof, envelope_digest, trust):
    found = []
    for message, kind, payload in ots_attestations(proof, envelope_digest):
        if kind != OTS_BITCOIN:
            continue
        reader = Cursor(payload)
        height = reader.varuint()
        if reader.at != len(payload):
            raise ValueError("trailing bytes")
        for held_height, root, moment in trust.blocks:
            if held_height == height and root == message:
                found.append((height, moment))
    if not found:
        return None
    height, moment = min(found)
    return moment, height


def anchor_time(anchor, envelope_digest, trust):
    kind = anchor.get("kind")
    try:
        proof = base64.b64decode(anchor["proof"], validate=True)
        if kind == "opentimestamps":
            return ots_moment(proof, envelope_digest, trust)
        if kind != "transparency-log":
            return None
        log_id, tree_size, leaf_index, path = inclusion_proof(proof)
    except (KeyError, TypeError, ValueError):
        return None
    root = inclusion_root(envelope_digest, leaf_index, tree_size, path)
    for head_log, head_size, head_root, moment in trust.heads:
        if (head_log, head_size, head_root) == (log_id, tree_size, root):
            return moment, None
    return None


def retention_shape(entry):
    if not isinstance(entry, dict):
        raise Malformed("entry-shape-malformed")
    if not isinstance(entry.get("envelopeDigest"), str) or not isinstance(entry.get("received"), bool):
        raise Malformed("entry-shape-malformed")
    within = entry.get("anchorWithin")
    if isinstance(within, bool) or not isinstance(within, int) or within < 0:
        raise Malformed("entry-shape-malformed")
    anchors = entry.get("anchors")
    if not isinstance(anchors, list):
        raise Malformed("entry-shape-malformed")
    for anchor in anchors:
        if (not isinstance(anchor, dict) or anchor.get("kind") not in ANCHOR_KINDS
                or anchor.get("origin") not in ANCHOR_ORIGINS
                or not isinstance(anchor.get("proof"), str)):
            raise Malformed("entry-shape-malformed")


def date_retained(envelope, entry, issued_at, trust, root_digest=None):
    """The dating result: earliest validating anchor of either origin."""
    try:
        retention_shape(entry)
        digest = hashlib.sha256(canonical(envelope).encode()).hexdigest()
        issued = instant(issued_at)
    except Malformed as exc:
        return {"entry": "malformed", "codes": [exc.code],
                "delegationRoot": {"result": "not-established"}}
    times = []
    for anchor in entry["anchors"]:
        moment = anchor_time(anchor, bytes.fromhex(digest), trust)
        if moment is not None:
            times.append((anchor["origin"], moment[0], moment[1]))
    # earliest by block height when both are opentimestamps anchors, else by time
    def key(item):
        origin, moment, height = item
        if height is not None:
            return (0, height, 0.0)
        return (1, 0, instant(moment).timestamp())
    times.sort(key=key)
    dated_at = times[0][1] if times else None
    retainer = [t for t in times if t[0] == "retainer"]
    retention_time = instant(retainer[0][1]) if retainer else None
    retention_ots = bool(retainer and retainer[0][2] is not None)
    tolerance = OTS_TOLERANCE if retention_ots else SKEW
    received_at = None
    delegation_root = {"result": "not-established"}
    try:
        if entry["received"] != ("receivedAt" in entry):
            raise Malformed("entry-received-at-inconsistent")
        if entry["envelopeDigest"] != digest:
            raise Malformed("entry-envelope-digest-mismatch")
        if entry["received"]:
            received_at = instant(entry["receivedAt"])
        if entry["received"] and not any(a["origin"] == "retainer" for a in entry["anchors"]):
            raise Malformed("entry-retainer-anchor-missing")
        if received_at is not None and received_at < issued - SKEW:
            raise Malformed("entry-received-before-issued")
        if received_at is not None and retention_time is not None:
            if received_at > retention_time + tolerance:
                raise Malformed("entry-received-after-anchor")
        if retention_time is not None:
            start = received_at if received_at is not None else issued
            limit = timedelta(seconds=entry["anchorWithin"]) + tolerance
            if retention_time > start + limit:
                raise Malformed("entry-anchor-late")
        elements = [v for v in entry.get("validationData") or []
                    if isinstance(v, dict) and v.get("for") == "delegation-root"]
        if len(elements) > 1 or (elements and root_digest is None):
            raise Malformed("entry-delegation-root-unexpected")
        if elements:
            try:
                material = base64.b64decode(elements[0]["value"], validate=True)
            except (KeyError, TypeError, ValueError) as exc:
                raise Malformed("entry-delegation-root-unreadable") from exc
            if hashlib.sha256(material).hexdigest() != root_digest:
                raise Malformed("entry-delegation-root-mismatch")
            try:
                keys = json.loads(material, object_pairs_hook=no_dupes)["keys"]
                algorithms = {JWK_ALGORITHMS.get((k.get("kty"), k.get("crv")) ) for k in keys}
                if len(algorithms) != 1 or None in algorithms:
                    raise ValueError("no single algorithm")
                delegation_root = {"result": "established", "algorithm": algorithms.pop()}
            except (Malformed, KeyError, TypeError, ValueError, AttributeError) as exc:
                raise Malformed("entry-delegation-root-unreadable") from exc
    except Malformed as exc:
        out = {"entry": "malformed", "codes": [exc.code],
               "delegationRoot": {"result": "not-established"}}
        if dated_at is not None:
            out["datedAt"] = dated_at
        return out
    out = {"entry": "well-formed", "codes": []}
    if dated_at is not None:
        out["datedAt"] = dated_at
    if entry["received"]:
        out["receipt"] = "asserted-consistent" if retention_time else "asserted-unchecked"
    out["delegationRoot"] = delegation_root
    return out


def verify_retained(raw, predicate_type, observer, trust):
    try:
        bundle = json.loads(raw, object_pairs_hook=no_dupes)
        envelope, entry = bundle["envelope"], bundle["retention"]
    except (Malformed, ValueError, KeyError, TypeError):
        unreadable = {"entry": "malformed", "codes": ["retained-unreadable"],
                      "delegationRoot": {"result": "not-established"}}
        return {"decision": "malformed", "codes": ["retained-unreadable"]}, unreadable
    report = verify(json.dumps(envelope).encode(), predicate_type, observer)
    try:
        _, payload = envelope_payload(json.dumps(envelope).encode())
        pred = parse_profile(payload)["predicate"]
        issued_at = pred["issuedAt"]
        root_digest = (pred.get("delegation") or {}).get("rootDigest")
    except (Malformed, KeyError, TypeError, AttributeError):
        return report, {"entry": "malformed", "codes": ["entry-record-unreadable"],
                        "delegationRoot": {"result": "not-established"}}
    return report, date_retained(envelope, entry, issued_at, trust, root_digest)


# ---------------------------------------------------------------------------
# Records retained together: the set checks (Section 5.4, revision 01)
# ---------------------------------------------------------------------------

def held_keys(pred):
    return {held["operationKey"] for held in consumption_of(pred)["held"]}


def revision(pred):
    return int(consumption_of(pred)["stateRevision"])


def set_stale_revision(group):
    """A permit that read a stale revision and omits a still-held key: one limit
    spent twice (CS7, CS17)."""
    for later in group:
        for earlier in group:
            if later is earlier or revision(later) >= revision(earlier):
                continue
            if later["decision"]["reported"] not in PERMITS:
                continue
            seen = held_keys(later) | {later["decision"].get("operationKey")}
            if any(h["operationKey"] not in seen for h in consumption_of(earlier)["held"]):
                return True
    return False


def set_release_unshown(group):
    """A held permit gone from a later record has to be shown by that operation."""
    shown = {p["decision"].get("operationKey"): p["effect"]["observed"] for p in group}
    for later in group:
        for earlier in group:
            if later is earlier or revision(later) <= revision(earlier):
                continue
            gone = held_keys(earlier) - held_keys(later)
            if any(shown.get(k) not in ("none", "occurred") for k in gone):
                return True
    return False


def denomination(pred):
    consumption = consumption_of(pred)
    asset = consumption.get("asset")
    if asset is None:
        return ("unit", consumption["unit"])
    return ("asset", asset["id"], asset["decimals"])


def set_asset_mismatch(group):
    return len({denomination(pred) for pred in group}) > 1


def set_settled_uncounted(group):
    for settling in group:
        consumption = consumption_of(settling)
        settled = consumption.get("settled")
        if settled is None:
            continue
        key = settling["decision"].get("operationKey")
        amount = settled["amount"]
        for later in group:
            if later is settling or revision(later) <= revision(settling):
                continue
            if key in held_keys(later):
                continue
            if consumption_of(later)["consumed"] < consumption["consumed"] + amount:
                return True
    return False


def claim_scope(pred):
    return (pred["delegation"].get("subject"), tuple(pred["agent"].get("signers") or []))


def set_retry_as_new(predicates, ledger_of):
    carrying = [p for p in predicates if consumption_of(p) is not None]
    for perm in carrying:
        key = perm["decision"].get("operationKey")
        if perm["decision"]["reported"] not in PERMITS or key in held_keys(perm):
            continue
        for hold in carrying:
            if hold is perm or claim_scope(hold) != claim_scope(perm):
                continue
            if key not in held_keys(hold):
                continue
            same_ledger = ledger_of[id(hold)] == ledger_of[id(perm)]
            if same_ledger and revision(perm) < revision(hold):
                continue
            released = any(
                other is not perm
                and other["decision"].get("operationKey") == key
                and claim_scope(other) == claim_scope(perm)
                and other["effect"]["observed"] == "none"
                for other in carrying)
            if not released:
                return True
    return False


def consumption_groups(predicates):
    parent = {}

    def find(digest):
        parent.setdefault(digest, digest)
        while parent[digest] != digest:
            parent[digest] = parent[parent[digest]]
            digest = parent[digest]
        return digest

    carrying = []
    for pred in predicates:
        consumption = consumption_of(pred)
        if consumption is None:
            continue
        digest = consumption["limitDigest"]
        if "supersedes" in consumption:
            parent[find(consumption["supersedes"])] = find(digest)
        carrying.append((digest, pred))
    groups = {}
    for digest, pred in carrying:
        groups.setdefault(find(digest), []).append(pred)
    return list(groups.values())


def consumption_set_findings(predicates):
    groups = consumption_groups(predicates)
    for name, code, check in (("stale-revision", "consumption-set-stale-revision", set_stale_revision),
                              ("release-unshown", "consumption-set-release-unshown", set_release_unshown),
                              ("asset-mismatch", "consumption-set-asset-mismatch", set_asset_mismatch),
                              ("settled-uncounted", "consumption-set-settled-uncounted", set_settled_uncounted)):
        if any(check(group) for group in groups):
            return {"verdict": "malformed", "codes": [code]}
    ledger_of = {id(pred): i for i, group in enumerate(groups) for pred in group}
    if set_retry_as_new(predicates, ledger_of):
        return {"verdict": "malformed", "codes": ["consumption-set-retry-as-new"]}
    return {"verdict": "valid", "codes": []}


def sequence_set_findings(predicates, payloads):
    series = {}
    for pred, payload in zip(predicates, payloads, strict=True):
        sequence = pred.get("sequence")
        if sequence is None:
            continue
        digest = hashlib.sha256(payload).hexdigest()
        series.setdefault(sequence["boundary"], {}).setdefault(sequence["seq"], set()).add(digest)
    if any(len(d) > 1 for held in series.values() for d in held.values()):
        return {"verdict": "malformed", "codes": ["sequence-duplicate"], "missing": []}
    missing = []
    for boundary in sorted(series):
        held = series[boundary]
        missing += [{"boundary": boundary, "seq": n} for n in range(1, max(held)) if n not in held]
    return {"verdict": "valid", "codes": [], "missing": missing}


def verify_set(raw, predicate_type, observer):
    try:
        bundle = parse_profile(raw)
        if not isinstance(bundle, dict) or not isinstance(bundle.get("records"), list):
            raise Malformed("set-unreadable")
        envelopes = [json.dumps(env).encode() for env in bundle["records"]]
    except (Malformed, ValueError, KeyError, TypeError):
        return [], {"verdict": "malformed", "codes": ["set-unreadable"], "missing": []}
    reports = [verify(env, predicate_type, observer) for env in envelopes]
    if any(r["decision"] != "valid" for r in reports):
        return reports, {"verdict": "malformed", "codes": ["set-record-malformed"], "missing": []}
    payloads = [envelope_payload(env)[1] for env in envelopes]
    predicates = [parse_profile(p)["predicate"] for p in payloads]
    joint = consumption_set_findings(predicates)
    if joint["verdict"] != "valid":
        return reports, joint
    return reports, sequence_set_findings(predicates, payloads)


# ---------------------------------------------------------------------------
# The command line: one member at a time, as the corpus judge calls it
# ---------------------------------------------------------------------------

def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(prog="auditrecord_verify",
                                     description="judge one agent-audit-record member")
    parser.add_argument("member")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--entry", default=None, help="the manifest id of this member")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    with open(args.manifest, encoding="utf-8") as handle:
        manifest = json.load(handle)
    entry = None
    if args.entry:
        for candidate in manifest.get("vectors") or []:
            if str(candidate.get("id")) == args.entry:
                entry = candidate
                break
    observer = str((manifest.get("keys") or {}).get("observer", {}).get("publicKey", ""))
    predicate_type = str((entry or {}).get("predicateType") or manifest.get("predicateType", ""))
    trust = Trust.from_manifest(manifest)
    with open(args.member, "rb") as handle:
        raw = handle.read()

    expected = (entry or {}).get("expected") or {}
    result = {"id": args.entry, "kind": (entry or {}).get("kind")}
    if "dating" in expected:
        report, dated = verify_retained(raw, predicate_type, observer, trust)
        result.update(report)
        result["dating"] = dated
    elif "set" in expected:
        reports, joint = verify_set(raw, predicate_type, observer)
        result["records"] = [r["decision"] for r in reports]
        result["recordCodes"] = [r["codes"] for r in reports]
        result["tiers"] = [r.get("tier") for r in reports]
        result["set"] = joint
        try:
            envelopes = [json.dumps(e).encode() for e in parse_profile(raw)["records"]]
            result["withinLimit"] = [within_limit(parse_profile(envelope_payload(e)[1])["predicate"])
                                     for e in envelopes]
        except (Malformed, KeyError, TypeError, ValueError):
            result["withinLimit"] = None
        codes = []
        for r in reports:
            codes.extend(r["codes"])
        result["decision"] = reports[0]["decision"] if reports else "malformed"
        result["codes"] = codes
    else:
        result.update(verify(raw, predicate_type, observer))
        try:
            pred = parse_profile(envelope_payload(raw)[1])["predicate"]
            result["withinLimit"] = within_limit(pred)
        except (Malformed, KeyError, TypeError, ValueError):
            result["withinLimit"] = None
    if args.json:
        sys.stdout.write(json.dumps(result, ensure_ascii=False, sort_keys=True) + "\n")
    else:
        sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
