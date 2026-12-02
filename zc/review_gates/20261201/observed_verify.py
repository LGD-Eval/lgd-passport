#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""observed-effect-conformance — judge one DSSE envelope carrying an Observed
Effect statement, and report the tier it RECOMPUTES.

Contract: `observed_verify.py <statement.json> --json` prints
`{"verdict", "codes", "derivedTier", "effectsIndependentlyObserved",
"absenceEstablished", "vantage"}`.

The predicate is about a mutation interval seen from a vantage the observed
party does not control: the state root before, the state root after, the path
scope the observation covered, and the digest of the authority that permitted
the mutation. The interval alone is not the contribution; binding it to
independently observed execution is.

Thirty-nine rules run in a fixed order, stage one (carried bytes) before stage
two (claims the bytes make), and the FIRST refusal is reported — the corpus pins
one code per member, so rule order is load-bearing:

 stage one  i-json integers · predicate type · required members · closed
            vocabularies · timestamp grammar · interval order · base resolution
            · empty-tree constant · literal path scopes · normalized paths ·
            mutation coherence · write chain · subject binding · code-digest
            shape · invocation-binding shape · read bindings · range preimage ·
            read chain · empty tree holds no bytes · unobserved intervals ·
            coverage coherence · notEstablished shape · named gaps · origin
            carries the vantage · import origin platform · prior commitment
            present · commitment digest · keyid form · signature form ·
            agreement derivable · dual value recomputes
 stage two  commitment signature · commitment order · keyid disjoint ·
            write scope · tier recompute · authoritative carries rows ·
            code-digest policy · invocation-binding policy
 then       the envelope signature over the DSSE PAE

`derivedTier` is recomputed from the record and never copied from it; a
`tier-recompute-mismatch` is invalid, not a silent downgrade.
`absenceEstablished` = valid and recomputed authoritative;
`effectsIndependentlyObserved` = valid and vantage below-observed.

Nothing is imported from the corpus's reader. Ed25519 is `cryptography`; the
commitment preimage is RFC 8785 over four string members; numbers are parsed as
Decimal so the I-JSON bound is decided by value, not spelling.
"""
import argparse
import base64
import binascii
import datetime
import hashlib
import itertools
import json
import re
import sys
from decimal import Decimal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
TIERS = {"voluntary", "authoritative"}
MUTATIONS = {"observed", "none"}
HASH_ALGORITHMS = {"sha256", "sha1"}
VANTAGES = {"below-observed", "peer", "self"}
BASE_RESOLUTIONS = {"supplied", "recorded-parent", "empty-tree"}
READ_STATES = {"bytes-read", "no-bytes-read", "unavailable"}
AGREEMENTS = {"agree", "disagree", "one-sided"}
ORIGINS = {"self", "first-hand", "third-party-control-plane", "log-import"}
IMPORT_ORIGINS = {"third-party-control-plane", "log-import"}
GLOB_METACHARACTERS = set("*?[]{}!")
IJSON_LIMIT = 2 ** 53
TS_GRAMMAR = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
EMPTY_TREE = {
    "sha1": hashlib.sha1(b"tree 0\x00", usedforsecurity=False).hexdigest(),
    "sha256": hashlib.sha256(b"tree 0\x00").hexdigest(),
}
NARRATED_BLOB = b"port: 8080\nmode: strict\n" * 8
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class Malformed(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Invalid(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def ed_verify(public_key, message, signature):
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except Exception:
        return False


def pae(payload_type, payload):
    t = payload_type.encode("utf-8")
    return b"DSSEv1 " + str(len(t)).encode() + b" " + t + b" " + str(len(payload)).encode() \
        + b" " + payload


def no_constants(_token):
    raise Malformed("not-parseable")


def no_duplicates(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise Malformed("duplicate-member")
        seen.add(key)
    return dict(pairs)


def need(obj, *names):
    for name in names:
        if not isinstance(obj, dict) or name not in obj:
            raise Malformed("required-member-absent:" + name)


def lower_hex(value):
    return (isinstance(value, str) and value != ""
            and all(c in "0123456789abcdef" for c in value))


def path_normalized(value, allow_trailing_slash):
    if not isinstance(value, str) or not value.startswith("/"):
        return False
    body = value[1:]
    if body.endswith("/"):
        if not allow_trailing_slash:
            return False
        body = body[:-1]
    if body == "":
        return True
    return all(seg not in ("", ".", "..") for seg in body.split("/"))


def under(path, scope):
    if not isinstance(path, str) or not isinstance(scope, str):
        return False
    prefix = scope if scope.endswith("/") else scope + "/"
    return path == scope.rstrip("/") or path.startswith(prefix)


def in_scope(pred, path):
    return any(under(path, scope) for scope in pred["pathScope"])


def timestamp_ok(value):
    if not isinstance(value, str) or not TS_GRAMMAR.match(value):
        return False
    try:
        datetime.datetime.strptime(value, TS_FORMAT)
    except ValueError:
        return False
    return True


def commitment_of(pred):
    carried = pred["observation"].get("priorCommitment")
    return carried if isinstance(carried, dict) else None


def string_map(members):
    body = ",".join(
        json.dumps(name, ensure_ascii=False, separators=(",", ":"))
        + ":" + json.dumps(members[name], ensure_ascii=False, separators=(",", ":"))
        for name in sorted(members, key=lambda n: n.encode("utf-16-be")))
    return ("{" + body + "}").encode("utf-8")


def commitment_preimage(pred, commitment):
    return string_map({
        "authorityDigest": pred["authorityDigest"],
        "beforeRoot": pred["interval"]["beforeRoot"],
        "intervalId": pred["intervalId"],
        "witnessNonce": commitment["witnessNonce"],
    })


SELF_DERIVABLE = {
    "writes.count": lambda pred: str(len(pred["writes"])),
    "reads.count": lambda pred: str(len(pred["reads"])),
    "pathScope.count": lambda pred: str(len(pred["pathScope"])),
    "interval.beforeRoot": lambda pred: pred["interval"]["beforeRoot"],
    "interval.afterRoot": lambda pred: pred["interval"]["afterRoot"],
    "authorityDigest": lambda pred: pred["authorityDigest"],
}


def over_bound(number):
    return number == number.to_integral_value() and abs(number) >= IJSON_LIMIT


def number_over_bound(node):
    if isinstance(node, bool):
        return False
    if isinstance(node, int):
        return abs(node) >= IJSON_LIMIT
    return isinstance(node, Decimal) and over_bound(node)


class State:
    def __init__(self, statement, policy):
        self.statement, self.policy = statement, policy
        self.predicate = {}
        self.derived_tier = ""


# ------------------------------------------------------------------ stage one


def r_ijson(state):
    def walk(node):
        if number_over_bound(node):
            raise Malformed("integer-not-ijson-safe")
        if isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(state.statement)


def r_predicate_type(state):
    if not state.policy["predicate_type"] or \
            state.statement.get("predicateType") != state.policy["predicate_type"]:
        raise Malformed("predicate-type-unexpected")


def r_required(state):
    pred = state.predicate
    need(pred, "intervalId", "tier", "mutation", "hashAlgorithm", "interval", "pathScope",
         "authorityDigest", "observation", "reads", "writes", "dualValues", "doesNotAssert",
         "issuedAt")
    need(pred["interval"], "beforeRoot", "afterRoot", "baseResolution", "openedAt", "sealedAt")
    need(pred["observation"], "vantage", "coverage", "observedSigners", "origin")


def r_vocabularies(state):
    pred = state.predicate
    for value, known, code in (
            (pred["tier"], TIERS, "tier-unknown"),
            (pred["mutation"], MUTATIONS, "mutation-unknown"),
            (pred["hashAlgorithm"], HASH_ALGORITHMS, "hash-algorithm-unknown"),
            (pred["observation"]["vantage"], VANTAGES, "vantage-unknown"),
            (pred["observation"]["origin"], ORIGINS, "origin-unknown")):
        if not isinstance(value, str) or value not in known:
            raise Malformed(code)


def r_timestamps(state):
    pred = state.predicate
    for member in ("openedAt", "sealedAt"):
        if not timestamp_ok(pred["interval"][member]):
            raise Malformed("timestamp-not-utc-basic:interval." + member)
    if not timestamp_ok(pred["issuedAt"]):
        raise Malformed("timestamp-not-utc-basic:issuedAt")
    commitment = commitment_of(pred)
    if commitment is not None and "committedAt" in commitment:
        if not timestamp_ok(commitment["committedAt"]):
            raise Malformed("timestamp-not-utc-basic:priorCommitment.committedAt")


def r_interval_order(state):
    interval = state.predicate["interval"]
    if interval["openedAt"] >= interval["sealedAt"]:
        raise Malformed("interval-not-ordered")
    if state.predicate["issuedAt"] < interval["sealedAt"]:
        raise Malformed("issued-before-sealed")


def r_base_vocab(state):
    if state.predicate["interval"]["baseResolution"] not in BASE_RESOLUTIONS:
        raise Malformed("base-resolution-unknown")


def r_empty_tree(state):
    interval = state.predicate["interval"]
    if interval["baseResolution"] != "empty-tree":
        return
    if interval["beforeRoot"] != EMPTY_TREE[state.predicate["hashAlgorithm"]]:
        raise Malformed("empty-tree-constant-wrong-algorithm")


def r_scope_literal(state):
    for entry in state.predicate["pathScope"]:
        if not isinstance(entry, str) or not entry.startswith("/"):
            raise Malformed("path-scope-not-absolute")
        if GLOB_METACHARACTERS & set(entry):
            raise Malformed("path-scope-glob-metacharacter")


def r_paths_normalized(state):
    pred = state.predicate
    for entry in pred["pathScope"]:
        if not path_normalized(entry, True):
            raise Malformed("path-scope-not-normalized")
    for row in list(pred["reads"]) + list(pred["writes"]):
        if not isinstance(row, dict) or not path_normalized(row.get("path"), False):
            raise Malformed("path-not-normalized")


def r_mutation_coherence(state):
    pred = state.predicate
    interval = pred["interval"]
    if pred["mutation"] == "none":
        if pred["writes"]:
            raise Malformed("mutation-contradicted-by-writes")
        if interval["beforeRoot"] != interval["afterRoot"]:
            raise Malformed("mutation-none-with-moved-root")
    elif not pred["writes"]:
        raise Malformed("mutation-observed-without-writes")


def r_write_chain(state):
    interval = state.predicate["interval"]
    writes = state.predicate["writes"]
    if not writes:
        return
    cursor = interval["beforeRoot"]
    for row in writes:
        need(row, "path", "preStateDigest", "postStateDigest", "inScope")
        if row["preStateDigest"] != cursor:
            raise Malformed("write-chain-broken")
        cursor = row["postStateDigest"]
    if cursor != interval["afterRoot"]:
        raise Malformed("write-chain-does-not-reach-after-root")


def r_code_digest_shape(state):
    if "codeDigest" not in state.predicate:
        return
    value = state.predicate["codeDigest"]
    if not isinstance(value, dict) or set(value) != {"sha256"}:
        raise Malformed("code-digest-shape")
    if not isinstance(value["sha256"], str) or HEX64.fullmatch(value["sha256"]) is None:
        raise Malformed("code-digest-value")


def r_invocation_shape(state):
    if "invocationBinding" not in state.predicate:
        return
    value = state.predicate["invocationBinding"]
    if not isinstance(value, dict) or set(value) != {"sha256"}:
        raise Malformed("invocation-binding-shape")
    if not isinstance(value["sha256"], str) or HEX64.fullmatch(value["sha256"]) is None:
        raise Malformed("invocation-binding-value")


def r_subject(state):
    pred = state.predicate
    subject = state.statement.get("subject")
    if not isinstance(subject, list) or len(subject) != 1:
        raise Malformed("subject-not-a-single-member")
    member = subject[0]
    need(member, "name", "digest")
    digest = member["digest"]
    algorithm = pred["hashAlgorithm"]
    if not isinstance(digest, dict) or set(digest) != {algorithm}:
        raise Malformed("subject-digest-algorithm-mismatch")
    if digest[algorithm] != pred["interval"]["afterRoot"]:
        raise Malformed("subject-not-the-after-root")


def check_byte_range(span):
    need(span, "start", "end")
    start, end = span["start"], span["end"]
    if isinstance(start, bool) or isinstance(end, bool):
        raise Malformed("byte-range-not-integer")
    if not isinstance(start, int) or not isinstance(end, int):
        raise Malformed("byte-range-not-integer")
    if start < 0:
        raise Malformed("byte-range-negative")
    if end <= start:
        raise Malformed("byte-range-empty")


def r_read_bindings(state):
    for row in state.predicate["reads"]:
        need(row, "path", "preStateDigest", "blobDigest", "readState")
        if row["readState"] not in READ_STATES:
            raise Malformed("read-state-unknown")
        if row["readState"] != "bytes-read":
            if "byteRange" in row or "rangeDigest" in row:
                raise Malformed("read-state-carries-range")
            continue
        need(row, "byteRange", "rangeDigest")
        check_byte_range(row["byteRange"])


def r_range_preimage(state):
    for row in state.predicate["reads"]:
        if row.get("readState") != "bytes-read":
            continue
        blob = state.policy["blobs"].get(row["blobDigest"])
        if blob is None:
            continue
        start, end = row["byteRange"]["start"], row["byteRange"]["end"]
        if end > len(blob):
            raise Malformed("range-digest-preimage-wrong")
        preimage = b"%d\x00%d\x00%d\x00" % (len(blob), start, end) + blob[start:end]
        if row["rangeDigest"] != hashlib.sha256(preimage).hexdigest():
            raise Malformed("range-digest-preimage-wrong")


def r_read_chain(state):
    pred = state.predicate
    reachable = {pred["interval"]["beforeRoot"]}
    for row in pred["writes"]:
        reachable.add(row["postStateDigest"])
    for row in pred["reads"]:
        if row["preStateDigest"] not in reachable:
            raise Malformed("read-pre-state-not-in-interval")


def r_empty_tree_no_bytes(state):
    pred = state.predicate
    before = pred["interval"]["beforeRoot"]
    if before != EMPTY_TREE[pred["hashAlgorithm"]]:
        return
    for row in pred["reads"]:
        if row.get("readState") == "bytes-read" and row.get("preStateDigest") == before:
            raise Malformed("bytes-read-from-the-empty-tree")


def unobserved_spans(coverage):
    spans = coverage["unobservedIntervals"]
    if not isinstance(spans, list):
        raise Malformed("unobserved-interval-malformed")
    for span in spans:
        if not isinstance(span, dict) or set(span) != {"from", "to"}:
            raise Malformed("unobserved-interval-malformed")
        for bound in ("from", "to"):
            if not timestamp_ok(span[bound]):
                raise Malformed("timestamp-not-utc-basic:coverage.unobservedIntervals." + bound)
    return spans


def r_unobserved(state):
    pred = state.predicate
    coverage = pred["observation"]["coverage"]
    if "unobservedIntervals" not in coverage:
        return
    spans = unobserved_spans(coverage)
    interval = pred["interval"]
    for span in spans:
        if span["from"] >= span["to"]:
            raise Malformed("unobserved-interval-not-ordered")
        if span["from"] < interval["openedAt"] or span["to"] > interval["sealedAt"]:
            raise Malformed("unobserved-interval-outside-interval")
    for earlier, later in itertools.pairwise(spans):
        if earlier["to"] >= later["from"]:
            raise Malformed("unobserved-intervals-not-disjoint")


def r_coverage_coherence(state):
    pred = state.predicate
    coverage = pred["observation"]["coverage"]
    need(coverage, "scopeComplete", "gaps")
    if not coverage["scopeComplete"]:
        return
    if coverage.get("unobservedIntervals"):
        raise Malformed("coverage-self-contradictory")
    for gap in coverage["gaps"]:
        if in_scope(pred, gap):
            raise Malformed("coverage-self-contradictory")


def r_not_established_shape(state):
    coverage = state.predicate["observation"]["coverage"]
    if "notEstablished" not in coverage:
        return
    reason = coverage["notEstablished"]
    if not isinstance(reason, str) or not reason.strip():
        raise Malformed("coverage-not-established-without-reason")
    if coverage["scopeComplete"] or coverage["gaps"] or coverage.get("unobservedIntervals"):
        raise Malformed("coverage-shape-ambiguous")


def r_gaps_named(state):
    coverage = state.predicate["observation"]["coverage"]
    if (not coverage["scopeComplete"] and not coverage["gaps"]
            and not coverage.get("unobservedIntervals") and "notEstablished" not in coverage):
        raise Malformed("coverage-incomplete-without-gaps")


def r_origin_vantage(state):
    observation = state.predicate["observation"]
    if observation["vantage"] == "below-observed" and observation["origin"] != "first-hand":
        raise Malformed("origin-cannot-carry-below-observed-vantage")


def r_import_platform(state):
    observation = state.predicate["observation"]
    if observation["origin"] not in IMPORT_ORIGINS:
        return
    runtime = observation.get("runtime")
    if not isinstance(runtime, dict) or runtime.get("platform") != "software-only":
        raise Malformed("import-origin-requires-software-only-platform")


def r_commitment_present(state):
    observation = state.predicate["observation"]
    if observation["vantage"] == "below-observed" and commitment_of(state.predicate) is None:
        raise Malformed("prior-commitment-absent-for-vantage")


def r_commitment_digest(state):
    pred = state.predicate
    commitment = commitment_of(pred)
    if commitment is None:
        return
    need(commitment, "committedAt", "witnessNonce", "commitmentDigest", "keyid", "sig")
    recomputed = hashlib.sha256(commitment_preimage(pred, commitment)).hexdigest()
    if commitment["commitmentDigest"] != recomputed:
        raise Malformed("commitment-digest-mismatch")


def r_keyid_form(state):
    observation = state.predicate["observation"]
    for keyid in observation["observedSigners"]:
        if not lower_hex(keyid):
            raise Malformed("keyid-not-lowercase-hex")
    commitment = commitment_of(state.predicate)
    if commitment is not None and not lower_hex(commitment.get("keyid")):
        raise Malformed("keyid-not-lowercase-hex")


def r_signature_form(state):
    commitment = commitment_of(state.predicate)
    if commitment is None:
        return
    signature = commitment.get("sig")
    if not (isinstance(signature, str) and lower_hex(signature) and len(signature) == 128):
        raise Malformed("commitment-signature-malformed")


def r_agreement(state):
    for row in state.predicate["dualValues"]:
        need(row, "fact", "observedValue", "reportedValue", "agreement")
        if row["agreement"] not in AGREEMENTS:
            raise Malformed("agreement-unknown")
        observed, reported = row["observedValue"], row["reportedValue"]
        if observed == "" and reported == "":
            raise Malformed("dual-value-carries-no-value")
        if observed == "" or reported == "":
            derived = "one-sided"
        elif observed == reported:
            derived = "agree"
        else:
            derived = "disagree"
        if row["agreement"] != derived:
            raise Malformed("agreement-not-derivable")


def r_dual_recompute(state):
    for row in state.predicate["dualValues"]:
        derive = SELF_DERIVABLE.get(row["fact"])
        if derive is None:
            continue
        if row["observedValue"] != derive(state.predicate):
            raise Malformed("dual-value-not-recomputable")


# ------------------------------------------------------------------ stage two


def r_commitment_signature(state):
    pred = state.predicate
    commitment = commitment_of(pred)
    if commitment is None:
        return
    try:
        signature = bytes.fromhex(commitment["sig"])
        public_key = bytes.fromhex(state.policy["observer_public_key"])
    except (ValueError, TypeError) as exc:
        raise Malformed("commitment-signature-unreadable") from exc
    if len(public_key) != 32:
        raise Malformed("commitment-signature-unreadable")
    if not ed_verify(public_key, commitment_preimage(pred, commitment), signature):
        raise Invalid("commitment-signature-invalid")


def r_commitment_order(state):
    commitment = commitment_of(state.predicate)
    if commitment is None:
        return
    if commitment["committedAt"] >= state.predicate["interval"]["openedAt"]:
        raise Invalid("commitment-not-prior")


def r_keyid_disjoint(state):
    observation = state.predicate["observation"]
    commitment = commitment_of(state.predicate)
    if commitment is None:
        return
    if commitment["keyid"] in observation["observedSigners"]:
        raise Invalid("commitment-keyid-not-disjoint")


def r_write_scope(state):
    pred = state.predicate
    for row in pred["writes"]:
        covered = in_scope(pred, row["path"])
        if covered != bool(row["inScope"]):
            raise Invalid("write-in-scope-mislabelled")
        if not covered and pred["tier"] == "authoritative":
            raise Invalid("write-outside-path-scope")


def r_tier_recompute(state):
    pred = state.predicate
    observation = pred["observation"]
    coverage = observation["coverage"]
    clauses = {
        "authoritative-vantage-not-independent": observation["vantage"] == "below-observed",
        "authoritative-empty-path-scope": bool(pred["pathScope"]),
        "authoritative-coverage-incomplete": bool(coverage["scopeComplete"])
        or not any(in_scope(pred, gap) for gap in coverage["gaps"]),
        "authoritative-coverage-not-established": "notEstablished" not in coverage,
        "authoritative-interval-not-observed": not coverage.get("unobservedIntervals"),
    }
    derived = "authoritative" if all(clauses.values()) else "voluntary"
    state.derived_tier = derived
    if pred["tier"] == derived:
        return
    if pred["tier"] == "authoritative":
        for code, held in clauses.items():
            if not held:
                raise Invalid(code)
    raise Invalid("tier-recompute-mismatch")


def r_authoritative_rows(state):
    pred = state.predicate
    if pred["tier"] != "authoritative":
        return
    if not pred["reads"] and not pred["writes"]:
        raise Invalid("authoritative-without-observed-rows")


def r_code_digest_policy(state):
    expected = state.policy["expected_code_digest"]
    if expected == "":
        return
    if not isinstance(expected, str) or HEX64.fullmatch(expected) is None:
        raise Invalid("code-digest-policy-invalid")
    if "codeDigest" not in state.predicate:
        raise Invalid("code-digest-required")
    value = state.predicate["codeDigest"]
    if not isinstance(value, dict) or value.get("sha256") != expected:
        raise Invalid("code-digest-mismatch")


def r_invocation_policy(state):
    expected = state.policy["expected_invocation_binding"]
    if expected == "":
        return
    if not isinstance(expected, str) or HEX64.fullmatch(expected) is None:
        raise Invalid("invocation-binding-policy-invalid")
    if "invocationBinding" not in state.predicate:
        raise Invalid("invocation-binding-required")
    value = state.predicate["invocationBinding"]
    if not isinstance(value, dict) or value.get("sha256") != expected:
        raise Invalid("invocation-binding-mismatch")


RULES = (
    r_ijson, r_predicate_type, r_required, r_vocabularies, r_timestamps, r_interval_order,
    r_base_vocab, r_empty_tree, r_scope_literal, r_paths_normalized, r_mutation_coherence,
    r_write_chain, r_subject, r_code_digest_shape, r_invocation_shape, r_read_bindings,
    r_range_preimage, r_read_chain, r_empty_tree_no_bytes, r_unobserved, r_coverage_coherence,
    r_not_established_shape, r_gaps_named, r_origin_vantage, r_import_platform,
    r_commitment_present, r_commitment_digest, r_keyid_form, r_signature_form, r_agreement,
    r_dual_recompute, r_commitment_signature, r_commitment_order, r_keyid_disjoint,
    r_write_scope, r_tier_recompute, r_authoritative_rows, r_code_digest_policy,
    r_invocation_policy,
)


def report(verdict, codes, derived_tier="", vantage=""):
    return {
        "verdict": verdict,
        "codes": codes,
        "derivedTier": derived_tier,
        "vantage": vantage,
        "effectsIndependentlyObserved": verdict == "valid" and vantage == "below-observed",
        "absenceEstablished": verdict == "valid" and derived_tier == "authoritative",
    }


def verify(raw, policy):
    try:
        envelope = json.loads(raw, object_pairs_hook=no_duplicates, parse_constant=no_constants)
        payload = base64.b64decode(envelope["payload"], validate=True)
        statement = json.loads(payload, object_pairs_hook=no_duplicates,
                               parse_constant=no_constants, parse_float=Decimal)
    except Malformed as exc:
        return report("malformed", [exc.code])
    except Exception:
        return report("malformed", ["not-parseable"])
    if not isinstance(statement, dict):
        return report("malformed", ["not-parseable"])
    state = State(statement, policy)
    try:
        if statement.get("_type") != STATEMENT_TYPE:
            raise Malformed("statement-type-unexpected")
        predicate = statement.get("predicate")
        if not isinstance(predicate, dict):
            raise Malformed("unhandled-shape:predicate")
        state.predicate = predicate
        for rule in RULES:
            rule(state)
    except Malformed as exc:
        return report("malformed", [exc.code], state.derived_tier)
    except Invalid as exc:
        return report("invalid", [exc.code], state.derived_tier)
    except (KeyError, TypeError) as exc:
        return report("malformed", ["unhandled-shape:" + exc.__class__.__name__])
    try:
        signature = base64.b64decode(envelope["signatures"][0]["sig"], validate=True)
        public_key = bytes.fromhex(state.policy["observer_public_key"])
    except Exception:
        return report("malformed", ["envelope-signature-unreadable"], state.derived_tier)
    if len(public_key) != 32 or not isinstance(envelope.get("payloadType"), str):
        return report("malformed", ["envelope-signature-unreadable"], state.derived_tier)
    if not ed_verify(public_key, pae(envelope["payloadType"], payload), signature):
        return report("invalid", ["envelope-signature-invalid"], state.derived_tier)
    vantage = str(state.predicate["observation"]["vantage"])
    return report("valid", [], state.derived_tier, vantage)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="observed_verify")
    parser.add_argument("statement")
    parser.add_argument("--manifest", default="")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    manifest_path = args.manifest or os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(args.statement)))),
        "MANIFEST.json")
    manifest = json.load(open(manifest_path, encoding="utf-8"))
    policy = {
        "predicate_type": str(manifest.get("predicateType", "")),
        "observer_public_key": str(manifest.get("keys", {}).get("observer", {})
                                   .get("publicKey", "")),
        "blobs": {hashlib.sha256(NARRATED_BLOB).hexdigest(): NARRATED_BLOB},
        "expected_code_digest": "",
        "expected_invocation_binding": "",
    }
    out = verify(open(args.statement, "rb").read(), policy)
    sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
    return 0 if out["verdict"] == "valid" else 1


if __name__ == "__main__":
    raise SystemExit(main())
