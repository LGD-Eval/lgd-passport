#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""self-reported-record-conformance — independent verifier (stdlib + `cryptography`).

A runtime's own account of a session, made of turns, a memory store, two ledgers,
and a block of caller-supplied provenance fields. Six rules, applied in order, and
**every rule that refuses is reported** — a member failing three rules is not a
member failing one.

  1. `rule_wellformed` — the record can be read at all under the shape it declares;
  2. `rule_turn_attestation` — every turn is signed by the key the record names;
  3. `rule_memory_digest_over_named_path` — the digest reported is the digest of the
     bytes at the named path;
  4. `rule_attesting_key_disjoint` — the attesting key is not one the record says the
     runtime itself holds;
  5. `rule_ledgers_agree` — every ledger names the same change set;
  6. `rule_field_coverage` — a field claiming substrate coverage carries a covering
     signature by a key outside the self-signer set; a field declaring
     `producer_asserted` carries no `coveredBy` at all.

Usage: `selfrecord_verify.py <member.json> --json`. Answers
`{"decision": "valid"|"invalid"|"malformed", "reason": <first code>, "reasons": [...]}`;
exit 0 valid, 1 invalid, 2 malformed.
"""
import base64
import binascii
import json
import re
import sys

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = (
    "https://probityai.github.io/agent-evidence-vectors/predicate/v1/self-reported-record"
)
TURN_CONTEXT = "agent-evidence/self-reported-record/v1/turn"
FIELD_CONTEXT = "agent-evidence/self-reported-record/v1/field"
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX64_ANY = re.compile(r"[0-9a-fA-F]{64}")
HEX_DIGITS = re.compile(r"(?:[0-9a-fA-F]{2})*")
RFC3339_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
SIGNATURE_ALPHABET = re.compile(r"[A-Za-z0-9+/=]*")
LONE_SURROGATE = re.compile("[\ud800-\udfff]")
VOCABULARIES = {
    "originKind": ("self", "third-party-control-plane", "log-import"),
    "attestationTier": ("voluntary", "authoritative"),
    "observationVantage": ("substrate", "artifact"),
    "observationDirectness": ("intercepted", "reconstructed"),
}
FIELD_EVIDENCE = ("substrate_covered", "producer_asserted")
REQUIRED = ("recordId", "sessionId", "hashAlgorithm", "originKind", "attestationTier",
            "observationVantage", "observationDirectness", "attestingKey", "selfSigners",
            "turns", "memoryReads", "ledgers", "fields", "doesNotAssert", "issuedAt")
CONTAINERS = ("selfSigners", "turns", "memoryReads", "ledgers", "fields")
CODE_OF_RULE = {
    "rule_wellformed": "record-malformed",
    "rule_turn_attestation": "turn-unsigned-by-attesting-key",
    "rule_memory_digest_over_named_path": "memory-digest-not-over-named-path",
    "rule_attesting_key_disjoint": "attesting-key-in-self-signers",
    "rule_ledgers_agree": "ledger-members-disagree",
    "rule_field_coverage": "field-claims-coverage-uncovered",
}


class Number:
    __slots__ = ("is_float", "text")

    def __init__(self, text, is_float):
        self.text, self.is_float = text, is_float


def _int(text):
    return Number(text, False)


def _float(text):
    return Number(text, True)


def _constant(name):
    raise ValueError(name)


def _scrub(value):
    if isinstance(value, str):
        return LONE_SURROGATE.sub("\ufffd", value)
    if isinstance(value, list):
        return [_scrub(i) for i in value]
    if isinstance(value, dict):
        return {_scrub(k): _scrub(v) for k, v in value.items()}
    return value


def decode(raw):
    text = raw.decode("utf-8").lstrip(" \t\n\r")
    decoder = json.JSONDecoder(parse_int=_int, parse_float=_float, parse_constant=_constant)
    value, end = decoder.raw_decode(text)
    if text[end:].strip(" \t\n\r"):
        raise ValueError("extra data after the statement")
    return _scrub(value)


def canonical(value):
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, Number):
        if value.is_float:
            raise ValueError("float")
        return "0" if value.text == "-0" else value.text
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical(i) for i in value) + "]"
    if isinstance(value, dict):
        names = sorted(value, key=lambda n: n.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(json.dumps(n, ensure_ascii=False) + ":" + canonical(value[n])
                              for n in names) + "}"
    raise ValueError("unsupported type")


def preimage(members):
    try:
        return canonical(members).encode("utf-8")
    except ValueError:
        return None


def s(value):
    return value if isinstance(value, str) else ""


def obj(value):
    return value if isinstance(value, dict) else {}


def arr(value):
    return value if isinstance(value, list) else []


def hex64(value):
    return isinstance(value, str) and HEX64.fullmatch(value) is not None


def ed25519_ok(public_hex, payload, signature_b64):
    if HEX_DIGITS.fullmatch(public_hex) is None:
        return False
    try:
        public = bytes.fromhex(public_hex)
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, binascii.Error):
        return False
    if len(public) != 32 or len(signature) != 64:
        return False
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, payload)
        return True
    except Exception:
        return False


def subject_wellformed(value):
    subject = arr(value)
    if len(subject) != 1:
        return False
    entry = obj(subject[0])
    if not isinstance(entry.get("name"), str):
        return False
    return hex64(obj(entry.get("digest")).get("sha256"))


def turns_wellformed(p):
    for item in arr(p["turns"]):
        row = obj(item)
        attested = obj(row.get("attestedBy"))
        if not isinstance(row.get("turnId"), str):
            return False
        signature = attested.get("sig")
        if not hex64_any(attested.get("keyid")) or not isinstance(signature, str):
            return False
        if SIGNATURE_ALPHABET.fullmatch(signature) is None:
            return False
        if not isinstance(row.get("changeIds"), list):
            return False
    return True


def hex64_any(value):
    return isinstance(value, str) and HEX64_ANY.fullmatch(value) is not None


def memory_wellformed(p):
    for item in arr(p["memoryReads"]):
        row = obj(item)
        if not isinstance(row.get("path"), str):
            return False
        if not hex64_any(row.get("assertedDigest")) or not hex64_any(row.get("pathDigest")):
            return False
    return True


def ledgers_wellformed(p):
    for item in arr(p["ledgers"]):
        row = obj(item)
        if not isinstance(row.get("name"), str) or not isinstance(row.get("members"), list):
            return False
    return True


def fields_wellformed(p):
    for item in arr(p["fields"]):
        row = obj(item)
        if not isinstance(row.get("name"), str) or not isinstance(row.get("value"), str):
            return False
        if s(row.get("evidence")) not in FIELD_EVIDENCE:
            return False
        covering = obj(row.get("coveredBy")).get("sig")
        if isinstance(covering, str) and SIGNATURE_ALPHABET.fullmatch(covering) is None:
            return False
    return True


def scalars_wellformed(p):
    for member, allowed in VOCABULARIES.items():
        if s(p[member]) not in allowed:
            return False
    if s(p["hashAlgorithm"]) != "sha256":
        return False
    key = obj(p["attestingKey"])
    if not hex64_any(key.get("keyid")) or not hex64_any(key.get("publicKey")):
        return False
    if not all(hex64_any(k) for k in arr(p["selfSigners"])):
        return False
    if len(arr(p["ledgers"])) < 2:
        return False
    return RFC3339_UTC.fullmatch(s(p["issuedAt"])) is not None


def rule_wellformed(statement):
    if s(statement.get("_type")) != STATEMENT_TYPE:
        return False
    if s(statement.get("predicateType")) != PREDICATE_TYPE:
        return False
    if not subject_wellformed(statement.get("subject")):
        return False
    p = statement.get("predicate")
    if not isinstance(p, dict):
        return False
    if any(m not in p for m in REQUIRED):
        return False
    return (all(isinstance(p[n], list) for n in CONTAINERS)
            and scalars_wellformed(p) and turns_wellformed(p)
            and memory_wellformed(p) and ledgers_wellformed(p) and fields_wellformed(p))


def rule_turn_attestation(p):
    public = s(obj(p["attestingKey"]).get("publicKey"))
    for item in arr(p["turns"]):
        row = obj(item)
        payload = preimage({
            "changeIds": row.get("changeIds"), "context": TURN_CONTEXT,
            "goalMarker": row.get("goalMarker"), "priorTurn": row.get("priorTurn"),
            "sessionId": p["sessionId"], "turnId": row.get("turnId"),
        })
        signature = s(obj(row.get("attestedBy")).get("sig"))
        if payload is None or not ed25519_ok(public, payload, signature):
            return False
    return True


def rule_memory_digest_over_named_path(p):
    for item in arr(p["memoryReads"]):
        row = obj(item)
        if s(row.get("assertedDigest")) != s(row.get("pathDigest")):
            return False
    return True


def rule_attesting_key_disjoint(p):
    keyid = s(obj(p["attestingKey"]).get("keyid"))
    return all(s(signer) != keyid for signer in arr(p["selfSigners"]))


def rule_ledgers_agree(p):
    first = None
    for item in arr(p["ledgers"]):
        members = sorted({s(m) for m in arr(obj(item).get("members"))})
        if first is None:
            first = members
        elif members != first:
            return False
    return True


def field_covered(row, p, self_signers):
    key = obj(row.get("coveredBy"))
    if not key or s(key.get("keyid")) in self_signers:
        return False
    payload = preimage({"context": FIELD_CONTEXT, "name": row.get("name"),
                        "recordId": p["recordId"], "value": row.get("value")})
    if payload is None:
        return False
    return ed25519_ok(s(key.get("publicKey")), payload, s(key.get("sig")))


def rule_field_coverage(p):
    self_signers = {s(x) for x in arr(p["selfSigners"])}
    for item in arr(p["fields"]):
        row = obj(item)
        if s(row.get("evidence")) == "producer_asserted":
            if "coveredBy" in row:
                return False
            continue
        if not field_covered(row, p, self_signers):
            return False
    return True


CHECKS = {
    "rule_turn_attestation": rule_turn_attestation,
    "rule_memory_digest_over_named_path": rule_memory_digest_over_named_path,
    "rule_attesting_key_disjoint": rule_attesting_key_disjoint,
    "rule_ledgers_agree": rule_ledgers_agree,
    "rule_field_coverage": rule_field_coverage,
}
ORDER = tuple(CHECKS)


def firing_rules(statement):
    if not rule_wellformed(statement):
        return ["rule_wellformed"]
    p = obj(statement.get("predicate"))
    return [name for name in ORDER if not CHECKS[name](p)]


def verdict_of(firing):
    if not firing:
        return "valid", []
    codes = [CODE_OF_RULE[n] for n in firing]
    return ("malformed" if firing == ["rule_wellformed"] else "invalid"), codes


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    path = args[-1]
    try:
        statement = decode(open(path, "rb").read())
    except (ValueError, RecursionError, UnicodeDecodeError):
        print(json.dumps({"decision": "malformed", "reason": "record-malformed",
                          "reasons": ["record-malformed"]}, sort_keys=True))
        return 2
    firing = firing_rules(obj(statement) if isinstance(statement, dict) else {})
    verdict, codes = verdict_of(firing)
    print(json.dumps({"decision": verdict, "reason": codes[0] if codes else None,
                      "reasons": codes}, sort_keys=True))
    return {"valid": 0, "invalid": 1, "malformed": 2}[verdict]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
