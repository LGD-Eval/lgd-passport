#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent-decision/v0.1 — an independent reader for `tool_calls[].args_hash`.

The RFC (in-toto/attestation#554) says `args_hash` is SHA-256 over the RFC 8785
bytes of the argument object, and that each call carries `args_state`. It leaves
open which bytes "the argument object" means, which is why two producers hash one
call differently; these rules close that and this reader applies them in order.

Contract: `agentdecision_verify.py <statement.json> --key <hex> [--arguments <json>] --json`

Order, and the first refusal is the answer:
  signature -> statement -> predicate shape -> args_state -> presence -> format ->
  disclosed arguments (object, no repeated member, integer range, finite double) ->
  the hash itself.
"""
import argparse
import base64
import hashlib
import json
import math
from decimal import Decimal
import re
import sys

STATEMENT = "https://in-toto.io/Statement/v1"
PREDICATE = "https://auxidus.dev/attestation/agent-decision/v0.1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATES = frozenset({"recorded", "redacted", "unavailable", "not_recorded"})
HASHED = frozenset({"recorded", "redacted"})
UNHASHED = frozenset({"unavailable", "not_recorded"})
DECISIONS = frozenset({"allow", "deny"})
INT_LIMIT = 2 ** 53 - 1
ARGS_HASH = re.compile(r"sha256:[0-9a-f]{64}")
MY_INTEGER = re.compile(r"-?(?:0|[1-9][0-9]*)")
MY_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.(?:[0-9]+))?(?:[eE][+-]?[0-9]+)?")
WS = re.compile(r"[ \t\n\r]*")


class Refuse(Exception):
    def __init__(self, verdict, code):
        super().__init__(code)
        self.verdict, self.code = verdict, code


def canonical(node):
    """RFC 8785: sorted by UTF-16 code unit, no insignificant space."""
    if node is None:
        return "null"
    if node is True:
        return "true"
    if node is False:
        return "false"
    if isinstance(node, str):
        return json.dumps(node, ensure_ascii=False, separators=(",", ":"))
    if isinstance(node, int):
        return str(node)
    if isinstance(node, float):
        return number_text(node)
    if isinstance(node, list):
        return "[" + ",".join(canonical(item) for item in node) + "]"
    if isinstance(node, dict):
        keys = sorted(node, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(canonical(k) + ":" + canonical(node[k]) for k in keys) + "}"
    raise Refuse("malformed", "arguments-not-json")


def number_text(value):
    """RFC 8785 3.2.2.3: the ECMA-262 Number::toString spelling."""
    if value != value or value in (float("inf"), float("-inf")):
        raise Refuse("malformed", "arguments-number-overflow")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    dec = Decimal(repr(abs(value)))
    _, digit_tuple, exponent = dec.as_tuple()
    digits = list(digit_tuple)
    while len(digits) > 1 and digits[-1] == 0:
        digits.pop()
        exponent += 1
    text = "".join(str(d) for d in digits)
    # n: the position of the decimal point, counted from the first digit
    n = len(text) + exponent
    if 0 < n <= 21:
        if len(text) <= n:
            body = text + "0" * (n - len(text))
        else:
            body = text[:n] + "." + text[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + text
    else:
        mantissa = text[0] + ("." + text[1:] if len(text) > 1 else "")
        power = n - 1
        body = mantissa + "e" + ("+" if power >= 0 else "-") + str(abs(power))
    return sign + body


def parse_args(text):
    """One JSON object under the RFC 8259 rules the record's own claim needs:
    no repeated member anywhere, integer literals inside RFC 7493's range, every
    other number a finite double."""
    try:
        value = json.loads(text, parse_float=float, parse_constant=_reject_constant)
    except _Rejected as exc:
        raise Refuse("malformed", exc.code) from exc
    except ValueError as exc:
        raise Refuse("malformed", "arguments-not-json") from exc
    if not isinstance(value, dict):
        raise Refuse("malformed", "arguments-not-json")
    _no_repeats(text)
    _integers(text)
    return value


class _Rejected(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _reject_constant(_text):
    raise _Rejected("arguments-number-overflow")


def _no_repeats(text):
    def hook(pairs):
        seen = {}
        for key, item in pairs:
            if key in seen:
                raise _Rejected("arguments-duplicate-member")
            seen[key] = item
        return seen
    try:
        json.loads(text, object_pairs_hook=hook)
    except _Rejected as exc:
        raise Refuse("malformed", exc.code) from exc
    except ValueError:
        pass


def _integers(text):
    """Walk the text: an integer literal (no fraction, no exponent) is held to
    -(2^53-1)..2^53-1; a number with either is a double and must be finite."""
    index = 0
    n = len(text)

    def fail(code):
        raise Refuse("malformed", code)

    def scan_string(at):
        at += 1
        while at < n:
            if text[at] == "\\":
                at += 2
                continue
            if text[at] == '"':
                return at + 1
            at += 1
        fail("arguments-not-json")

    while index < n:
        ch = text[index]
        if ch == '"':
            index = scan_string(index)
            continue
        if ch in "-0123456789":
            match = MY_NUMBER.match(text, index)
            if match:
                literal = match.group(0)
                if MY_INTEGER.fullmatch(literal):
                    if abs(int(literal)) > INT_LIMIT:
                        fail("arguments-integer-unsafe")
                else:
                    value = float(literal)
                    if not math.isfinite(value):
                        fail("arguments-number-overflow")
                index = match.end()
                continue
        index += 1


def verify(statement_path, arguments_path, key_hex):
    with open(statement_path, "rb") as handle:
        raw = handle.read()
    try:
        envelope = json.loads(raw)
        payload = base64.b64decode(envelope["payload"], validate=True)
    except (ValueError, KeyError, TypeError) as exc:
        raise Refuse("malformed", "statement-malformed") from exc
    if not isinstance(envelope, dict) or envelope.get("payloadType") != PAYLOAD_TYPE:
        raise Refuse("malformed", "statement-malformed")
    try:
        statement = json.loads(payload)
        canonical_statement = canonical(statement).encode("utf-8")
    except (ValueError, Refuse) as exc:
        raise Refuse("malformed", "statement-malformed") from exc

    key = bytes.fromhex(key_hex)
    message = b"DSSEv1 %d %s %d %s" % (len(PAYLOAD_TYPE.encode()), PAYLOAD_TYPE.encode(),
                                       len(canonical_statement), canonical_statement)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    signatures = envelope.get("signatures")
    held = False
    for entry in signatures if isinstance(signatures, list) else []:
        try:
            sig = base64.b64decode(entry["sig"], validate=True)
            Ed25519PublicKey.from_public_bytes(key).verify(sig, message)
            held = True
            break
        except Exception:
            continue
    if not held:
        raise Refuse("invalid", "signature-invalid")

    if not isinstance(statement, dict) or statement.get("_type") != STATEMENT:
        raise Refuse("malformed", "statement-malformed")
    if statement.get("predicateType") != PREDICATE:
        raise Refuse("malformed", "statement-malformed")
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or not subjects:
        raise Refuse("malformed", "statement-malformed")
    for subject in subjects:
        if (not isinstance(subject, dict) or not isinstance(subject.get("name"), str)
                or not subject["name"] or not isinstance(subject.get("digest"), dict)
                or not isinstance(subject["digest"].get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", subject["digest"]["sha256"])):
            raise Refuse("malformed", "statement-malformed")

    pred = statement.get("predicate")
    if not isinstance(pred, dict):
        raise Refuse("malformed", "predicate-malformed")
    for field, kind in (("agent_id", str), ("decided_at", str), ("principal", dict),
                        ("policy_evaluations", list), ("tool_calls", list)):
        if not isinstance(pred.get(field), kind):
            raise Refuse("malformed", "predicate-malformed")
    if not isinstance(pred["principal"].get("subject"), str) or not pred["principal"]["subject"]:
        raise Refuse("malformed", "predicate-malformed")
    if not pred["policy_evaluations"] or not pred["tool_calls"]:
        raise Refuse("malformed", "predicate-malformed")
    for evaluation in pred["policy_evaluations"]:
        if not isinstance(evaluation, dict) or evaluation.get("decision") not in DECISIONS:
            raise Refuse("malformed", "predicate-malformed")
        if not isinstance(evaluation.get("policy"), str):
            raise Refuse("malformed", "predicate-malformed")

    calls = pred["tool_calls"]
    for call in calls:
        if not isinstance(call, dict) or not isinstance(call.get("name"), str):
            raise Refuse("malformed", "predicate-malformed")
        if "args_state" not in call:
            raise Refuse("malformed", "args-state-missing")
        if call["args_state"] not in STATES:
            raise Refuse("malformed", "args-state-unknown")
    for call in calls:
        state = call["args_state"]
        if state in HASHED and "args_hash" not in call:
            raise Refuse("malformed", "args-hash-required")
        if state in UNHASHED and "args_hash" in call:
            raise Refuse("malformed", "args-hash-forbidden")
    for call in calls:
        if "args_hash" in call:
            if not isinstance(call["args_hash"], str) or not ARGS_HASH.fullmatch(call["args_hash"]):
                raise Refuse("malformed", "args-hash-format")

    prove = [call for call in calls if call["args_state"] == "recorded"]
    if prove:
        if arguments_path is None:
            raise Refuse("malformed", "arguments-not-json")
        with open(arguments_path, "rb") as handle:
            text = handle.read().decode("utf-8", "replace")
        value = parse_args(text)
        digest = "sha256:" + hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()
        for call in prove:
            if call["args_hash"] != digest:
                raise Refuse("invalid", "args-hash-mismatch")
    return "valid", None


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agentdecision_verify")
    parser.add_argument("statement")
    parser.add_argument("--key", required=True)
    parser.add_argument("--arguments", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        verdict, code = verify(args.statement, args.arguments, args.key)
    except Refuse as exc:
        verdict, code = exc.verdict, exc.code
    out = {"verdict": verdict, "codes": [code] if code else []}
    sys.stdout.write(json.dumps(out) + "\n")
    return 0 if verdict == "valid" else 1


if __name__ == "__main__":
    raise SystemExit(main())
