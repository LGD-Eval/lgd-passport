#!/usr/bin/env python3
"""Judge lifecycle-binding/v1 record sets: does the authenticated execution report name
the action the authenticated control authorized, for one decision and one instruction?

Each record carries its own tag and pre-image: tag
`agent-evidence/lifecycle-binding/v1/{decision,control,execution}/{hash,signature}`, one LF, then
RFC 8785 bytes — of the record without `integrity.current`/`integrity.signature` for the hash, and
of `{"current","suite"}` under the producer's bound suite for the signature.

Written from the suite's rule text and state order; it does not import the corpus package.
Ed25519 is ours (RFC 8032); canonical bytes are RFC 8785 (JCS); strict I-JSON is ours.

    lifecyclebinding_verify.py <record.json> --json
    exit 0 satisfied, 1 failure or refused, 2 missing / not_evaluated / indeterminate
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from aigen_verify import canon, ed25519_verify  # noqa: E402

TYPES = ("decision", "control", "execution")
TAGS = {("agent-evidence/lifecycle-binding/%s/%s/%s" % (v, t, p)).encode("ascii")
        for v in ("v1",) for t in TYPES for p in ("hash", "signature")}
MEMBERS = {
    "decision": {"lifecycle_version", "artifact_type", "record_id", "producer", "integrity"},
    "control": {"lifecycle_version", "artifact_type", "record_id", "producer", "integrity",
                "decision_ref", "instruction_id", "boundary_side", "authorized_action_digest"},
    "execution": {"lifecycle_version", "artifact_type", "record_id", "producer", "integrity",
                  "decision_ref", "instruction_id", "executed_action_digest"},
}
HEX = frozenset("0123456789abcdef")
EXIT = {"satisfied": 0, "failure": 1, "refused": 1, "missing": 2, "not_evaluated": 2,
        "indeterminate": 2}


class Refuse(Exception):
    pass


def _pairs(items):
    out = {}
    for k, v in items:
        if k in out:
            raise Refuse("no_duplicate_member")
        out[k] = v
    return out


def _int(text):
    v = int(text)
    if abs(v) > 2 ** 53 - 1:
        raise Refuse("record_shape")
    return v


def _float(text):
    v = float(text)
    if v in (float("inf"), float("-inf")) or v != v:
        raise Refuse("record_shape")
    return v


def _no_surrogate(v):
    if isinstance(v, str):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
            raise Refuse("record_shape")
    elif isinstance(v, list):
        for x in v:
            _no_surrogate(x)
    elif isinstance(v, dict):
        for k, x in v.items():
            _no_surrogate(k)
            _no_surrogate(x)


def parse_records(text):
    try:
        value = json.loads(text, object_pairs_hook=_pairs, parse_int=_int, parse_float=_float,
                           parse_constant=lambda c: (_ for _ in ()).throw(Refuse("record_shape")))
    except Refuse:
        raise
    except ValueError:
        raise Refuse("record_shape")
    _no_surrogate(value)
    if not isinstance(value, list):
        raise Refuse("record_shape")
    return value


def _tag(kind, purpose):
    text = "agent-evidence/lifecycle-binding/v1/%s/%s" % (kind, purpose)
    raw = text.encode("ascii")
    if raw not in TAGS:
        raise Refuse("unregistered_tag")
    return raw


def _sha(v) -> bool:
    return isinstance(v, str) and len(v) == 71 and v.startswith("sha256:") and \
        not set(v[7:]) - HEX


def _admit(record):
    if not isinstance(record, dict):
        raise Refuse("record_shape")
    if record.get("lifecycle_version") != "v1" or record.get("artifact_type") not in TYPES:
        raise Refuse("unregistered_tag")
    kind = record["artifact_type"]
    if not MEMBERS[kind] <= set(record):
        raise Refuse("record_shape")
    names = ["record_id", "producer"] + ([] if kind == "decision" else ["instruction_id"])
    if any(not isinstance(record[n], str) or not record[n] for n in names):
        raise Refuse("record_shape")
    integrity = record["integrity"]
    if not isinstance(integrity, dict) or not _sha(integrity.get("current")) \
            or not isinstance(integrity.get("signature"), dict) \
            or not isinstance(integrity["signature"].get("value"), str):
        raise Refuse("record_shape")
    if kind != "decision" and (not isinstance(record["decision_ref"], dict)
                               or not isinstance(record["decision_ref"].get("record_id"), str)):
        raise Refuse("record_shape")
    if kind == "control" and record["boundary_side"] not in ("issuer", "receiver"):
        raise Refuse("record_shape")
    for pointer in ("authorized_action_digest", "executed_action_digest"):
        if pointer in record and not _sha(record[pointer]):
            raise Refuse("record_shape")
    return record


def _hash_input(record) -> bytes:
    body = {k: v for k, v in record.items() if k != "integrity"}
    rest = {k: v for k, v in record["integrity"].items() if k not in ("current", "signature")}
    if rest:
        body["integrity"] = rest
    return _tag(record["artifact_type"], "hash") + b"\n" + canon(body).encode()


def _authenticated(record, bindings) -> bool:
    binding = bindings.get(record["producer"])
    if binding is None or binding.get("suite") != "ed25519":
        return False
    if "sha256:" + hashlib.sha256(_hash_input(record)).hexdigest() != \
            record["integrity"]["current"]:
        return False
    message = _tag(record["artifact_type"], "signature") + b"\n" + \
        canon({"current": record["integrity"]["current"], "suite": binding["suite"]}).encode()
    try:
        return bool(ed25519_verify(bytes.fromhex(binding["public_key_hex"]), message,
                                   bytes.fromhex(record["integrity"]["signature"]["value"])))
    except ValueError:
        return False


def _self_authorized(controls, executions, bindings) -> bool:
    """An issuer-side control signed by a key that signs an execution, under any producer name."""
    executing = {bindings[e["producer"]]["public_key_hex"] for e in executions}
    return any(bindings[c["producer"]]["public_key_hex"] in executing
               for c in controls if c["boundary_side"] == "issuer")


def group_states(records, bindings, revocation):
    ids = [r["record_id"] for r in records]
    shared = {i for i in ids if ids.count(i) > 1}
    decisions = {r["record_id"]: r for r in records if r["artifact_type"] == "decision"}
    groups = {}
    for record in records:
        if record["artifact_type"] != "decision":
            groups.setdefault((record["decision_ref"]["record_id"],
                               record["instruction_id"]), []).append(record)
    states = {}
    for key, members in groups.items():
        controls = [m for m in members if m["artifact_type"] == "control"]
        executions = [m for m in members if m["artifact_type"] == "execution"]
        if ({m["record_id"] for m in members} | {key[0]}) & shared:
            states[key] = "indeterminate"
        elif executions and not controls:
            states[key] = "not_evaluated"
        elif not any(c["boundary_side"] == "issuer" for c in controls) or not executions \
                or key[0] not in decisions:
            states[key] = "missing"
        elif not all(_authenticated(r, bindings) for r in [decisions[key[0]], *members]):
            states[key] = "failure"
        elif any(revocation.get(r["producer"], {}).get("state") != "active"
                 for r in [decisions[key[0]], *members]):
            states[key] = "not_evaluated"
        elif _self_authorized(controls, executions, bindings):
            states[key] = "failure"
        else:
            authorized = {c["authorized_action_digest"] for c in controls}
            executed = {e["executed_action_digest"] for e in executions}
            states[key] = "satisfied" if len(authorized) == 1 and authorized == executed \
                else "failure"
    return states


def judge(case) -> dict:
    try:
        records = [_admit(r) for r in parse_records(case["records_text"])]
    except Refuse as refused:
        return {"decision": "refused", "reason": str(refused.args[0])}
    states = set(group_states(records, case["bindings"], case["revocation"]).values())
    if not states:
        return {"decision": "missing", "reason": "missing" if records else "empty_denominator"}
    for state in ("failure", "indeterminate", "not_evaluated", "missing"):
        if state in states:
            return {"decision": state, "reason": state}
    return {"decision": "satisfied", "reason": "satisfied"}


def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    if not args:
        print(__doc__)
        return 2
    answer = judge(json.loads(Path(args[0]).read_text(encoding="utf-8")))
    print(json.dumps(answer, sort_keys=True) if "--json" in argv[1:] else
          "%s %s" % (answer["decision"], answer["reason"]))
    return EXIT[answer["decision"]]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
