#!/usr/bin/env python3
"""Independent verifier for suite synthetic-agent-registration-classification/v1.

Classifies one candidate registration record against a fixture context: does the
record earn registration credit, and if not, which rule refuses it first. Own code;
strict JSON (UTF-8, no duplicate members, no NaN) and a constrained ASCII canonical
form are implemented here.
Contract: <verifier> <case-dir>|case.json --json
prints {"registration_credit","reason","decision"}; exit 0 credited, 1 refused, 3 unusable.
"""
import base64, datetime, hashlib, json, os, sys

A_PREFIX = b"BUDDYLISTS_TEST_REGISTRATION_V1\x00"
R_PREFIX = b"BUDDYLISTS_TEST_RECEIPT_V1\x00"
OK = "registration_evidence_sufficient_for_fixture"


class StrictError(ValueError):
    pass


def _dups(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise StrictError("duplicate")
    return dict(pairs)


def _const(name):
    raise StrictError("nonfinite")


def decode(b):
    try:
        text = b.decode("utf-8")
    except UnicodeDecodeError:
        raise StrictError("utf8")
    try:
        return json.loads(text, object_pairs_hook=_dups, parse_constant=_const)
    except StrictError:
        raise
    except ValueError as e:
        raise StrictError("json") from e


def canon(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(v):
    return "sha256:" + hashlib.sha256(canon(v)).hexdigest()


def verify_sig(msg, sig_b64, pub_b64):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64, validate=True))
        pub.verify(base64.b64decode(sig_b64, validate=True), msg)
        return True
    except Exception:
        return False


def _id(v):
    return isinstance(v, str) and v != ""


CORE_TYPES = {
    "event_type": lambda v: isinstance(v, str),
    "intake_state": lambda v: isinstance(v, str),
    "agent_id": _id,
    "swarm_id": _id,
    "parent_agent_id": lambda v: v is None or _id(v),
    "consent": lambda v: isinstance(v, bool),
    "consent_scope": lambda v: isinstance(v, str),
    "challenge_nonce": _id,
}
CH_TYPES = {
    "agent_id": _id, "swarm_id": _id, "challenge_nonce": _id,
    "agent_public_key": lambda v: isinstance(v, str),
    "issued_at": lambda v: isinstance(v, str),
    "expires_at": lambda v: isinstance(v, str),
}


def typed(obj, spec):
    return isinstance(obj, dict) and all(k in obj and ok(obj[k]) for k, ok in spec.items())


def ids(v):
    return isinstance(v, list) and all(_id(x) for x in v)


def types_hold(rec, ctx):
    if not (isinstance(rec, dict) and isinstance(ctx, dict)):
        return False
    rr = rec.get("registry_receipt")
    return (typed(rec.get("core"), CORE_TYPES)
            and isinstance(rec.get("agent_public_key"), str)
            and isinstance(rec.get("agent_signature"), str)
            and isinstance(rr, dict) and isinstance(rr.get("body"), dict)
            and isinstance(rr.get("signature"), str)
            and isinstance(ctx.get("evaluation_time"), str)
            and ids(ctx.get("prior_registered_swarms"))
            and ids(ctx.get("prior_registered_agents"))
            and isinstance(ctx.get("trusted_registry_public_key"), str)
            and typed(ctx.get("issued_challenge"), CH_TYPES))


def t(s):
    d = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("naive")
    return d.astimezone(datetime.timezone.utc)


def core_refusal(core, ctx):
    if core.get("event_type") != "registration":
        return "not_registration_event"
    if core.get("intake_state") != "durably_committed":
        return "not_durably_committed"
    if core.get("consent") is not True:
        return "consent_not_affirmative"
    if core.get("consent_scope") != "registration":
        return "consent_scope_mismatch"
    if core.get("parent_agent_id") is not None:
        return "ephemeral_or_child_agent"
    if core.get("swarm_id") in ctx["prior_registered_swarms"]:
        return "swarm_already_registered"
    if core.get("agent_id") in ctx["prior_registered_agents"]:
        return "agent_already_registered"
    return None


def challenge_refusal(core, ctx):
    ch = ctx["issued_challenge"]
    if any(ch.get(k) != core.get(k) for k in ("agent_id", "swarm_id", "challenge_nonce")):
        return "challenge_binding_mismatch"
    now = t(ctx["evaluation_time"])
    if not (t(ch["issued_at"]) <= now < t(ch["expires_at"])):
        return "challenge_expired_or_not_yet_issued"
    if ch.get("consumed") is True:
        return "challenge_replayed"
    if ch.get("consumed") is not False:
        return "challenge_state_unverified"
    return None


def proof_refusal(rec, ctx):
    core = rec["core"]
    pub = rec["agent_public_key"]
    if pub != ctx["issued_challenge"]["agent_public_key"]:
        return "challenge_key_mismatch"
    if not verify_sig(A_PREFIX + canon(core), rec["agent_signature"], pub):
        return "agent_proof_invalid"
    rr = rec["registry_receipt"]
    body = rr["body"]
    if (body.get("record_digest") != digest(core) or body.get("agent_id") != core["agent_id"]
            or body.get("swarm_id") != core["swarm_id"] or body.get("status") != "committed"):
        return "durable_receipt_binding_mismatch"
    if not verify_sig(R_PREFIX + canon(body), rr["signature"], ctx["trusted_registry_public_key"]):
        return "durable_receipt_signature_invalid"
    return None


def classify(rec, ctx):
    if not types_hold(rec, ctx):
        return False, "malformed_or_missing_evidence"
    try:
        r = (core_refusal(rec["core"], ctx) or challenge_refusal(rec["core"], ctx)
             or proof_refusal(rec, ctx))
        return (False, r) if r is not None else (True, OK)
    except (KeyError, TypeError, ValueError, OverflowError, AttributeError):
        return False, "malformed_or_missing_evidence"


def load(path):
    if os.path.isdir(path):
        d = path
    else:
        d = os.path.dirname(os.path.abspath(path))
    with open(os.path.join(d, "record.json"), "rb") as f:
        rb = f.read()
    with open(os.path.join(d, "context.json"), "rb") as f:
        cb = f.read()
    try:
        return decode(rb), decode(cb)
    except StrictError:
        return None, None


def main():
    args = [x for x in sys.argv[1:] if x != "--json"]
    if not args:
        print(json.dumps({"decision": "contradicted", "registration_credit": False,
                          "reason": "malformed_or_missing_evidence"}, separators=(",", ":")))
        return 1
    rec, ctx = load(args[0])
    if rec is None:
        ans = (False, "evidence_bytes_not_strict_json")
    else:
        ans = classify(rec, ctx)
    print(json.dumps({"decision": "supported" if ans[0] else "contradicted",
                      "registration_credit": ans[0], "reason": ans[1]}, separators=(",", ":")))
    return 0 if ans[0] else 1


if __name__ == "__main__":
    sys.exit(main())
