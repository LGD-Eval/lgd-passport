#!/usr/bin/env python3
"""cardreceipt_verify.py — an external verifier for agent-card-receipt/v1.

Contract: cardreceipt_verify.py agent-card-receipt/v1 <case-dir> --json
stdout: one JSON object with ``decision`` and ``reason``; exit 0 accept / 1 reject.

A receipt binds an evaluation to the exact A2A Agent Card an agent serves. It names
the card by the SHA-256 of the card's RFC 8785 form without its top-level
``signatures`` (A2A 8.4.1 rules 2 and 3), states a validity window, and points at a
signed revocation list. The eleven checks below run in the corpus's fixed order and
the first one that fails is the answer.

No code is imported from the corpus package. RFC 8785 comes from jcs_verify.py
(this repository's own canonicalizer, itself validated against the a2a-jcs suite);
Ed25519 comes from `cryptography`, with an openssl PEM fallback.
"""
import base64, hashlib, json, re, sys

import jcs_verify

SUITE = "agent-card-receipt/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
RECEIPT_TYPE = "https://w3id.org/agent-evidence/predicate/v1/agent-card-receipt"
REVOCATIONS_PAYLOAD_TYPE = ("application/vnd.agent-evidence.agent-card-receipt-revocations.v1"
                            "+json")
RESULTS = ("fail", "degraded", "pass_indirect", "pass")
TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
HEX = re.compile(r"[0-9a-f]{64}")
THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")
I_JSON_LIMIT = 2**53


class Malformed(ValueError):
    pass


def strict_object(raw, parse_int=None):
    if raw is None:
        raise Malformed("absent")
    dups = []
    def hook(pairs):
        seen = {}
        for k, v in pairs:
            if k in seen:
                dups.append(k)
            seen[k] = v
        return seen
    def no_const(name):
        raise Malformed("%s is not JSON" % name)
    try:
        v = json.loads(raw.decode("utf-8"), object_pairs_hook=hook, parse_constant=no_const,
                       parse_int=parse_int)
    except (UnicodeDecodeError, ValueError) as e:
        raise Malformed(str(e))
    if dups:
        raise Malformed("duplicate member %r" % dups[0])
    if not isinstance(v, dict):
        raise Malformed("not an object")
    return v


def sec(text):
    """Whole seconds since the epoch for `YYYY-MM-DDTHH:MM:SSZ`."""
    if not isinstance(text, str) or not TIME.fullmatch(text):
        raise Malformed("time %r" % (text,))
    import calendar, datetime
    d = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    return int(d.timestamp())


def need(cond, what):
    if not cond:
        raise Malformed(what)


def text_of(v):
    need(isinstance(v, str) and v != "", "empty or not text")
    return v


def https(v):
    need(isinstance(v, str) and v.startswith("https://") and len(v) > 8, "not an https URL")
    return v


def sha_digest(v):
    need(isinstance(v, dict) and list(v) == ["sha256"] and isinstance(v["sha256"], str)
         and bool(HEX.fullmatch(v["sha256"])), "digest")
    return v["sha256"]


def members(v, required, optional=()):
    need(isinstance(v, dict), "not an object")
    keys = set(v)
    need(required <= keys and keys <= set(required) | set(optional), "members %s" % sorted(keys))


def bounded_int(t):
    v = int(t)
    need(abs(v) < I_JSON_LIMIT, "integer outside the I-JSON range")
    return v


def b64(v):
    need(isinstance(v, str), "base64 text")
    try:
        return base64.b64decode(v, validate=True)
    except Exception:
        raise Malformed("base64")


def ed25519_verify(key, msg, sig):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(key).verify(sig, msg)
        return True
    except ImportError:
        pass
    except Exception:
        return False
    import os, subprocess, tempfile, shutil
    d = tempfile.mkdtemp()
    try:
        der = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00" + key
        pem = b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END PUBLIC KEY-----\n"
        open(os.path.join(d, "k.pem"), "wb").write(pem)
        open(os.path.join(d, "m"), "wb").write(msg)
        open(os.path.join(d, "s"), "wb").write(sig)
        return subprocess.call(["openssl", "pkeyutl", "-verify", "-pubin",
                                "-inkey", os.path.join(d, "k.pem"), "-rawin",
                                "-in", os.path.join(d, "m"), "-sigfile", os.path.join(d, "s")],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
    finally:
        shutil.rmtree(d, ignore_errors=True)


def pae(payload_type, payload):
    """DSSE Pre-Authentication Encoding: DSSEv1 <len type> <type> <len body> <body>."""
    return (b"DSSEv1 " + str(len(payload_type)).encode() + b" " + payload_type.encode()
            + b" " + str(len(payload)).encode() + b" " + payload)


def card_digest(raw):
    """SHA-256 of RFC 8785 of the card as served, without top-level `signatures`."""
    card = strict_object(raw, parse_int=bounded_int)
    return hashlib.sha256(jcs_verify.signing_input(card)).hexdigest()


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def statement_failure(stmt, predicate_type):
    if set(stmt) != {"_type", "subject", "predicateType", "predicate"}:
        return "statement_malformed"
    if stmt["_type"] != STATEMENT_TYPE:
        return "statement_type_wrong"
    if stmt["predicateType"] != predicate_type:
        return "predicate_type_wrong"
    try:
        subject = stmt["subject"]
        need(isinstance(subject, list) and len(subject) == 1, "one subject")
        members(subject[0], {"name", "digest"})
        text_of(subject[0]["name"])
        sha_digest(subject[0]["digest"])
    except Malformed:
        return "subject_malformed"
    return None


def receipt_predicate(p):
    members(p, {"run", "result", "registryDigest", "issuedAt", "validUntil", "revocationList"},
            {"agentKeyThumbprints"})
    members(p["run"], {"predicateType", "digest"})
    https(p["run"]["predicateType"])
    sha_digest(p["run"]["digest"])
    need(p["result"] in RESULTS, "result")
    sha_digest(p["registryDigest"])
    sec(p["issuedAt"])
    sec(p["validUntil"])
    https(p["revocationList"])
    if "agentKeyThumbprints" in p:
        t = p["agentKeyThumbprints"]
        need(isinstance(t, list) and t != [], "thumbprints")
        need(all(isinstance(v, str) and THUMBPRINT.fullmatch(v) for v in t), "thumbprint")
        need(t == sorted(set(t)), "thumbprints sorted and unique")


def revocation_failure(raw, key, now, receipt_digest):
    if raw is None:
        return "revocation_list_absent"
    try:
        env = strict_object(raw)
        members(env, {"payloadType", "payload", "signatures"})
        need(env["payloadType"] == REVOCATIONS_PAYLOAD_TYPE, "payloadType")
        payload = b64(env["payload"])
        sigs = env["signatures"]
        need(isinstance(sigs, list) and sigs != [], "signatures")
        sig_bytes = []
        for item in sigs:
            members(item, {"sig"}, {"keyid"})
            sig_bytes.append(b64(item["sig"]))
        listing = strict_object(payload)
        members(listing, {"issuedAt", "nextUpdate", "revoked"})
        need(sec(listing["issuedAt"]) < sec(listing["nextUpdate"]), "window")
        rev = listing["revoked"]
        need(isinstance(rev, list), "revoked")
        need(all(isinstance(r, str) and HEX.fullmatch(r) for r in rev), "revoked entry")
        need(rev == sorted(set(rev)), "revoked sorted and unique")
    except Malformed:
        return "revocation_list_malformed"
    msg = pae(REVOCATIONS_PAYLOAD_TYPE, payload)
    if not any(ed25519_verify(key, msg, s) for s in sig_bytes):
        return "revocation_list_signature"
    if not (sec(listing["issuedAt"]) <= now < sec(listing["nextUpdate"])):
        return "revocation_list_stale"
    if receipt_digest in listing["revoked"]:
        return "receipt_revoked"
    return None


def judge(case_dir):
    stmt_raw = read(case_dir + "/statement.json")
    card_raw = read(case_dir + "/card.json")
    rev_raw = read(case_dir + "/revocations.json")
    try:
        ctx = strict_object(read(case_dir + "/context.json"))
        now = sec(ctx["now"])
        key = b64(ctx["issuerKey"])
    except (Malformed, KeyError) as e:
        return "reject", "statement_malformed", {"detail": "context.json: %s" % e}

    # 1-4: the Statement's own shape
    try:
        stmt = strict_object(stmt_raw)
    except Malformed:
        return "reject", "statement_malformed", None
    failure = statement_failure(stmt, RECEIPT_TYPE)
    if failure:
        return "reject", failure, None

    # 5: the predicate
    try:
        receipt_predicate(stmt["predicate"])
    except Malformed as e:
        return "reject", "predicate_malformed", {"detail": str(e)}
    issued = sec(stmt["predicate"]["issuedAt"])
    until = sec(stmt["predicate"]["validUntil"])

    # 6: the window
    if issued >= until:
        return "reject", "validity_window_inverted", None

    # 7/8: the card and the digest that binds it
    try:
        digest = card_digest(card_raw if card_raw is not None else b"")
    except (Malformed, jcs_verify.Refusal) as e:
        return "reject", "card_malformed", {"detail": str(e)}
    if stmt["subject"][0]["digest"]["sha256"] != digest:
        return "reject", "card_digest_mismatch", {"subject": stmt["subject"][0]["digest"]["sha256"],
                                                  "card": digest}

    # 9: the check time against the window
    if now < issued:
        return "reject", "receipt_not_yet_valid", None
    if now >= until:
        return "reject", "receipt_expired", None

    # 10: the revocation list, and 11: whether it names this receipt
    rc = revocation_failure(rev_raw, key, now, hashlib.sha256(stmt_raw or b"").hexdigest())
    if rc:
        return "reject", rc, None
    return "accept", "receipt_current", None


def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    if len(args) < 2:
        print(json.dumps({"error": "usage: cardreceipt_verify.py agent-card-receipt/v1 <case-dir> --json"}))
        return 2
    suite, case_dir = args[0], args[1]
    if suite != SUITE:
        print(json.dumps({"decision": "reject", "reason": "unknown_suite", "suite": suite}))
        return 1
    decision, reason, extra = judge(case_dir)
    out = {"decision": decision, "reason": reason}
    if extra:
        out.update(extra)
    print(json.dumps(out, ensure_ascii=False))
    return 0 if decision == "accept" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
