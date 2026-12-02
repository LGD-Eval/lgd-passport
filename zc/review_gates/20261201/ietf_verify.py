#!/usr/bin/env python3
"""Verifier for three individual Internet-Drafts of the October 2026 SCITT
wave, written from each draft's own structures and from the rule table the
suite states. Reads one case file, prints {verdict, codes}.

Three drafts, three procedures:
  air  — draft-emirdag-scitt-ai-agent-execution-01: COSE_Sign1/ES256 hash chain
  cll  — draft-mih-scitt-checkpointed-local-log-02: checkpoint registration
  sid  — draft-gruszka-scitt-statement-identification-02: statement identity

Only the verdict is normative. The codes name where our reader stopped first.
"""
import datetime
import hashlib
import json
import struct
import sys

import cbor

KEYS = {
    "air-operator": {"alg": "ES256",
                     "x": "7cedf0394221ca10e222e1e53b5f81205e39ec2145df78ed5e2f6ed7da11b17b",
                     "y": "a047c50ec3c7c3ff6bd0efcc1ac1674296441b3fd52fec7763373ea704b0ef0b"},
    "cll-producer": {"alg": "Ed25519",
                     "publicKey": "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"},
    "sid-issuer": {"alg": "Ed25519",
                   "publicKey": "1831d195d17773f68240dd53d6bd178d20bca88801da011ac113a0fc22776e32"},
}


class Refuse(Exception):
    def __init__(self, code, verdict="invalid"):
        self.code = code
        self.verdict = verdict


def ed25519_ok(pub_hex, msg, sig):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(sig, msg)
        return True
    except Exception:
        return False


def es256_ok(key, msg, sig):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    x, y = int(key["x"], 16), int(key["y"], 16)
    pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    candidates = [sig]
    if len(sig) == 64:
        candidates.append(utils.encode_dss_signature(int.from_bytes(sig[:32], "big"),
                                                     int.from_bytes(sig[32:], "big")))
    for s in candidates:
        try:
            pub.verify(s, msg, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            continue
    return False


def sig_structure(prot_bytes, payload):
    return cbor.dumps(["Signature1", prot_bytes, b"", payload])


def cose(hex_bytes):
    t = cbor.loads_strict(bytes.fromhex(hex_bytes))
    if not isinstance(t, cbor.Tag) or t.tag != 18:
        raise Refuse("cose-malformed", "malformed")
    body = t.value
    if not isinstance(body, list) or len(body) != 4:
        raise Refuse("cose-malformed", "malformed")
    prot_bytes, unprot, payload, sig = body
    if not isinstance(prot_bytes, bytes) or not isinstance(payload, bytes):
        raise Refuse("cose-malformed", "malformed")
    return prot_bytes, unprot, payload, sig, body


def claims(header):
    c = header.get(15)
    if not isinstance(c, dict) or not isinstance(c.get(1), str) or not isinstance(c.get(2), str):
        raise Refuse("cose-malformed", "malformed")
    return c


def as_bytes(v):
    if isinstance(v, bytes):
        return v
    try:
        return bytes.fromhex(v)
    except Exception:
        return v.encode()


def parse_time(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))


# ---------------------------------------------------------------- air
def air(case):
    head = None
    chain = []
    before = case.get("predecessors", [])
    for hexrec in before + case.get("candidates", []):
        prot_bytes, unprot, payload, sig, body = cose(hexrec)
        header = cbor.loads_strict(prot_bytes)
        if header.get(1) != -7:
            raise Refuse("cose-malformed", "malformed")
        c = claims(header)
        for field in ("content_hash", "prev_chain_hash", "chain_hash",
                      "sequence_number", "action_timestamp_ms", "agent_id"):
            if field not in header:
                raise Refuse("cose-malformed", "malformed")
        if not es256_ok(KEYS["air-operator"], sig_structure(prot_bytes, payload), sig):
            raise Refuse("signature-invalid")

        content = hashlib.sha256(payload).digest()
        if content != header["content_hash"]:
            raise Refuse("content-hash-mismatch")

        agent_id = header["agent_id"].encode("utf-8")
        pre = (header["content_hash"] + header["prev_chain_hash"]
               + struct.pack(">Q", header["action_timestamp_ms"])
               + struct.pack(">I", len(agent_id)) + agent_id)
        if hashlib.sha256(pre).digest() != header["chain_hash"]:
            raise Refuse("chain-hash-mismatch")

        body_json = json.loads(payload)
        if (body_json.get("action_timestamp_ms") != header["action_timestamp_ms"]
                or body_json.get("agent_id") != header["agent_id"]):
            raise Refuse("header-payload-disagree")

        # One position, one history: two Issuer-signed records claiming the
        # same (agent_id, sequence_number) are an equivocation before they are
        # a chain problem.
        if any(h["agent_id"] == header["agent_id"]
               and h["sequence_number"] == header["sequence_number"]
               and h["chain_hash"] != header["chain_hash"] for h in chain):
            raise Refuse("chain-position-equivocation")

        if head is None:
            if header["prev_chain_hash"] != b"\x00" * 32:
                raise Refuse("prev-chain-hash-mismatch")
            if header["sequence_number"] != 0:
                raise Refuse("sequence-gap")
        else:
            if header["prev_chain_hash"] != head["chain_hash"]:
                raise Refuse("prev-chain-hash-mismatch")
            if header["sequence_number"] != head["sequence_number"] + 1:
                raise Refuse("sequence-gap")
            if header["action_timestamp_ms"] < head["action_timestamp_ms"]:
                raise Refuse("timestamp-regression")
        head = header
        chain.append(header)
    return {"verdict": "valid", "codes": []}


# ---------------------------------------------------------------- cll
def cll(case):
    prot_bytes, unprot, payload, sig, body = cose(case["checkpoint"])
    header = cbor.loads_strict(prot_bytes)
    if header.get(1) != -19:
        raise Refuse("cose-malformed", "malformed")
    identity = case["logIdentity"]
    c = claims(header)
    if (c[1], c[2]) != (identity["iss"], identity["sub"]):
        raise Refuse("cose-malformed", "malformed")

    if not ed25519_ok(KEYS["cll-producer"]["publicKey"],
                      sig_structure(prot_bytes, payload), sig):
        raise Refuse("signature-invalid")

    # Section 4.2 binds the producer to a deterministic encoding; a map that
    # repeats a key or orders them unsorted is two statements in one body.
    try:
        decoded = cbor.loads_strict(payload)
    except cbor.DuplicateKey:
        raise Refuse("cbor-not-deterministic", "malformed")
    if cbor.canonical(decoded) != payload or cbor.canonical(header) != prot_bytes:
        raise Refuse("cbor-not-deterministic", "malformed")

    if decoded.get("kind") != "cll-checkpoint":
        raise Refuse("claims-malformed", "malformed")
    for f in ("log_size", "prev_size"):
        if isinstance(decoded.get(f), bool) or not isinstance(decoded.get(f), int):
            raise Refuse("claims-malformed", "malformed")
    for f in ("issued_at", "commitment"):
        if not isinstance(decoded.get(f), bytes) and not isinstance(decoded.get(f), str):
            raise Refuse("claims-malformed", "malformed")
    if not isinstance(decoded.get("cadence"), int) or isinstance(decoded.get("cadence"), bool):
        raise Refuse("claims-malformed", "malformed")

    service = next(s for s in case["services"] if s["name"] == case["registerAt"])
    history = service["history"]
    issued = parse_time(decoded["issued_at"] if isinstance(decoded["issued_at"], str)
                        else decoded["issued_at"].decode())
    clock = parse_time(case["clock"])

    if history:
        last = history[-1]
        if decoded["prev_size"] != last["log_size"] or \
                as_bytes(last["commitment"]) != as_bytes(decoded["prev_commitment"]):
            raise Refuse("not-continuous")
        if issued < parse_time(last["issued_at"]):
            raise Refuse("issued-at-regression")
    else:
        if decoded["prev_size"] != 0:
            raise Refuse("not-continuous")

    if (clock - issued).total_seconds() > decoded["cadence"]:
        raise Refuse("registration-late")

    for other in case["services"]:
        if other["name"] == case["registerAt"]:
            continue
        for row in other["history"]:
            if row["log_size"] == decoded["log_size"] and \
                    as_bytes(row["commitment"]) != as_bytes(decoded["commitment"]):
                raise Refuse("history-fork")
    return {"verdict": "valid", "codes": []}


# ---------------------------------------------------------------- sid
def sid(case):
    prot_bytes, unprot, payload, sig, body = cose(case["candidate"])
    try:
        header = cbor.loads_strict(prot_bytes)
    except cbor.DuplicateKey:
        raise Refuse("cbor-duplicate-key", "malformed")

    if not ed25519_ok(KEYS["sid-issuer"]["publicKey"], sig_structure(prot_bytes, payload), sig):
        raise Refuse("signature-invalid")

    # The identifier is a digest over the bytes that were signed. Read over the
    # deterministic encoding of the protected header, so a header reserialised
    # in another key order names the same statement.
    canonical_prot = cbor.canonical(header)
    digest = hashlib.sha256(sig_structure(canonical_prot, payload)).hexdigest()
    reference = case["reference"]["triple"][2]
    if digest != reference:
        raise Refuse("reference-mismatch")
    return {"verdict": "valid", "codes": []}


def examine(case):
    draft = case["draft"]
    try:
        if "ai-agent-execution" in draft:
            return air(case)
        if "checkpointed-local-log" in draft:
            return cll(case)
        if "statement-identification" in draft:
            return sid(case)
        raise Refuse("unknown-draft", "malformed")
    except Refuse as exc:
        return {"verdict": exc.verdict, "codes": [exc.code]}
    except (KeyError, ValueError, TypeError):
        return {"verdict": "malformed", "codes": ["case-shape"]}


def main(argv):
    case = json.load(open(argv[0]))
    res = examine(case)
    print(json.dumps(res))
    return 0 if res["verdict"] != "malformed" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
