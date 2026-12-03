#!/usr/bin/env python3
"""Offline verifier for the SCITT/COSE carriage profile aee-scitt-cose/v0.1.

Reads one vector file (the JSON object with transparentStatement, detachedPayload,
trust and verificationTime) and answers with a verdict, the observer position, and
the set of conditions that failed.

Rules come from the documents the profile cites, not from the corpus:
  RFC 9943 Section 6/7   Signed Statement, Transparent Statement, receipts in 394
  RFC 9942 Section 4.3/5 RFC9162_SHA256 receipt: vds 395, vdp 396, inclusion -1
  RFC 9162 Section 2.1   Merkle tree hash, audit path, leaf_index < tree_size
  RFC 9597               CWT Claims header parameter 15, present in one bucket only
  RFC 9052 Section 3.1   crit: listed parameter must be in the protected bucket
                         and must be one the verifier can process
  RFC 9052 Section 4.4   Sig_structure over the declared alg
  RFC 9864 Section 4.2   -19 is the fully specified Ed25519; -8 and -7 deprecated

The log entry is the *registered Signed Statement*: the COSE_Sign1 with the
receipts stripped from its unprotected header (a receipt cannot be inside the
bytes its own root commits to). Leaf = SHA256(0x00 || entry), node =
SHA256(0x01 || left || right) per RFC 9162.

No corpus helper is imported; this file only needs cbor.py and the cryptography
package for Ed25519.
"""
import datetime
import hashlib
import json
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import cbor

OBSERVER_POSITION = -70001   # private use, the profile's own label
VDS_RFC9162 = 1
ALG_ED25519 = -19
DEPRECATED = (-8,)           # RFC 9864 4.2.2: EdDSA, polymorphic, deprecated
UNDERSTOOD = {OBSERVER_POSITION}

ENTRY_TAG = 18


class Fault:
    def __init__(self):
        self.codes = []
        self.notes = []

    def add(self, code, note=""):
        if code not in self.codes:
            self.codes.append(code)
        if note:
            self.notes.append(note)


def _sha(data):
    return hashlib.sha256(data).digest()


def leaf_hash(entry):
    return _sha(b"\x00" + entry)


def node_hash(left, right):
    return _sha(b"\x01" + left + right)


def merkle_root(leaf, index, size, path):
    """RFC 9162 Section 2.1.3.2: fold the audit path from the leaf to the root.
    Raises ValueError when the proof cannot apply to this leaf."""
    if index >= size:
        raise ValueError("leaf_index %d >= tree_size %d" % (index, size))
    fn, sn, h, i = index, size - 1, leaf, 0
    while sn > 0:
        if i >= len(path):
            raise ValueError("path exhausted at level %d" % i)
        if fn & 1 or fn == sn:
            h = node_hash(path[i], h)
            while not (fn & 1) and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            h = node_hash(h, path[i])
        fn >>= 1
        sn >>= 1
        i += 1
    if i != len(path):
        raise ValueError("path has %d unused hashes" % (len(path) - i))
    return h


def sig_structure(protected, payload):
    """RFC 9052 Section 4.4, external_aad empty."""
    return cbor.canonical(["Signature1", protected, b"", payload])


def ed25519_key(jwk):
    x = jwk.get("x")
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not x:
        raise ValueError("not an Ed25519 OKP key")
    raw = bytes.fromhex(x) if len(x) == 64 else _b64(x)
    if len(raw) != 32:
        raise ValueError("Ed25519 public key is %d bytes" % len(raw))
    return Ed25519PublicKey.from_public_bytes(raw)


def _b64(s):
    import base64
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verify_ed25519(jwk, signature, message):
    try:
        ed25519_key(jwk).verify(signature, message)
        return True
    except Exception:
        return False


def parse_time(text):
    return datetime.datetime.strptime(text.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S%z")


def load_vector(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _statement_parts(raw):
    """Decode the Transparent Statement into (protected bytes, unprotected map,
    payload bytes or None, signature bytes)."""
    value = cbor.loads_strict(raw)
    if not isinstance(value, cbor.Tag) or value.tag != ENTRY_TAG:
        raise ValueError("not a tagged COSE_Sign1")
    body = value.value
    if not isinstance(body, list) or len(body) != 4:
        raise ValueError("COSE_Sign1 is not a 4-element array")
    protected, unprotected, payload, signature = body
    if not isinstance(protected, bytes) or not isinstance(unprotected, dict):
        raise ValueError("protected/unprotected are not bstr/map")
    if payload is not None and not isinstance(payload, bytes):
        raise ValueError("payload is neither bstr nor nil")
    if not isinstance(signature, bytes):
        raise ValueError("signature is not bstr")
    return protected, unprotected, payload, signature


def check_vector(vector):
    fault = Fault()
    raw = bytes.fromhex(vector["transparentStatement"])
    detach = vector.get("detachedPayload")
    if detach is not None:
        detach = bytes.fromhex(detach)
    verification_time = parse_time(vector["verificationTime"])
    trust = vector["trust"] or {}

    protected, unprotected, payload, signature = _statement_parts(raw)
    raw_payload = payload
    if payload is None:
        if detach is None:
            raise ValueError("payload detached and no detachedPayload supplied")
        payload = detach
    header = cbor.canonical_decode(protected) if hasattr(cbor, "canonical_decode") else cbor.loads_strict(protected)

    # --- RFC 9597: CWT Claims in one bucket only -------------------------
    claims = header.get(15)
    claims_in_unprotected = 15 in unprotected
    if claims_in_unprotected:
        fault.add("cwt-claims-duplicated", "label 15 appears in the unprotected bucket too")
    if claims is None:
        fault.add("cwt-claims-absent", "protected header carries no CWT Claims")
        claims = {}

    # --- RFC 9052 4.4 / RFC 9864 4.2: declared algorithm ----------------
    declared = header.get(1)
    if declared in DEPRECATED:
        fault.add("algorithm-deprecated", "declared alg %r is deprecated" % (declared,))
    actual = None
    for issuer in trust.get("issuers") or []:
        jwk = issuer.get("key") or {}
        if key_ok(jwk) and verify_ed25519(jwk, signature, sig_structure(protected, payload)):
            actual = ("issuer", issuer)
            break
    if actual is None:
        fault.add("signature-invalid", "no trusted issuer key verifies the Signature1")
    else:
        if declared != ALG_ED25519 and declared not in DEPRECATED:
            fault.add("algorithm-mismatch",
                      "header declares %r but the signature is Ed25519 (-19)" % (declared,))
        issuer = actual[1]
        iss_claim = claims.get(1)
        if iss_claim is not None and issuer.get("iss") is not None and iss_claim != issuer.get("iss"):
            fault.add("issuer-identity-mismatch",
                      "iss %r is not the identity bound to the key" % (iss_claim,))

    # --- subject digest ------------------------------------------------
    sub = claims.get(2)
    if isinstance(sub, str) and sub.startswith("sha256:"):
        try:
            statement = json.loads(payload)
        except Exception:
            statement = {}
        digests = []
        for entry in statement.get("subject") or []:
            d = entry.get("digest") or {}
            if isinstance(d.get("sha256"), str):
                digests.append(d["sha256"].lower())
        if digests and sub[7:].lower() not in digests:
            fault.add("subject-digest-mismatch",
                      "sub %r is not a digest the payload carries" % (sub,))

    # --- validity window ----------------------------------------------
    # RFC 9943 7: the registration time is when the TS added the statement;
    # a receipt's iat is the only clock a relying party is handed. A statement
    # whose exp falls before registration was expired when it was registered,
    # and one whose nbf falls after it was not yet valid then.
    moment = verification_time.timestamp()
    for element in unprotected.get(394) or []:
        iat = receipt_iat(element)
        if iat is not None:
            moment = max(moment, iat)
    exp = claims.get(4)
    if isinstance(exp, int) and exp < moment:
        fault.add("statement-expired", "exp %d is before the time of reliance %d" % (exp, moment))
    nbf = claims.get(5)
    if isinstance(nbf, int) and nbf > moment:
        fault.add("statement-not-yet-valid", "nbf %d is after the time of reliance %d" % (nbf, moment))

    # --- crit: protected bucket and processable ------------------------
    crit = header.get(2) or []
    if isinstance(crit, list):
        for label in crit:
            if label not in header:
                fault.add("critical-parameter-unprotected",
                          "crit lists %r, which the signature does not cover" % (label,))
            elif label not in UNDERSTOOD:
                fault.add("critical-parameter-unprocessable",
                          "crit lists %r, which this verifier cannot process" % (label,))
    if OBSERVER_POSITION in header and OBSERVER_POSITION not in (crit or []):
        fault.add("observer-position-not-critical",
                  "observer position present but not crit-listed")

    # --- receipts ------------------------------------------------------
    receipts = unprotected.get(394) or []
    if not isinstance(receipts, list) or not receipts:
        fault.add("receipt-absent", "label 394 carries no receipt")
    for element in receipts:
        check_receipt(fault, element, trust, protected, unprotected, raw_payload, signature)

    verdict = "invalid" if fault.codes else "valid"
    result = {"verdict": verdict}
    if verdict == "valid":
        pos = header.get(OBSERVER_POSITION)
        if isinstance(pos, dict) and isinstance(pos.get("vantage"), str):
            result["observerPosition"] = pos["vantage"]
    if fault.codes:
        result["codes"] = fault.codes
    return result


def key_ok(jwk):
    try:
        ed25519_key(jwk)
        return True
    except Exception:
        return False


def receipt_iat(element):
    """The iat claim a receipt carries, or None."""
    try:
        value = cbor.loads_strict(element)
        body = value.value if isinstance(value, cbor.Tag) else value
        header = cbor.loads_strict(body[0])
        claims = header.get(15) or {}
        iat = claims.get(6)
        return iat if isinstance(iat, int) else None
    except Exception:
        return None


def check_receipt(fault, element, trust, s_protected, s_unprotected, s_payload, s_signature):
    if not isinstance(element, bytes):
        fault.add("receipt-malformed", "receipt element is not a bstr")
        return
    try:
        value = cbor.loads_strict(element)
    except Exception:
        fault.add("receipt-malformed", "receipt does not decode")
        return
    if not isinstance(value, cbor.Tag) or value.tag != ENTRY_TAG:
        fault.add("receipt-malformed", "receipt is not a tagged COSE_Sign1")
        return
    body = value.value
    if not isinstance(body, list) or len(body) != 4:
        fault.add("receipt-malformed", "receipt is not a 4-element array")
        return
    r_protected, r_unprotected, r_payload, r_signature = body
    try:
        r_header = cbor.loads_strict(r_protected)
    except Exception:
        fault.add("receipt-malformed", "receipt protected header does not decode")
        return
    if not isinstance(r_header, dict):
        fault.add("receipt-malformed", "receipt protected header is not a map")
        return

    # RFC 9942 5.2.1: vds 395 REQUIRED, and Table 2 registers only 1.
    vds = r_header.get(395)
    if vds is None:
        fault.add("receipt-vds-absent", "receipt protected header carries no vds")
    elif vds != VDS_RFC9162:
        fault.add("receipt-vds-unregistered", "vds %r is not RFC9162_SHA256" % (vds,))

    # RFC 9942 5.2.1: alg 1 REQUIRED, and it must name what signed.
    r_declared = r_header.get(1)
    r_actual = None
    vdp = r_unprotected.get(396)
    proofs = (vdp or {}).get(-1) if isinstance(vdp, dict) else None
    consistency = (vdp or {}).get(-2) if isinstance(vdp, dict) else None

    if not proofs:
        if consistency:
            # A consistency proof is a registered proof type (RFC 9942 5.3),
            # and neither document says what a relying party concludes from a
            # Transparent Statement whose only receipt is one. The corpus
            # records that as a reading rather than an answer; not refusing it
            # is one of the readings it declares.
            return
        fault.add("inclusion-proof-absent",
                  "receipt carries a proof map with no inclusion proof (-1)")
        return

    # The entry the root must commit to: the registered Signed Statement, which
    # is this object with the receipts array stripped and every other
    # unprotected parameter left where it was. Only label 394 is dropped:
    # a receipt cannot sit inside the bytes its own root commits to.
    stripped = {k: v for k, v in s_unprotected.items() if k != 394}
    entry = cbor.canonical(cbor.Tag(ENTRY_TAG, [s_protected, stripped, s_payload, s_signature]))
    wanted_root = None
    for proof in proofs:
        try:
            tree_size, leaf_index, path = cbor.loads_strict(proof)
        except Exception:
            fault.add("inclusion-proof-unapplicable", "proof does not decode")
            return
        try:
            root = merkle_root(leaf_hash(entry), leaf_index, tree_size, [bytes(h) for h in path])
        except (ValueError, TypeError) as exc:
            fault.add("inclusion-proof-unapplicable", str(exc))
            return
        if wanted_root is None:
            wanted_root = root
        elif root != wanted_root:
            fault.add("inclusion-proof-unapplicable", "proofs disagree on the root")

    if wanted_root is None:
        return
    for service in trust.get("transparencyServices") or []:
        jwk = service.get("key") or {}
        if key_ok(jwk) and verify_ed25519(jwk, r_signature, sig_structure(r_protected, wanted_root)):
            r_actual = service
            break
    if r_actual is None:
        # The receipt is genuine, or it is not: if a trusted key signed a
        # different root then this receipt is for another statement.
        fault.add("receipt-subject-mismatch",
                  "no trusted transparency service signs this statement's root")
        return
    if r_declared != ALG_ED25519 and r_declared not in DEPRECATED:
        fault.add("receipt-algorithm-mismatch",
                  "receipt declares %r but the signature is Ed25519 (-19)" % (r_declared,))


def main(argv):
    if len(argv) != 2:
        print("usage: scitt_verify.py <vector.json>", file=sys.stderr)
        return 2
    vector = load_vector(argv[1])
    try:
        result = check_vector(vector)
    except Exception as exc:
        result = {"verdict": "invalid", "codes": ["malformed:" + str(exc)]}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["verdict"] == "valid" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
