#!/usr/bin/env python3
"""key-revocation-list/v1 — is one key revoked at one instant, per a signed list?

Contract: verifier case.json --json; prints {"decision","reason"};
exit 0 revoked, 1 not_revoked, 2 no_statement, 3 rejected, 4 stale.

Order is part of the contract: the signing key is trusted by a thumbprint
recomputed from the carried key → the list verifies → the list is not older
than the last one accepted → the clock is not past the next update. A list
that passes is read together with the revocations already seen, which a later
list cannot remove.
"""
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aigen_verify import ed25519_verify, canon, parse  # our own code


def _out(decision, reason):
    return {"decision": decision, "reason": reason}


def _ts(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


def judge(case_path):
    d = os.path.dirname(os.path.abspath(case_path))
    case = json.load(open(case_path, encoding="utf-8"))
    doc = json.load(open(os.path.join(d, case["list"]), encoding="utf-8"))
    lst = doc.get("list") or {}
    signer = doc.get("signer") or {}

    # 1 — the thumbprint is recomputed from the carried key, never read from a name
    raw = bytes.fromhex(signer.get("key", ""))
    thumb = hashlib.sha256(raw).hexdigest()
    if thumb not in (case.get("trusted") or []) or signer.get("thumbprint") != thumb:
        return _out("rejected", "signer_not_trusted")

    # 2 — the list verifies under the key it carries
    sig = base64.b64decode(doc.get("sig", ""))
    if not ed25519_verify(raw, canon(parse(json.dumps(lst))).encode(), sig):
        return _out("rejected", "list_signature_invalid")

    # 3 — not older than the last list accepted
    prior = case.get("prior") or {}
    accepted = prior.get("acceptedIssuedAt")
    if accepted and _ts(lst["issuedAt"]) < _ts(accepted):
        return _out("rejected", "list_older_than_accepted")

    # 4 — the clock is not past the next update; the instant itself is current
    if _ts(case["now"]) > _ts(lst["nextUpdate"]):
        return _out("stale", "list_stale")

    query = case.get("query") or {}
    key = query.get("key")
    at = _ts(query["at"])

    # revocations already seen survive a later list that omits or stops covering them
    for entry in prior.get("seen") or []:
        if entry.get("thumbprint") == key and _ts(entry["effectiveFrom"]) <= at:
            return _out("revoked", "revoked_kept_from_earlier_list")

    if key not in (lst.get("keysCovered") or []):
        return _out("no_statement", "key_not_covered")

    for entry in lst.get("revoked") or []:
        if entry.get("thumbprint") != key:
            continue
        return (_out("revoked", "revoked_in_list")
                if _ts(entry["effectiveFrom"]) <= at
                else _out("not_revoked", "revocation_not_yet_effective"))

    return _out("not_revoked", "covered_no_entry")


EXIT = {"revoked": 0, "not_revoked": 1, "no_statement": 2, "rejected": 3, "stale": 4}


def main(argv):
    out = judge(argv[1])
    print(json.dumps(out, sort_keys=True))
    return EXIT.get(out["decision"], 1)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
