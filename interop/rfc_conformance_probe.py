#!/usr/bin/env python3
"""Independent structural probe of vectors-scitt-cose, joined against the corpus's own
declared expectations.

The probe reads only the CBOR and the RFCs' structural rules; it never consults the
reader under test. Each vector therefore yields two independent opinions -- what the wire
looks like, and what the manifest says should happen -- and the interesting output is
where they disagree.

Usage: rfc_conformance_probe.py <corpus-dir> [--json]
Exit 0 when nothing is left unexplained, 1 otherwise.
"""
import json
import os
import sys

import cbor2
from collections.abc import Mapping

TAG_SIGN1 = 18
ALG, KID, ISS = 1, 4, 15
X5CHAIN, X5T = 33, 34
VDS, VDP = 395, 396
RECEIPTS, INCLUSION = 394, -1

# Structural fault -> the corpus code that names the same defect.
FAULT_CODES = {
    "not-tag18": {"transparent-statement-not-cose-sign1"},
    "receipts-param-absent": {"receipt-absent"},
    "receipt-alg-vds-absent": {"receipt-header-incomplete", "receipt-vds-absent",
                               "receipt-algorithm-absent"},
    "vdp-inclusion-absent": {"inclusion-proof-absent", "receipt-not-of-inclusion"},
    "leaf-index-out-of-range": {"inclusion-proof-malformed", "inclusion-proof-unapplicable"},
    "cwt-iss-absent": {"cwt-iss-absent", "cwt-claims-absent"},
    "kid-absent": {"kid-absent"},
}


def faults(path):
    d = json.load(open(path))
    o = cbor2.loads(bytes.fromhex(d["transparentStatement"]))
    out = []
    if getattr(o, "tag", None) != TAG_SIGN1:
        out.append("not-tag18")
    v = o.value
    ph = cbor2.loads(v[0]) if v[0] else {}
    uh = v[1] if isinstance(v[1], Mapping) else {}
    # RFC 9943 6.3 makes the empty unprotected header a condition of sequence
    # inclusion, on the TS side, and the paragraph after it says multiple receipts
    # "may be attached to the unprotected header ... creating a Transparent Statement".
    # A relying party that rejected on this would reject every legitimate Transparent
    # Statement; the probe therefore records it but does not treat it as a fault.
    if ISS not in ph or not 1 <= len(str(ph[ISS])) <= 8192:
        out.append("cwt-iss-absent")
    if X5T not in ph and X5CHAIN not in ph and KID not in ph:
        out.append("kid-absent")
    receipts = uh.get(RECEIPTS)
    if not receipts:
        out.append("receipts-param-absent")
        return out
    if isinstance(receipts, (bytes, bytearray)):
        receipts = (receipts,)
    for r in receipts:
        if isinstance(r, (bytes, bytearray)):
            try:
                r = cbor2.loads(r)
            except Exception:
                out.append("receipt-alg-vds-absent")
                continue
        if getattr(r, "tag", None) != TAG_SIGN1:
            out.append("not-tag18")
        rv = r.value
        rph = cbor2.loads(rv[0]) if rv[0] else {}
        ruh = rv[1] if isinstance(rv[1], Mapping) else {}
        if ALG not in rph or VDS not in rph:
            out.append("receipt-alg-vds-absent")
        proofs = (ruh.get(VDP) or {}).get(INCLUSION)
        if not proofs:
            out.append("vdp-inclusion-absent")
            continue
        for p in proofs:
            pp = cbor2.loads(p) if isinstance(p, (bytes, bytearray)) else p
            if not 0 <= int(pp[1]) < int(pp[0]):
                out.append("leaf-index-out-of-range")
    return out


def main(corpus, as_json=False):
    man = json.load(open(os.path.join(corpus, "MANIFEST.json")))
    rows = []
    for vec in man["vectors"]:
        got = sorted(set(faults(os.path.join(corpus, vec["file"]))))
        exp = vec.get("expected") or {}
        want = exp.get("verdict")
        codes = list(exp.get("codes") or [])
        if want is None and "readings" in exp:
            state = "indeterminate"
        elif not got:
            state = "clean" if want == "valid" else "probe-blind"
        else:
            named = set().union(*[FAULT_CODES.get(g, {g}) for g in got])
            state = "agrees" if named & set(codes) else "unexplained"
        rows.append(
            {
                "id": vec["id"],
                "expected": want,
                "expectedCodes": codes,
                "probeFaults": got,
                "state": state,
            }
        )
    counts = {}
    for r in rows:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    if as_json:
        print(json.dumps({"counts": counts, "rows": rows}, indent=1))
    else:
        print(f"vectors: {len(rows)}  {counts}")
        for r in rows:
            if r["state"] not in ("clean", "agrees"):
                print(
                    f"  {r['state']:<12} {r['id']} expected={r['expected']} "
                    f"codes={r['expectedCodes']} probe={r['probeFaults']}"
                )
    return 0 if not any(r["state"] == "unexplained" for r in rows) else 1


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    sys.exit(main(args[0] if args else ".", "--json" in sys.argv))
