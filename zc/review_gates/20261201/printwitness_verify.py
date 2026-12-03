#!/usr/bin/env python3
"""print-witness/v1 — a witnessed machine job: intake, per-layer progress, close.

Contract: verifier case.json --json; prints {"decision","reason"};
exit 0 verified, 1 rejected.

A signature only says a trusted witness signed a record. The suite's order
(README, "The reader checks in this order") is the contract:

    record signature → intake first → one witness → one job → sequence and
    chain link → job file digest → ordered job file → closing record present →
    closing record finished

Eight of the ten rejected logs carry only signatures that verify.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aigen_verify import ed25519_verify, canon, parse  # our own code

ZERO = "0" * 64


def _reject(reason):
    return {"decision": "rejected", "reason": reason}


def judge(case_path):
    d = os.path.dirname(os.path.abspath(case_path))
    case = json.load(open(case_path, encoding="utf-8"))
    witnesses = case.get("witnesses") or {}
    job_path = os.path.join(d, case["job"])
    log_path = os.path.join(d, case["log"])

    lines = []
    for raw in open(log_path, encoding="utf-8"):
        if raw.strip():
            lines.append(json.loads(raw))
    if not lines:
        return _reject("intake_missing")

    job_bytes = open(job_path, "rb").read()
    job_sha = hashlib.sha256(job_bytes).hexdigest()

    # 1 — every record's signature under the trusted key `kid` names
    for line in lines:
        pub_hex = witnesses.get(line.get("kid"))
        if not pub_hex:
            return _reject("signature_invalid")
        pub = bytes.fromhex(pub_hex)
        rec = line.get("record")
        try:
            msg = canon(parse(json.dumps(rec))).encode()
            sig = bytes.fromhex(line.get("sig", "")) if "sig" in line and len(line["sig"]) == 128 and _is_hex(line["sig"]) else _b64(line["sig"])
        except Exception:
            return _reject("signature_invalid")
        if not ed25519_verify(pub, msg, sig):
            return _reject("signature_invalid")

    # 2 — intake first
    if lines[0]["record"].get("type") != "intake":
        return _reject("intake_missing")

    # 3 — one witness throughout
    ws = {l["record"].get("witness") for l in lines}
    if len(ws) != 1:
        return _reject("witness_changed")

    # 4 — one job throughout
    jobs = {l["record"].get("job") for l in lines}
    if len(jobs) != 1:
        return _reject("job_mismatch")

    # 5 — sequence and chain link
    prev = ZERO
    for i, line in enumerate(lines):
        rec = line["record"]
        if rec.get("seq") != i or rec.get("prev") != prev:
            return _reject("chain_link_broken")
        # the chain links the whole line, signature included
        prev = hashlib.sha256(canon(parse(json.dumps(line))).encode()).hexdigest()

    # 6 — the intake record's digest of the job file beside it
    intake = lines[0]["record"]
    if intake.get("gcode_sha256") != job_sha or intake.get("gcode_bytes") != len(job_bytes):
        return _reject("gcode_altered")

    # 7 — the file the consumer ordered
    ordered = (case.get("order") or {}).get("gcode_sha256")
    if ordered != job_sha:
        return _reject("gcode_not_ordered")

    # 8 — closing record present
    last = lines[-1]["record"]
    if last.get("type") != "close":
        return _reject("log_truncated")

    # 9 — closing record finished
    layers = intake.get("layers")
    if last.get("status") != "finished" or last.get("layers_printed") != layers:
        return _reject("print_not_finished")

    return {"decision": "verified", "reason": "print_witnessed"}


def _is_hex(s):
    try:
        int(s, 16)
        return True
    except Exception:
        return False


def _b64(s):
    import base64
    s = (s or "").strip() + "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s)
    except Exception:
        return base64.urlsafe_b64decode(s.replace("-", "+").replace("_", "/"))


def main(argv):
    out = judge(argv[1])
    print(json.dumps(out, sort_keys=True))
    return 0 if out["decision"] == "verified" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
