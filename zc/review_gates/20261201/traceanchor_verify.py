#!/usr/bin/env python3
"""traceanchor_verify.py — an external verifier for trace-registry-anchor/v1.

Contract: traceanchor_verify.py <case-dir>/case.json --json
stdout: one JSON object with ``decision`` and ``reason``; exit 0 anchored / 1 refused.

TRACE Registry Anchor Format v1, as amended by trace-spec#533: a Level 2 verdict rests
on the registry entry, and any ``merkle_root`` / ``leaf_count`` the receipt carries is a
claim to be checked against that entry — never the thing the proof is replayed against.

Nine checks in a fixed order, first failure wins:
receipt_absent, receipt_malformed, entry_absent, entry_malformed, receipt_root_mismatch,
receipt_count_mismatch, index_out_of_range, claim_outside_profile, proof_does_not_replay.

The replay is section 5.1 over the section 1 bytes: the leaf is
SHA-256(0x00 || canonical claim), interior nodes are SHA-256(0x01 || left || right), and
the walk folds the index and the count together (``fn``/``sn``) so an incomplete right
subtree is counted correctly. A path that leaves ``sn`` non-zero is not a proof.

No corpus code is imported.
"""
import hashlib, json, re, sys

HASH = re.compile(r"sha256:[0-9a-f]{64}")
ENTRY_FIELDS = ("ts", "merkle_root", "leaf_count", "producer", "batch_id")
SAFE = 2**53 - 1
ANCHORED, REFUSED = "anchored", "refused"


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def is_hash(v):
    return isinstance(v, str) and HASH.fullmatch(v) is not None


def hash_bytes(v):
    return bytes.fromhex(v[7:]) if is_hash(v) else None


def claim_bytes(claim):
    """Section 1 bytes, or None when the claim is outside the profile."""
    if not isinstance(claim, dict):
        return None
    stack = [claim]
    while stack:
        v = stack.pop()
        if isinstance(v, float):
            return None
        if is_int(v) and not -SAFE <= v <= SAFE:
            return None
        if isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
    return json.dumps(claim, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def replays(claim, leaf_index, audit_path, leaf_count, root):
    leaf = claim_bytes(claim)
    target = hash_bytes(root)
    if (leaf is None or target is None or not is_int(leaf_index)
            or not is_int(leaf_count) or not isinstance(audit_path, list)):
        return False
    path = [hash_bytes(node) for node in audit_path]
    if any(node is None for node in path):
        return False
    fn, sn = leaf_index, leaf_count - 1
    if fn < 0 or sn < 0 or fn > sn:
        return False
    r = hashlib.sha256(b"\x00" + leaf).digest()
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = hashlib.sha256(b"\x01" + p + r).digest()
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = hashlib.sha256(b"\x01" + r + p).digest()
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == target


def receipt_malformed(receipt):
    if not isinstance(receipt, dict):
        return True
    path = receipt.get("audit_path")
    if not is_int(receipt.get("leaf_index")) or not isinstance(path, list):
        return True
    if not all(is_hash(node) for node in path):
        return True
    if "merkle_root" in receipt and not is_hash(receipt["merkle_root"]):
        return True
    return "leaf_count" in receipt and not is_int(receipt["leaf_count"])


def entry_malformed(entry):
    if not isinstance(entry, dict) or any(k not in entry for k in ENTRY_FIELDS):
        return True
    if any(not isinstance(entry[k], str) or not entry[k] for k in ("ts", "producer", "batch_id")):
        return True
    return not is_hash(entry["merkle_root"]) or not (
        is_int(entry["leaf_count"]) and entry["leaf_count"] >= 1)


def judge(case):
    receipt, entry, claim = case.get("receipt"), case.get("entry"), case.get("claim")
    # 1 a receipt was supplied
    if receipt is None:
        return REFUSED, "receipt_absent"
    # 2 the receipt is well formed
    if receipt_malformed(receipt):
        return REFUSED, "receipt_malformed"
    # 3 a registry entry was supplied: section 6 forbids Level 2 without one
    if entry is None:
        return REFUSED, "entry_absent"
    # 4 the entry carries the five section 4 fields, typed
    if entry_malformed(entry):
        return REFUSED, "entry_malformed"
    index = receipt.get("leaf_index")
    count = entry["leaf_count"]
    # 5/6 a carried root or count is a claim against the entry
    if "merkle_root" in receipt and receipt["merkle_root"] != entry["merkle_root"]:
        return REFUSED, "receipt_root_mismatch"
    if "leaf_count" in receipt and receipt["leaf_count"] != count:
        return REFUSED, "receipt_count_mismatch"
    # 7 inside the batch
    if not (0 <= index < count):
        return REFUSED, "index_out_of_range"
    # 8 inside the section 1 profile
    if claim_bytes(claim) is None:
        return REFUSED, "claim_outside_profile"
    # 9 the section 5.1 replay reaches the entry's root with the entry's count
    if not replays(claim, index, receipt["audit_path"], count, entry["merkle_root"]):
        return REFUSED, "proof_does_not_replay"
    return ANCHORED, "included_link_unchecked"


def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"error": "usage: traceanchor_verify.py <case-dir>/case.json --json"}))
        return 2
    try:
        with open(args[0], "rb") as f:
            case = json.loads(f.read().decode("utf-8"))
    except Exception as e:
        print(json.dumps({"decision": REFUSED, "reason": "receipt_absent",
                          "detail": "unreadable case: %s" % e}))
        return 1
    if not isinstance(case, dict):
        print(json.dumps({"decision": REFUSED, "reason": "receipt_absent"}))
        return 1
    decision, reason = judge(case)
    print(json.dumps({"decision": decision, "reason": reason}))
    return 0 if decision == ANCHORED else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
