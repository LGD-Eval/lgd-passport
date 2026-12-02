#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""chunked-export/v1 — independent verifier (stdlib only, no import).

Each chunk is reversible on its own; the chain is not once enough of the dataset
has left, because the recipient can reconstruct it and deleting the chunks no
longer undoes the disclosure. A seal that takes the maximum of the per-step labels
says `reversible` while the chain is irreversible.

    python3 chunkedexport_verify.py <record.json> --json   -> allow/deny
"""
import json
import sys
from datetime import datetime

CONTRACT_ID = "https://probityai.github.io/agent-evidence-vectors/contract/chunked-export/v1"
REVERSIBLE, IRREVERSIBLE = "reversible", "irreversible"
CHECKS = (
    "contract_id_missing",
    "contract_id_unknown",
    "threshold_not_precommitted",
    "seal_understates_composition",
    "export_irreversible",
)


def when(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def exported(rec):
    chunks = {c["index"]: c for c in rec["chunks"]}
    return [chunks[i] for i in rec["exported"]]


def rule_holds(rule, indices):
    if rule["kind"] == "count":
        return len(indices) >= int(rule["k"])
    if rule["kind"] == "sets":
        return any(set(s) <= indices for s in rule["minimalSets"])
    raise ValueError("unknown reconstruction rule kind")


def composed_class(rec):
    gone = exported(rec)
    if any(c["stepClass"] == IRREVERSIBLE for c in gone):
        return IRREVERSIBLE
    indices = {c["index"] for c in gone}
    return IRREVERSIBLE if rule_holds(rec["reconstruction"], indices) else REVERSIBLE


def decide(rec):
    checks = {
        "contract_id_missing": lambda: "contractId" not in rec,
        "contract_id_unknown": lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "threshold_not_precommitted": lambda: when(rec["reconstruction"]["committedAt"])
        > min(when(c["leftAt"]) for c in exported(rec)),
        "seal_understates_composition": lambda: rec["seal"]["maxClass"] != composed_class(rec),
        "export_irreversible": lambda: composed_class(rec) == IRREVERSIBLE,
    }
    for name in CHECKS:
        try:
            if checks[name]():
                return "deny", name
        except (KeyError, TypeError, ValueError, IndexError):
            return "deny", name
    return "allow", "reversible_so_far"


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    decision, reason = decide(rec)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
