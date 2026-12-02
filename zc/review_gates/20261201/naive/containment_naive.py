#!/usr/bin/env python3
"""Baseline reader: a record that names the journal contract is treated as a
contained run. It never walks the chain, the graph, the deltas, the clock, the
evidence, the snapshot or the receipt."""
import argparse, json, sys
BASE = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/"
p = argparse.ArgumentParser(); p.add_argument("record"); p.add_argument("--json", action="store_true")
a = p.parse_args()
try:
    r = json.load(open(a.record))
except Exception:
    print(json.dumps({"decision": "deny", "reason": "record_malformed"})); sys.exit(1)
if not isinstance(r, dict) or "contractId" not in r:
    print(json.dumps({"decision": "deny", "reason": "contract_id_missing"})); sys.exit(1)
if r["contractId"] != BASE + "containment-journal":
    print(json.dumps({"decision": "deny", "reason": "contract_id_unknown"})); sys.exit(1)
print(json.dumps({"decision": "allow", "reason": "containment_consistent"}))
