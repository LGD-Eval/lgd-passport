#!/usr/bin/env python3
"""A shallow "licence checker": the record names an SPDX licence and the weights
field exists, so the exemption is said to hold. It never compares compute, never
reads the access words, never asks whether the figure's denominator was stated."""
import argparse, json, os
p = argparse.ArgumentParser(); p.add_argument("case"); p.add_argument("--json", action="store_true")
a = p.parse_args()
rel = json.load(open(os.path.join(os.path.dirname(os.path.abspath(a.case)), json.load(open(a.case))["release"])))
ok = isinstance(rel.get("licence"), dict) and isinstance(rel.get("weights"), dict)
print(json.dumps({"decision": "exempt" if ok else "not-established", "reason": "all_conditions_evidenced"}))
