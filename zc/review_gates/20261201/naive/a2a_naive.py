#!/usr/bin/env python3
"""Baseline: json.dumps — Python's own separators, ASCII escaping, dict order."""
import json
import sys

try:
    v = json.load(open(sys.argv[2]))
    if sys.argv[1] == "card-signing-input" and isinstance(v, dict):
        v = {k: x for k, x in v.items() if k != "signatures"}
    print(json.dumps({"canonical_utf8_hex": json.dumps(v, separators=(",", ":")).encode().hex()}))
except Exception:
    sys.exit(1)
