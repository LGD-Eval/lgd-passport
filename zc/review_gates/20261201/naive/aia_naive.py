#!/usr/bin/env python3
"""Baseline: if it parses as JSON, take it. No canonicalisation, no chain."""
import json
import sys

try:
    json.load(open(sys.argv[1]))
    print(json.dumps({"verdict": "valid", "codes": []}))
except Exception:
    print(json.dumps({"verdict": "invalid", "codes": ["statement-malformed"]}))
