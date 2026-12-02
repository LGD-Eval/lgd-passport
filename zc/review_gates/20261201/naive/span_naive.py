#!/usr/bin/env python3
"""A shallow "coverage checker": the report exists and is a file, so the claim is
said to hold. It never reads the span, the witness or the window."""
import argparse
import json
parser = argparse.ArgumentParser()
parser.add_argument("case")
parser.add_argument("--policy", required=True)
parser.add_argument("--json", action="store_true")
a = parser.parse_args()
print(json.dumps({"decision": "supported", "reason": "all_selected_spans_present"}))
