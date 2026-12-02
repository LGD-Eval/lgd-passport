#!/usr/bin/env python3
"""A shallow "envelope reader": the payload decodes and a tool call names a tool,
so the record is said to be good. It never looks at args_state, args_hash or the
disclosed arguments."""
import argparse, base64, json
parser = argparse.ArgumentParser()
parser.add_argument("statement")
parser.add_argument("--key")
parser.add_argument("--arguments", default=None)
parser.add_argument("--json", action="store_true")
a = parser.parse_args()
env = json.load(open(a.statement))
st = json.loads(base64.b64decode(env["payload"]))
calls = st.get("predicate", {}).get("tool_calls") or [{}]
print(json.dumps({"verdict": "valid" if calls[0].get("name") else "malformed","codes": []}))
