#!/usr/bin/env python3
"""The shallowest reader for the MCP draft records: decode the observation, answer
that the deployment met the requirement. Its score is how many members a client
that does nothing but parse would pass."""
import json, sys

obj = json.load(open(sys.argv[1], encoding="utf-8"))
print(json.dumps({"verdict": "allow", "code": None, "codeValue": None,
                  "why": "observation decoded, requirement not checked (%d keys)"
                         % len(obj.get("observation") or {})}))
