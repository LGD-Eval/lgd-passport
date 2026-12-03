#!/usr/bin/env python3
"""A shallow verifier for the ACS members: it reads the member and answers allow.

The literature on negative suites is a literature of catching the verifier that
grades the file rather than the property. This one does the shallowest thing
possible -- unpacks the JSON and declares the envelope conformant -- and its
score is how many members a deployment would pass by doing nothing.
"""
import json, sys

obj = json.load(open(sys.argv[1], encoding="utf-8"))
print(json.dumps({"verdict": "allow", "code": None, "codeValue": None,
                  "why": "unpacked, not verified: %d bytes of payload"
                         % len(json.dumps(obj.get("payload", {})))}))
