#!/usr/bin/env python3
"""observed-effect shallow baseline: a parseable envelope whose predicate names a
tier and a vantage is valid, and the readings are the ones the record claims."""
import base64, json, sys

def main():
    try:
        env = json.load(open(sys.argv[1]))
        pred = json.loads(base64.b64decode(env["payload"]))["predicate"]
        tier, vantage = pred.get("tier"), pred["observation"].get("vantage")
    except Exception:
        print(json.dumps({"verdict": "malformed", "codes": ["not-parseable"], "derivedTier": "",
                          "vantage": "", "effectsIndependentlyObserved": False,
                          "absenceEstablished": False}))
        return
    print(json.dumps({"verdict": "valid", "codes": [], "derivedTier": tier, "vantage": vantage,
                      "effectsIndependentlyObserved": vantage == "below-observed",
                      "absenceEstablished": tier == "authoritative"}))

if __name__ == "__main__":
    main()
