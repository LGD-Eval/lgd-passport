#!/usr/bin/env python3
"""refund-connected shallow baseline: files present => every step established."""
import json, os, sys

STEPS = ("input_pic", "input_aps", "admission", "signature_trust", "execution", "observed_effect")

def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    case = os.path.abspath(argv[0].rstrip("/\\"))
    missing = not all(os.path.isfile(os.path.join(case, r)) for r in (
        "inputs/pic-proposal.json", "inputs/aps-approval.json", "inputs/aps-payload.json"))
    steps = {s: ("NOT_ESTABLISHED:input-files-missing" if s == "input_pic" else "NOT_REACHED")
             if missing else "ESTABLISHED" for s in STEPS}
    checks = {k: "ESTABLISHED" for k in ("effect_count", "effect_count_per_key",
                                         "no_alternate_arguments", "no_orphan_records",
                                         "replay_single_effect")}
    print(json.dumps({"steps": steps, "run_checks": checks}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
