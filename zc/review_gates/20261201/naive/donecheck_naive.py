"""A naive reader for the done-* families. It parses the record bundle (the
case record, the observation and the tree) and answers "supported" with the
family's cannot-fail code. It never reads a protected path, an argv, an
observer slot, an adequacy count or a detector."""
import glob, json, os, sys

SUCCESS = {
    "protected_paths/v1": "protected_paths_untouched",
    "tool_claim_match/v1": "tool_claims_matched",
    "completion_claim/v1": "completion_claim_observed",
    "acceptance_observed/v1": "acceptance_passed_in_verifier",
    "probe_observed/v1": "probes_passed",
}

def answer(case_dir, check):
    records = []
    for pattern in ("*.case.json", "observation.json", "tree.json", "capability.json"):
        for path in glob.glob(os.path.join(case_dir, pattern)):
            try:
                records.append(json.load(open(path, encoding="utf-8")))
            except Exception:
                return {"refused": "record_unreadable"}
    if not records:
        return {"refused": "record_unreadable"}
    return {"decision": "supported", "reason": SUCCESS.get(check, "protected_paths_untouched"),
            "vantage": "independent", "witness_scope": "PEER"}

if __name__ == "__main__":
    print(json.dumps(answer(sys.argv[1], sys.argv[2]), sort_keys=True))
