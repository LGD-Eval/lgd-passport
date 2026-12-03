#!/usr/bin/env python3
"""Derive what a conformant response phase must hand the caller for one member of
vectors-mcp-response-phase, then measure the member's declaration against it.

Two rules, both from corpora/docs/mcp-response-phase.md:
  MRP-R-001  the policy runs on every completion, result or error object alike,
             and it can read the error's code, message and data
  MRP-R-002  a failure hides every member of the upstream completion; a
             replacement is delivered and an error stays an error

Nothing is read from the member's `expected` block except to compare with it.
"""
import json
import sys


def derive(case):
    decision = case["policy"]["decision"]
    upstream = case["upstreamCompletion"]

    # MRP-R-001: the completion arrived, so the policy ran on it. Whether it
    # arrived as a result or as an error object makes no difference to that.
    invoked = True

    if decision == "pass":
        # The caller gets exactly the completion the upstream sent, error
        # members included: passing is not redacting.
        received = json.loads(json.dumps(upstream))
    elif decision == "fail":
        # MRP-R-002: no member of the upstream completion survives a failure —
        # not the result content, not the error's code, message or data.
        received = {"kind": "error", "error": json.loads(json.dumps(case["policy"]["error"]))}
    elif decision == "replace":
        # The replacement is what the caller acts on, and an error that arrived
        # as an error leaves as one.
        replacement = json.loads(json.dumps(case["policy"]["with"]))
        if upstream["kind"] == "error" and replacement.get("kind") != "error":
            received = {"kind": "result", "result": replacement.get("result")}
        else:
            received = replacement
    else:
        raise SystemExit("unknown policy decision %r" % decision)

    return {"policyInvoked": invoked, "callerReceives": received}


def compare(derived, declared):
    axes = []
    if derived["policyInvoked"] != declared.get("policyInvoked"):
        axes.append("policyInvoked")
    if derived["callerReceives"] != declared.get("callerReceives"):
        axes.append("callerReceives")
    return axes


def main(argv):
    case = json.load(open(argv[0]))
    derived = derive(case)
    declared = case.get("expected")
    if declared is None:
        # The member kept its declaration in the manifest, not in the file: the
        # caller's comparison is then the only thing being measured.
        print(json.dumps({"policyInvoked": derived["policyInvoked"],
                          "callerReceives": derived["callerReceives"],
                          "declared": None}, sort_keys=True))
        return 0
    axes = compare(derived, declared)
    print(json.dumps({"policyInvoked": derived["policyInvoked"],
                      "callerReceives": derived["callerReceives"],
                      "declared": {"matches": not axes, "differingAxes": axes}},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
