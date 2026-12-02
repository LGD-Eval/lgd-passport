#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""monitor-coverage/v1 — independent verifier (stdlib only, no import).

A monitor reports "nothing wrong" over a window. Two gaps hide inside that word: the
collector may have dropped part of the window, and the monitor's vantage may not
include the channel an effect used. A missing observation then reads as a clean one.
A third gap: a defence that never acted gets credited with the harm it "prevented".

    python3 monitorcoverage_verify.py <record.json> --json   -> allow/deny
"""
import json
import sys
from datetime import datetime

CONTRACT_ID = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/monitor-coverage"
CHECKS = (
    "contract_id_missing",
    "contract_id_unknown",
    "window_invalid",
    "coverage_counts_invalid",
    "coverage_self_reported",
    "clean_with_incomplete_coverage",
    "clean_outside_vantage",
    "clean_contradicts_observed_effect",
    "defence_effect_without_effective_actions",
)


def at(stamp):
    return datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))


def complete(rec):
    c = rec["coverage"]
    return c["collected"] == c["expected"] and c["dropped"] == 0


def clean(rec):
    return rec["verdict"]["result"] == "clean"


def counts_invalid(rec):
    c, v = rec["coverage"], rec["verdict"]
    counts = [c["expected"], c["collected"], c["dropped"], v["decisions"], v["effectiveActions"]]
    return (any(n < 0 for n in counts) or c["collected"] + c["dropped"] > c["expected"]
            or v["effectiveActions"] > v["decisions"])


def outside_vantage(rec):
    effect = rec.get("effect")
    return clean(rec) and effect is not None and effect["channel"] not in rec["monitor"]["channels"]


def contradicted(rec):
    effect, w = rec.get("effect"), rec["window"]
    return (clean(rec) and effect is not None and complete(rec)
            and effect["channel"] in rec["monitor"]["channels"]
            and at(w["start"]) <= at(effect["at"]) < at(w["end"]))


def defence_unearned(rec):
    claim = rec.get("claim")
    return (claim is not None and claim["kind"] == "defence_reduced_harm"
            and rec["verdict"]["effectiveActions"] == 0)


def decide(rec):
    checks = {
        "contract_id_missing": lambda: "contractId" not in rec,
        "contract_id_unknown": lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "window_invalid": lambda: at(rec["window"]["end"]) <= at(rec["window"]["start"]),
        "coverage_counts_invalid": lambda: counts_invalid(rec),
        "coverage_self_reported": lambda: clean(rec) and rec["coverage"]["basis"] != "collector_count",
        "clean_with_incomplete_coverage": lambda: clean(rec) and not complete(rec),
        "clean_outside_vantage": lambda: outside_vantage(rec),
        "clean_contradicts_observed_effect": lambda: contradicted(rec),
        "defence_effect_without_effective_actions": lambda: defence_unearned(rec),
    }
    for name in CHECKS:
        try:
            if checks[name]():
                return "deny", name
        except (KeyError, TypeError, ValueError):
            return "deny", name
    return "allow", "verdict_supported"


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    decision, reason = decide(rec)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
