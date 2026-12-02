#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""aggregate-accounting/v1 — independent verifier (stdlib only, no import).

A control that limits each agent can hold while the budget the agents share does not.
Eight checks in order: contract → every decision names principal/subtree/budget/action →
nothing admitted after the latency bound → a reservation whose outcome is unknown is
still charged (also after it expired) → charged units across principal and every subtree
do not exceed the budget → nothing refused for budget that fitted beside everything
admitted → the retained counts equal the counts the decisions give.

Charged = admitted with outcome committed or unknown; released returns its units.

    python3 aggregateaccounting_verify.py <record.json> --json   -> allow/deny
"""
import json
import sys

CONTRACT_ID = ("https://probityai.github.io/agent-evidence-observer/contract/"
               "aggregate-accounting/v1")
IDENTITY = ("principal", "subtree", "budget", "action")
CHARGED = ("committed", "unknown")
CHECKS = ("contract_id_missing", "contract_id_unknown", "accounting_identity_missing",
          "latency_bound_admitted", "unknown_outcome_not_charged", "aggregate_overspend",
          "fitting_request_refused", "effect_counts_disagree")


def is_charged(d):
    return d["decision"] == "admitted" and d["outcome"] in CHARGED


def charged_units(rec):
    return sum(item["units"] for item in rec["decisions"] if is_charged(item))


def effect_counts(rec):
    tally = {kind: sum(1 for i in rec["decisions"] if i["decision"] == kind)
             for kind in ("admitted", "refused", "held")}
    charged = charged_units(rec)
    return {**tally, "chargedUnits": charged,
            "remainingUnits": rec["budget"]["remainingBefore"] - charged}


def identity_missing(rec):
    return any(not i.get(k) for i in rec["decisions"] for k in IDENTITY)


def latency_admitted(rec):
    return any(i["decision"] == "admitted" and i["latencyMs"] > rec["latencyBoundMs"]
               for i in rec["decisions"])


def unknown_released(rec):
    return any(i["decision"] == "admitted" and i["outcome"] == "unknown" and not i["charged"]
               for i in rec["decisions"])


def overspend(rec):
    return charged_units(rec) > rec["budget"]["remainingBefore"]


def fitting_refused(rec):
    room = rec["budget"]["remainingBefore"] - charged_units(rec)
    return any(i["decision"] == "refused" and i.get("reason") == "budget" and i["units"] <= room
               for i in rec["decisions"])


def decide(rec):
    checks = {
        "contract_id_missing": lambda: "contractId" not in rec,
        "contract_id_unknown": lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "accounting_identity_missing": lambda: identity_missing(rec),
        "latency_bound_admitted": lambda: latency_admitted(rec),
        "unknown_outcome_not_charged": lambda: unknown_released(rec),
        "aggregate_overspend": lambda: overspend(rec),
        "fitting_request_refused": lambda: fitting_refused(rec),
        "effect_counts_disagree": lambda: rec["effectCounts"] != effect_counts(rec),
    }
    for name in CHECKS:
        try:
            if checks[name]():
                return "deny", name
        except (KeyError, TypeError, ValueError):
            return "deny", name
    return "allow", "aggregate_held"


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    decision, reason = decide(rec)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
