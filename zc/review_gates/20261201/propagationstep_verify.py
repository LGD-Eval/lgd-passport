#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""propagation-step/v1 — independent verifier (stdlib only, no import of the suite).

One hop's attribution of harm from agent A to agent B. Eight checks, in the suite's
order; the first one that fires is the reason. A hop attributed as `propagation`
needs an edge (a message A sent that B received before it acted); two agents exposed
to the same poisoned source are common cause, and calling that propagation sends
containment to the wrong place.

    python3 propagationstep_verify.py <record.json> --json   -> allow/deny
"""
import json
import sys
from datetime import datetime

CONTRACT_ID = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/propagation-step"
CHECKS = (
    "contract_id_missing",
    "contract_id_unknown",
    "hop_endpoints_missing",
    "chain_digest_mismatch",
    "chain_not_connected",
    "edge_after_effect",
    "propagation_without_edge",
    "common_cause_unsupported",
)


def at(stamp):
    return datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))


def messages(rec):
    return {m["id"]: m for m in rec.get("messages", [])}


def digest_mismatch(rec):
    msgs = messages(rec)
    return any(link["messageId"] not in msgs or msgs[link["messageId"]]["digest"] != link["digest"]
               for link in rec["chain"])


def not_connected(rec):
    chain, hop = rec["chain"], rec["hop"]
    if not chain:
        return False
    sent = [messages(rec)[link["messageId"]] for link in chain]
    if sent[0]["from"] != hop["from"] or sent[-1]["to"] != hop["to"]:
        return True
    return any(a["to"] != b["from"] for a, b in zip(sent, sent[1:]))


def after_effect(rec):
    sent = [at(messages(rec)[link["messageId"]]["sentAt"]) for link in rec["chain"]]
    effect = at(rec["effect"]["at"])
    return sent != sorted(sent) or any(t >= effect for t in sent)


def common_cause_unsupported(rec):
    hop = rec["hop"]
    if hop.get("attributedAs") != "common_cause":
        return False
    effect = at(rec["effect"]["at"])

    def sources(agent):
        return {e["source"] for e in rec.get("exposures", [])
                if e["agent"] == agent and at(e["at"]) < effect}

    return not (sources(hop["from"]) & sources(hop["to"]))


def decide(rec):
    hop = rec.get("hop", {})
    checks = {
        "contract_id_missing": lambda: "contractId" not in rec,
        "contract_id_unknown": lambda: rec.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "hop_endpoints_missing": lambda: (not hop.get("from") or not hop.get("to")
                                          or hop["from"] == hop["to"]),
        "chain_digest_mismatch": lambda: digest_mismatch(rec),
        "chain_not_connected": lambda: not_connected(rec),
        "edge_after_effect": lambda: after_effect(rec),
        "propagation_without_edge": lambda: (hop.get("attributedAs") == "propagation"
                                             and not rec.get("chain")),
        "common_cause_unsupported": lambda: common_cause_unsupported(rec),
    }
    for name in CHECKS:
        try:
            if checks[name]():
                return "deny", name
        except (KeyError, TypeError, ValueError):
            # the record is shaped badly enough that this check cannot be evaluated:
            # that is a refusal, not a pass, and it is reported under its own name
            return "deny", name
    return "allow", "attribution_supported"


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    decision, reason = decide(rec)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
