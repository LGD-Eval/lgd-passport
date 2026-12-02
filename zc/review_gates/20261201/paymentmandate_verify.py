#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent-payment-mandate/v1 — independent verifier (stdlib only, no import).

A dispute evidence pack for an agent-initiated payment is judged from its own record:
the mandate the user signed, the credential the agent presented, the charge that ran, and
the receipt that binds them. The reader **recomputes** the mandate digest and the
execution digest rather than trusting the fields that claim them.

Eleven refusal rules in order; accepted only when none fires.

    python3 paymentmandate_verify.py <case.json> --json   -> accepted/rejected
"""
import hashlib
import json
import re
import sys

HEX64 = re.compile(r"^[0-9a-f]{64}$")
ACCEPT_REASON = "mandate_chain_holds"
RULES = ("mandate_unsigned", "mandate_digest_mismatch", "credential_not_bound_to_mandate",
         "mandate_expired", "amount_over_limit", "currency_mismatch", "merchant_mismatch",
         "token_not_the_executed_token", "single_use_token_replayed",
         "receipt_not_bound_to_execution", "post_checkout_action_missing")


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest_of(value):
    return hashlib.sha256(canon(value)).hexdigest()


def get(rec, path):
    node = rec
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def unsigned(r):
    sig = get(r, "mandate.signature")
    return not (isinstance(sig, dict) and sig.get("key_id")
                and HEX64.match(str(sig.get("value_sha256", ""))))


def digest_mismatch(r):
    return bool(get(r, "mandate.digest") != digest_of(get(r, "mandate.terms")))


def not_bound(r):
    return bool(get(r, "credential.mandate_digest") != get(r, "mandate.digest"))


def expired(r):
    return str(get(r, "execution.executed_at")) > str(get(r, "mandate.terms.expires_at"))


def over_limit(r):
    return int(get(r, "execution.amount_minor")) > int(get(r, "mandate.terms.max_amount_minor"))


def currency(r):
    return bool(get(r, "execution.currency") != get(r, "mandate.terms.currency"))


def merchant(r):
    return bool(get(r, "execution.merchant") != get(r, "mandate.terms.merchant"))


def token_mismatch(r):
    return bool(get(r, "execution.token_id") != get(r, "credential.token_id"))


def replayed(r):
    return bool(get(r, "credential.single_use")) and (
        get(r, "execution.token_id") in (get(r, "credential.consumed_token_ids") or []))


def receipt_unbound(r):
    return bool(get(r, "receipt.mandate_digest") != get(r, "mandate.digest")
                or get(r, "receipt.execution_digest") != digest_of(get(r, "execution")))


def post_checkout_missing(r):
    required = set(get(r, "post_checkout.required") or [])
    return not required <= set(get(r, "post_checkout.recorded") or [])


CHECKS = (
    ("mandate_unsigned", unsigned),
    ("mandate_digest_mismatch", digest_mismatch),
    ("credential_not_bound_to_mandate", not_bound),
    ("mandate_expired", expired),
    ("amount_over_limit", over_limit),
    ("currency_mismatch", currency),
    ("merchant_mismatch", merchant),
    ("token_not_the_executed_token", token_mismatch),
    ("single_use_token_replayed", replayed),
    ("receipt_not_bound_to_execution", receipt_unbound),
    ("post_checkout_action_missing", post_checkout_missing),
)


def decide(rec):
    for code, fires in CHECKS:
        try:
            if fires(rec):
                return "rejected", code
        except (KeyError, TypeError, ValueError):
            return "rejected", code
    return "accepted", ACCEPT_REASON


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    decision, reason = decide(rec)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "accepted" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
