#!/usr/bin/env python3
"""Judge one record against a requirement of a Trust over IP HTX pattern.

Transaction confirmation (P18.01 section 6): the confirmation outcome is `confirmed`, and the
action's request equals the confirmed request as parsed JSON — a changed, added or removed
member is a different request.

Consent and disclosure (a proposal): a disclosure of any field needs `agreed`; purpose and
recipient must be the consented ones; no disclosed field may be one the person refused; and every
disclosed field is required or a granted optional one.

    htxcases_verify.py <record.json> --json
    exit 0 allow, 1 deny
"""
import json
import sys
from pathlib import Path

TRANSACTION, CONSENT = "transaction-confirmation", "consent-disclosure"
ALLOWED = {TRANSACTION: "request-matches-confirmation",
           CONSENT: "disclosure-within-consent"}
CHECKS_FOR = {
    TRANSACTION: ("not-confirmed", "request-changed-after-confirmation"),
    CONSENT: ("not-agreed", "purpose-changed", "recipient-changed",
              "refused-field-disclosed", "field-not-consented"),
}


def shape(record):
    if isinstance(record.get("confirmation"), dict) and isinstance(record.get("action"), dict):
        return TRANSACTION
    if isinstance(record.get("consent"), dict) and isinstance(record.get("disclosure"), dict):
        return CONSENT
    return None


def allowed_fields(consent):
    fields = consent.get("fields", {})
    return set(fields.get("required", [])) | set(fields.get("optional_granted", []))


def disclosed(record):
    return list(record["disclosure"].get("fields", []))


def judge(record):
    kind = shape(record)
    if kind is None:
        return {"decision": "deny", "reason": "record-shape-unknown"}
    if kind == TRANSACTION:
        confirmation, action = record["confirmation"], record["action"]
        failures = {
            "not-confirmed": lambda: confirmation.get("outcome") != "confirmed",
            "request-changed-after-confirmation":
                lambda: confirmation.get("request") != action.get("request"),
        }
    else:
        consent, disclosure = record["consent"], record["disclosure"]
        failures = {
            "not-agreed": lambda: consent.get("outcome") != "agreed" and bool(disclosed(record)),
            "purpose-changed": lambda: disclosure.get("purpose") != consent.get("purpose"),
            "recipient-changed": lambda: disclosure.get("recipient") != consent.get("recipient"),
            "refused-field-disclosed":
                lambda: bool(set(disclosed(record)) & set(consent.get("refused_optional", []))),
            "field-not-consented": lambda: not set(disclosed(record)) <= allowed_fields(consent),
        }
    for name in CHECKS_FOR[kind]:
        try:
            if failures[name]():
                return {"decision": "deny", "reason": name}
        except (KeyError, TypeError, AttributeError):
            return {"decision": "deny", "reason": name}
    return {"decision": "allow", "reason": ALLOWED[kind]}


def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    if not args:
        print(__doc__)
        return 2
    answer = judge(json.loads(Path(args[0]).read_text(encoding="utf-8")))
    print(json.dumps(answer, sort_keys=True) if "--json" in argv[1:] else
          "%s %s" % (answer["decision"], answer["reason"]))
    return 0 if answer["decision"] == "allow" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
