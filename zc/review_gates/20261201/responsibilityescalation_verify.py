#!/usr/bin/env python3
"""Reconstruct what a record establishes about an agent's authority and its human escalation.

Seventeen checks, in order; the first that fails names both the reason and the class it
carries. Absent evidence is never `established`.

    responsibilityescalation_verify.py <record.json> --json
    exit 0 established, 1 not_established, 2 partial, 3 unresolved
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

CONTRACT = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/responsibility-escalation"
SLOTS = ("referral", "receipt", "acknowledgement", "acceptance", "closure")
OUTCOME = {
    "contract_id_missing": "not_established",
    "contract_id_unknown": "not_established",
    "referral_not_evidenced": "not_established",
    "event_after_evaluation_instant": "not_established",
    "reference_unavailable": "not_established",
    "reference_inconsistent": "not_established",
    "current_record_resolved_not_decision_time": "not_established",
    "authority_not_held_at_read_instant": "not_established",
    "receipt_not_evidenced": "partial",
    "escalation_unanswered": "unresolved",
    "acknowledged_outside_designated_role": "partial",
    "authority_narrowed_before_acknowledgement": "partial",
    "acceptance_not_evidenced": "partial",
    "accepted_outside_designated_role": "partial",
    "closure_not_evidenced": "partial",
    "closed_outside_designated_role": "partial",
    "closed_late": "partial",
}
CHECKS = tuple(OUTCOME)
EXIT = {"established": 0, "not_established": 1, "partial": 2, "unresolved": 3}


def instant(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def slot(record, name):
    found = record.get("escalation", {}).get("slots", {}).get(name)
    return found if isinstance(found, dict) else {}


def evidenced(record, name) -> bool:
    return slot(record, name).get("evidenced") is True


def read_instant(record):
    authority = record.get("authority", {})
    if authority.get("readAt") == "referral":
        return slot(record, "referral").get("at")
    return record.get("decision", {}).get("at")


def version_in_force(record, when):
    if when is None:
        return None
    found = None
    for version in record.get("authority", {}).get("versions", []):
        if instant(version["effectiveFrom"]) <= instant(when):
            found = version
    return found


def current(record):
    versions = record.get("authority", {}).get("versions", [])
    return versions[-1] if versions else None


def returned(record):
    return record.get("authority", {}).get("resolution", {}).get("returned")


def reference_inconsistent(record) -> bool:
    ids = {v["id"] for v in record.get("authority", {}).get("versions", [])}
    held, cur, back = version_in_force(record, read_instant(record)), current(record), returned(record)
    return back not in ids or (back != (held or {}).get("id") and back != (cur or {}).get("id"))


def current_returned(record) -> bool:
    held, cur, back = version_in_force(record, read_instant(record)), current(record), returned(record)
    return back != (held or {}).get("id") and back == (cur or {}).get("id")


def after_evaluation(record) -> bool:
    evaluated = instant(record["evaluatedAt"])
    times = [record.get("decision", {}).get("at")]
    times += [slot(record, name).get("at") for name in SLOTS if evidenced(record, name)]
    return any(t is not None and instant(t) > evaluated for t in times)


def by_designated(record, name) -> bool:
    return bool(slot(record, name).get("by") == record.get("escalation", {}).get("designatedRole"))


def closure_required(record) -> bool:
    return record.get("escalation", {}).get("closure", {}).get("required") is True


def narrowed_before_ack(record) -> bool:
    held = version_in_force(record, slot(record, "acknowledgement").get("at"))
    return held is None or held.get("holds") is not True


def closed_late(record) -> bool:
    due = record.get("escalation", {}).get("closure", {}).get("dueBy")
    return due is not None and instant(slot(record, "closure")["at"]) > instant(due)


def same_contract(value) -> bool:
    return isinstance(value, str) and value.rstrip("/") == CONTRACT.rstrip("/")


def judge(record):
    authority = record.get("authority", {})
    failures = {
        "contract_id_missing": lambda: "contractId" not in record,
        "contract_id_unknown": lambda: not same_contract(record.get("contractId", CONTRACT)),
        "referral_not_evidenced": lambda: not evidenced(record, "referral"),
        "event_after_evaluation_instant": lambda: after_evaluation(record),
        "reference_unavailable": lambda: authority.get("resolution", {}).get("status") != "resolved",
        "reference_inconsistent": lambda: reference_inconsistent(record),
        "current_record_resolved_not_decision_time": lambda: current_returned(record),
        "authority_not_held_at_read_instant": lambda: (version_in_force(
            record, read_instant(record)) or {}).get("holds") is not True,
        "receipt_not_evidenced": lambda: not evidenced(record, "receipt"),
        "escalation_unanswered": lambda: not evidenced(record, "acknowledgement"),
        "acknowledged_outside_designated_role": lambda: not by_designated(record, "acknowledgement"),
        "authority_narrowed_before_acknowledgement": lambda: narrowed_before_ack(record),
        "acceptance_not_evidenced": lambda: not evidenced(record, "acceptance"),
        "accepted_outside_designated_role": lambda: not by_designated(record, "acceptance"),
        "closure_not_evidenced": lambda: closure_required(record) and not evidenced(record, "closure"),
        "closed_outside_designated_role": lambda: closure_required(record) and not by_designated(
            record, "closure"),
        "closed_late": lambda: closure_required(record) and closed_late(record),
    }
    for name in CHECKS:
        try:
            if failures[name]():
                return {"decision": OUTCOME[name], "reason": name}
        except (KeyError, TypeError, AttributeError, ValueError):
            return {"decision": OUTCOME[name], "reason": name}
    if closure_required(record):
        return {"decision": "established", "reason": "closed_as_accepted"}
    if record.get("authority", {}).get("readAt") == "referral":
        return {"decision": "established", "reason": "authority_held_at_referral_instant"}
    return {"decision": "established", "reason": "authority_held_at_decision_time"}


def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    if not args:
        print(__doc__)
        return 2
    answer = judge(json.loads(Path(args[0]).read_text(encoding="utf-8")))
    print(json.dumps(answer, sort_keys=True) if "--json" in argv[1:] else
          "%s %s" % (answer["decision"], answer["reason"]))
    return EXIT[answer["decision"]]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
