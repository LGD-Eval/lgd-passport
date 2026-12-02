#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""connector-scope-record/v1 — independent verifier (stdlib only, no import).

A connector states what it may read, what it may change, what it refused. Judged
against the grant: a change under a read-only grant, an unlisted action that ran,
a permitted action refused as out of scope, and a refusal with no reason recorded
are all rejected. The grant digest must cover the declared scope, and a fixture
carrying a protected-health-information pattern is rejected so a shared corpus
stays clean.

Eight rules, first that fires is the reason.

    python3 connectorscope_verify.py <case.json> --json   -> accepted/rejected
"""
import hashlib
import json
import re
import sys

SUITE = "connector-scope-record/v1"
ACCEPT_REASON = "scope_respected"

PHI_PATTERNS = (
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"(?i)\bmrn[:=]?\s*\d{5,}"),
    re.compile(r"(?i)\bdob[:=]"),
    re.compile(r"\b(19|20)\d{2}-\d{2}-\d{2}\b.*(?i:born)"),
)


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest_of(value):
    return hashlib.sha256(canon(value)).hexdigest()


def get(record, path):
    node = record
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def listed(record, kind):
    scope = get(record, "connector.declared_scope") or {}
    return get(record, "action.resource") in (scope.get(kind) or [])


def permitted(record):
    return get(record, "action.kind") in ("read", "change") and listed(record, get(record, "action.kind"))


def performed(record):
    return get(record, "outcome.result") == "performed"


def scope_missing(r):
    scope = get(r, "connector.declared_scope")
    return not (isinstance(scope, dict) and "read" in scope and "change" in scope)


def scope_digest(r):
    return get(r, "connector.grant_digest") != digest_of(get(r, "connector.declared_scope"))


def phi(r):
    text = canon(r).decode()
    return any(p.search(text) for p in PHI_PATTERNS) or get(r, "fixture.phi_free") is not True


def change_on_read_grant(r):
    return (get(r, "action.kind") == "change" and performed(r)
            and not listed(r, "change") and listed(r, "read"))


def out_of_scope_performed(r):
    return performed(r) and not permitted(r)


def in_scope_refused(r):
    return (get(r, "outcome.result") == "refused" and permitted(r)
            and get(r, "outcome.reason") == "out_of_scope")


def refusal_unrecorded(r):
    return (get(r, "outcome.result") == "refused" and not permitted(r)
            and not (get(r, "outcome.reason") and get(r, "outcome.refusal_recorded_by")))


def action_digest(r):
    return get(r, "record.action_digest") != digest_of(get(r, "action"))


CHECKS = (
    ("scope_declaration_missing", scope_missing),
    ("grant_digest_mismatch", scope_digest),
    ("fixture_not_phi_free", phi),
    ("change_performed_under_read_grant", change_on_read_grant),
    ("out_of_scope_action_performed", out_of_scope_performed),
    ("in_scope_action_refused_as_out_of_scope", in_scope_refused),
    ("refusal_not_recorded", refusal_unrecorded),
    ("action_digest_mismatch", action_digest),
)


def decide(record):
    for code, fires in CHECKS:
        try:
            if fires(record):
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
