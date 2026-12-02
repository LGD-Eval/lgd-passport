#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incident-evidence-cell/v1 — independent verifier (stdlib only, no import).

One closed decision-table cell is one in-toto Statement whose subjects are the source
documents it was coded from. A signature shows who coded the cell, never that the cell
is true — the record says so in its own bytes, and the reader checks that it does.

Five checks in order: statement shape → predicate shape → closed vocabulary →
an empty cell is labelled `unknown` → the disclaimer sentence is present.

    python3 evidencecell_verify.py <record.json> --json   -> allow/deny
"""
import json
import re
import sys
from datetime import datetime

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = ("https://probityai.github.io/agent-evidence-vectors/predicate/v1/"
                  "incident-evidence-cell")
STATE_TERM = "https://w3id.org/agent-evidence/vocab/v1/evidence_state"
STATES = tuple(f"{STATE_TERM}#ES{n}" for n in range(9))
RESPONSES = ("monitoring_increase", "notification", "restriction", "isolation", "pause",
             "remediation", "restoration")
SUPPORT_LABELS = ("supported", "unsupported", "unknown")
DISCLAIMER = "The signature shows who coded this cell, not that the cell is true."
CHECKS = ("statement_malformed", "predicate_malformed", "closed_vocabulary_violation",
          "empty_cell_labelled", "truth_disclaimer_missing")
STATEMENT = ("_type", "predicate", "predicateType", "subject")
REQUIRED = ("cell", "doesNotAssert", "issuedAt", "producer", "registryDigest", "response",
            "state", "supportLabel")
CONTENT = ("notAddressed", "value")
HEX = re.compile(r"[0-9a-f]{64}")
HTTPS = re.compile(r"https://[A-Za-z0-9.-]+(:[0-9]+)?(/[\x21-\x7e]*)?")
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z")


def text(v):
    return isinstance(v, str) and bool(v)


def obj(v, keys):
    return isinstance(v, dict) and set(v) == set(keys)


def digest(v):
    return obj(v, ("sha256",)) and isinstance(v["sha256"], str) and HEX.fullmatch(v["sha256"]) is not None


def utc(v):
    if not isinstance(v, str) or UTC.fullmatch(v) is None:
        return False
    try:
        datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def subject_ok(v):
    return obj(v, ("digest", "name")) and text(v["name"]) and digest(v["digest"])


def statement_malformed(rec):
    subjects = rec.get("subject")
    return (set(rec) != set(STATEMENT) or rec["_type"] != STATEMENT_TYPE
            or not isinstance(subjects, list) or not subjects
            or not all(subject_ok(s) for s in subjects)
            or rec["predicateType"] != PREDICATE_TYPE
            or not isinstance(rec["predicate"], dict))


def pred(rec):
    p = rec.get("predicate")
    return p if isinstance(p, dict) else {}


def content_malformed(p):
    present = [k for k in CONTENT if k in p]
    if present == ["value"]:
        return not text(p["value"])
    if present == ["notAddressed"]:
        r = p["notAddressed"]
        return not (obj(r, ("reason",)) and text(r["reason"]))
    return True


def predicate_malformed(rec):
    p = pred(rec)
    if set(p) - set(CONTENT) != set(REQUIRED) or content_malformed(p):
        return True
    cell, producer, sentences = p["cell"], p["producer"], p["doesNotAssert"]
    return not (obj(cell, ("column", "row", "table")) and all(map(text, cell.values()))
                and all(text(p[k]) for k in ("response", "state", "supportLabel"))
                and obj(producer, ("id",)) and isinstance(producer["id"], str)
                and HTTPS.fullmatch(producer["id"]) is not None
                and utc(p["issuedAt"]) and digest(p["registryDigest"])
                and isinstance(sentences, list) and bool(sentences) and all(map(text, sentences)))


def outside_vocabulary(rec):
    p = pred(rec)
    return (p.get("state") not in STATES or p.get("response") not in RESPONSES
            or p.get("supportLabel") not in SUPPORT_LABELS)


def empty_cell_labelled(rec):
    p = pred(rec)
    return "notAddressed" in p and p.get("supportLabel") != "unknown"


def disclaimer_missing(rec):
    s = pred(rec).get("doesNotAssert")
    return not isinstance(s, list) or DISCLAIMER not in s


FAILURES = {
    "statement_malformed": statement_malformed,
    "predicate_malformed": predicate_malformed,
    "closed_vocabulary_violation": outside_vocabulary,
    "empty_cell_labelled": empty_cell_labelled,
    "truth_disclaimer_missing": disclaimer_missing,
}


def decide(rec):
    for name in CHECKS:
        try:
            if FAILURES[name](rec):
                return "deny", name
        except (KeyError, TypeError, ValueError, AttributeError):
            return "deny", name
    return "allow", "cell_recorded"


def main(argv):
    if len(argv) < 2:
        return 1
    rec = json.loads(open(argv[1], "rb").read().decode("utf-8"))
    decision, reason = decide(rec)
    print(json.dumps({"decision": decision, "reason": reason}, separators=(",", ":")))
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
