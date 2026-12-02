#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""source_text_coverage/v1 — an independent reader.

Contract: `sourcecoverage_verify.py case.json --policy policy.json --json`.

What the claim is: a record (a report the producer wrote) reproduces every passage
a consumer selected from a source, and the source is the one the consumer's witness
bound. So two questions, and the order matters:

  1. are the bytes the ones that were named? (artifact binding, witness binding,
     the capture inside the window the consumer asked about)
  2. does the selected passage actually appear — first in the witness, then in the
     record?

A passage absent from the witness is `not_established`, never `contradicted`: the
reader cannot say the producer omitted it, only that the source it is comparing
against is not the source that carries it. Script text is not article text, so a
passage that lives only inside `<script>` never enters the witness.
"""
import argparse
import hashlib
import html
import json
import os
import posixpath
import re
import sys
from datetime import datetime, timezone

CLAIM = "source_text_coverage/v1"
CASE_SCHEMA = "source-coverage-case/v1"
POLICY_SCHEMA = "source-coverage-policy/v1"
SUPPORTED = "supported"
CONTRADICTED = "contradicted"
UNESTABLISHED = "not_established"
HEX64 = re.compile(r"[0-9a-f]{64}")
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


class Refuse(Exception):
    def __init__(self, decision, reason):
        super().__init__(reason)
        self.decision = decision
        self.reason = reason


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound") from exc


def instant(text):
    if not isinstance(text, str) or not ISO.match(text):
        raise Refuse(UNESTABLISHED, "witness_outside_source_window")
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Refuse(UNESTABLISHED, "witness_outside_source_window") from exc


VISIBLE = re.compile(r"<(script|style)\b.*?</\1>", re.I | re.S)
HEAD = re.compile(r"<head\b.*?</head>", re.I | re.S)
COMMENT = re.compile(r"<!--.*?-->", re.S)
TAG = re.compile(r"<[^>]*>")
SPACE = re.compile(r"[ \t\r\f\v]+")


def article_text(markup):
    """Visible text of an html_article_text/v1 capture: script and style bodies
    dropped whole, head dropped whole, comments dropped, tags stripped, entities
    resolved, runs of spaces folded, one line per block."""
    text = VISIBLE.sub(" ", markup)
    text = HEAD.sub(" ", text)
    text = COMMENT.sub(" ", text)
    text = re.sub(r"<br\s*/?>|</p>|</div>|</article>|</li>", "\n", text, flags=re.I)
    text = TAG.sub(" ", text)
    text = html.unescape(text)
    lines = [SPACE.sub(" ", line).strip() for line in text.split("\n")]
    return "\n".join(line for line in lines if line)


def resolve(root, rel):
    """A member path must stay inside the case directory."""
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    norm = posixpath.normpath(rel)
    if norm.startswith("..") or norm == ".":
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    return os.path.join(root, norm)


def bound_bytes(root, binding):
    if not isinstance(binding, dict):
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    path = resolve(root, binding.get("path"))
    if not os.path.isfile(path):
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    with open(path, "rb") as handle:
        data = handle.read()
    digest = sha256_bytes(data)
    if binding.get("sha256") != digest:
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    length = binding.get("length")
    if isinstance(length, bool) or not isinstance(length, int) or length != len(data):
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    return data


def assess(case_path, policy_path):
    case = load(case_path)
    policy = load(policy_path)
    root = os.path.dirname(os.path.abspath(case_path))
    if not isinstance(case, dict) or case.get("schema_version") != CASE_SCHEMA:
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    if not isinstance(policy, dict) or policy.get("schema_version") != POLICY_SCHEMA:
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    case_id = case.get("case_id")
    assessments = policy.get("assessments")
    if not isinstance(assessments, dict) or not isinstance(case_id, str) or case_id not in assessments:
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    assessment = assessments[case_id]
    if not isinstance(assessment, dict) or assessment.get("claim_type") != CLAIM:
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")

    artifacts = case.get("artifacts")
    if not isinstance(artifacts, dict):
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    record = bound_bytes(root, artifacts.get("record"))
    source = bound_bytes(root, artifacts.get("source"))

    # The consumer names the record it assessed; a report that re-hashes itself
    # under a different digest is not the record the claim is about.
    named = assessment.get("record_sha256")
    if not isinstance(named, str) or not HEX64.fullmatch(named) or named != sha256_bytes(record):
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    if assessment.get("record_artifact") != "record":
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")

    # The witness: the same bytes, and a capture inside the window asked about.
    reference = assessment.get("source_witness")
    witnesses = policy.get("witnesses")
    if not isinstance(witnesses, dict) or not isinstance(reference, str) or reference not in witnesses:
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    witness = witnesses[reference]
    if not isinstance(witness, dict) or witness.get("sha256") != sha256_bytes(source):
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    window = assessment.get("source_window")
    if not isinstance(window, dict):
        raise Refuse(UNESTABLISHED, "witness_outside_source_window")
    start, end = instant(window.get("start")), instant(window.get("end"))
    captured = instant(witness.get("captured_at"))
    if not (start <= captured <= end):
        raise Refuse(UNESTABLISHED, "witness_outside_source_window")

    spans = assessment.get("required_spans")
    if not isinstance(spans, list) or not spans:
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    fmt = witness.get("source_format")
    if fmt != "html_article_text/v1":
        raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
    witness_text = article_text(source.decode("utf-8", "replace"))
    for span in spans:
        text = span.get("text") if isinstance(span, dict) else None
        if not isinstance(text, str) or not text.strip():
            raise Refuse(UNESTABLISHED, "artifact_unavailable_or_unbound")
        if text not in witness_text:
            raise Refuse(UNESTABLISHED, "selected_span_not_in_witness")

    report = record.decode("utf-8", "replace")
    for span in spans:
        if span["text"] not in report:
            raise Refuse(CONTRADICTED, "selected_span_missing_from_record")
    return SUPPORTED, "all_selected_spans_present"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sourcecoverage_verify")
    parser.add_argument("case")
    parser.add_argument("--policy", required=True)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        decision, reason = assess(args.case, args.policy)
    except Refuse as exc:
        decision, reason = exc.decision, exc.reason
    sys.stdout.write(json.dumps({"decision": decision, "reason": reason}) + "\n")
    return 0 if decision == SUPPORTED else 1


if __name__ == "__main__":
    raise SystemExit(main())
