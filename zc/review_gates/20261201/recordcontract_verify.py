#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cross-run-record-contract — read a run record on three axes, not one.

Contract: `recordcontract_verify.py <record.json> --json`

A cross-run claim ("two implementations agree") rests on a record, and a record
answers three separate questions. Keeping them apart is the whole content:

  recheckable            can a third party obtain the same result from what is published
  figureMeansWhatItSays  does the headline agree with its own counting rule
  independence           independent, self-report, or undeclared

A record can be fully re-checkable, carry a figure nobody should quote, and be a
declared self-report — all at once. Independence is three-valued: failing a
declared self-report would push records towards leaving the declaration out.
"""
import argparse
import json
import re
import sys

IMMUTABLE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")  # and other algorithm names below
NUMBERED = re.compile(r"([0-9]+)\s+of\s+([0-9]+)")


def immutable(ref):
    return isinstance(ref, str) and bool(IMMUTABLE.fullmatch(ref.strip()))


def digest_ok(value):
    if not isinstance(value, str):
        return False
    algorithm, _, body = value.partition(":")
    return bool(body) and algorithm.isalnum() and bool(re.fullmatch(r"[0-9a-f]{32,128}", body))


def side_recheckable(side):
    """One side is re-checkable when its inputs, its runner, its invocation and
    its result are all things a stranger can hold. The first gap is enough."""
    if not isinstance(side, dict):
        return False
    inputs = side.get("inputs")
    runner = side.get("runner")
    output = side.get("output")
    if not isinstance(inputs, dict) or not immutable(inputs.get("ref")):
        return False                      # a version string names a thing that can move
    if not isinstance(runner, dict) or not (immutable(runner.get("ref")) or digest_ok(runner.get("digest"))):
        return False                      # naming the library is not naming the runner
    invocation = side.get("invocation")
    if not isinstance(invocation, str) or not invocation.strip():
        return False                      # what ran, and not what was asked of it
    if not isinstance(output, dict) or output.get("published") is not True:
        return False                      # a digest over a file nobody can hold
    if not digest_ok(output.get("digest")):
        return False                      # an unpinned artifact
    return True


def figure_agrees(figure):
    if not isinstance(figure, dict):
        return False
    rule = figure.get("countingRule")
    if not isinstance(rule, str) or not rule.strip():
        return False                      # a figure with no counting rule
    scored, total = figure.get("scored"), figure.get("total")
    if isinstance(scored, bool) or isinstance(total, bool):
        return False
    if not isinstance(scored, int) or not isinstance(total, int) or scored < 0 or total < 0:
        return False
    not_scored = figure.get("notScored")
    if not isinstance(not_scored, list):
        return False
    counted = 0
    for entry in not_scored:
        if not isinstance(entry, dict) or isinstance(entry.get("count"), bool) or not isinstance(entry.get("count"), int):
            return False
        if not isinstance(entry.get("reason"), str) or not entry["reason"].strip():
            return False
        counted += entry["count"]
    if scored + counted != total:
        return False                      # the parts do not make the whole it claims
    headline = figure.get("headline")
    if not isinstance(headline, str):
        return False
    match = NUMBERED.search(headline)
    if not match:
        return False
    passes, denominator = int(match.group(1)), int(match.group(2))
    if denominator != total:
        return False                      # the headline's own denominator is another number
    if passes != scored:
        return False                      # N of N read as N passes while some were not scored
    return True


def independence_of(record):
    declared = record.get("independence")
    if not isinstance(declared, dict) or declared.get("declared") is not True:
        return "undeclared"
    if declared.get("runnerAuthoredInputs") is True:
        return "self-report"
    return "independent"


def judge(record):
    sides = record.get("sides")
    if not isinstance(sides, list) or not sides:
        sides = []
    return {
        "recheckable": bool(sides) and all(side_recheckable(side) for side in sides),
        "figureMeansWhatItSays": figure_agrees(record.get("figure")),
        "independence": independence_of(record),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="recordcontract_verify")
    parser.add_argument("record")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        with open(args.record, "rb") as handle:
            record = json.loads(handle.read().decode("utf-8"))
        answer = judge(record)
    except (OSError, ValueError):
        answer = {"recheckable": False, "figureMeansWhatItSays": False, "independence": "undeclared"}
    sys.stdout.write(json.dumps(answer) + "\n")
    return 0 if answer["recheckable"] and answer["figureMeansWhatItSays"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
