#!/usr/bin/env python3
"""dns-aid-rrset/v1 — judge one SVCB RRset served for an agent name.

Contract (from the suite's own manifest):
    verifier <case file>
    last stdout line = {"verdict": "valid"|"invalid", "codes": [..]}
    exit 0 valid, 1 invalid.

The rule, in the suite's words: the agent protocol of a record is its `proto`
SvcParam when present, otherwise the `alpn` tokens that are not transports
(h2, h3, h2c, http/1.1). A conforming RRset has exactly one record per
protocol the publisher published, and no record names zero or two protocols.

Written from the specification text, not from the reference verifier.
"""
import json
import sys

TRANSPORTS = {"h2", "h3", "h2c", "http/1.1"}


def _tokens(v):
    if v is None:
        return []
    if isinstance(v, list):
        v = ",".join(str(x) for x in v)
    return [t.strip().lower() for t in str(v).split(",") if t.strip()]


def protocols_of(record):
    params = record.get("params") or {}
    if "proto" in params:
        return _tokens(params["proto"])
    return [t for t in _tokens(params.get("alpn")) if t not in TRANSPORTS]


def judge(case):
    published = [p.strip().lower() for p in (case.get("published") or [])]
    rrset = case.get("rrset") or []
    codes = set()
    seen = {}
    covered = set()

    for rec in rrset:
        protos = protocols_of(rec)
        if not protos:
            codes.add("record-names-no-protocol")
            continue
        covered.update(protos)
        if len(protos) > 1:
            # an ambiguous record still claims the protocols it names: it can
            # serve either, so coverage is not missing — only the ambiguity is
            codes.add("record-names-two-protocols")
            for p in protos:
                if p not in published:
                    codes.add("protocol-record-unexpected")
            continue
        p = protos[0]
        seen[p] = seen.get(p, 0) + 1
        if seen[p] > 1:
            codes.add("protocol-record-duplicated")
        if p not in published:
            codes.add("protocol-record-unexpected")

    for p in published:
        if p not in covered:
            codes.add("protocol-record-missing")

    verdict = "invalid" if codes else "valid"
    return {"verdict": verdict, "codes": sorted(codes)}


def main(argv):
    path = argv[1]
    case = json.load(open(path, encoding="utf-8"))
    out = judge(case)
    print(json.dumps(out, sort_keys=True))
    return 0 if out["verdict"] == "valid" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
