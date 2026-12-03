#!/usr/bin/env python3
"""Resolve every AVE id an output names against a pinned AVE snapshot.

Reads any scanner's output: JSON (`findings[].ave_id`) or SARIF
(`runs[].results[].ruleId` when it is an AVE id, else `properties.ave_id`). Every id
must exist in the pinned snapshot and be `active`; the run must not declare records
other than the snapshot the checker was pinned to.

    aveidres_verify.py <output> <snapshot> <sha256> [--decision-only]
    one JSON object on the last line; exit 0 resolves, 1 fails, 2 cannot judge, 3 no ids
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ID = re.compile(r"^AVE-[0-9]{4}-[0-9]{5}$")


def ids_of(doc):
    """The AVE ids the output names, in reading order."""
    found = []
    if isinstance(doc, dict) and isinstance(doc.get("findings"), list):
        for item in doc["findings"]:
            if isinstance(item, dict) and isinstance(item.get("ave_id"), str):
                found.append(item["ave_id"])
    if isinstance(doc, dict) and isinstance(doc.get("runs"), list):
        for run in doc["runs"]:
            if not isinstance(run, dict):
                continue
            for result in run.get("results", []):
                if not isinstance(result, dict):
                    continue
                rule = result.get("ruleId")
                if isinstance(rule, str) and rule.startswith("AVE-"):
                    found.append(rule)
                    continue
                props = result.get("properties")
                if isinstance(props, dict) and isinstance(props.get("ave_id"), str):
                    found.append(props["ave_id"])
    return found


def declared_records(doc):
    if isinstance(doc, dict) and isinstance(doc.get("ave_records_sha256"), str):
        return doc["ave_records_sha256"]
    if isinstance(doc, dict) and isinstance(doc.get("runs"), list):
        for run in doc["runs"]:
            if not isinstance(run, dict):
                continue
            if isinstance(run.get("ave_records_sha256"), str):
                return run["ave_records_sha256"]
            props = run.get("properties")
            if isinstance(props, dict) and isinstance(props.get("ave_records_sha256"), str):
                return props["ave_records_sha256"]
    return None


def resolve(output: Path, snapshot: Path, sha: str):
    try:
        raw = output.read_bytes()
        doc = json.loads(raw)
    except Exception:
        return {"verdict": "unjudgeable", "codes": ["output-unreadable"]}, 2
    try:
        snapshot_bytes = snapshot.read_bytes()
        records = json.loads(snapshot_bytes)
    except Exception:
        return {"verdict": "unjudgeable", "codes": ["snapshot-unreadable"]}, 2
    if hashlib.sha256(snapshot_bytes).hexdigest() != sha:
        return {"verdict": "unjudgeable", "codes": ["snapshot-differs"]}, 2
    if not isinstance(records, list):
        records = records.get("records", []) if isinstance(records, dict) else []
    by_id = {r.get("ave_id"): r for r in records if isinstance(r, dict)}
    stated = declared_records(doc)
    if stated is not None and stated != sha:
        return {"verdict": "fails", "codes": ["run-snapshot-differs"]}, 1
    ids = ids_of(doc)
    if not ids:
        return {"verdict": "no-ids", "codes": []}, 3
    codes = []
    for ave in ids:
        if not ID.fullmatch(ave):
            codes.append("id-malformed")
        elif ave not in by_id:
            codes.append("id-unknown")
        elif by_id[ave].get("status") != "active":
            codes.append("id-not-active")
    codes = sorted(set(codes))
    return ({"verdict": "fails", "codes": codes}, 1) if codes else \
        ({"verdict": "resolves", "codes": []}, 0)


def main(argv):
    args = [a for a in argv[1:] if a != "--decision-only"]
    if len(args) < 3:
        print(__doc__)
        return 2
    answer, code = resolve(Path(args[0]), Path(args[1]), args[2])
    print(json.dumps(answer, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
