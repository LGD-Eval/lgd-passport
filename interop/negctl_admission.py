#!/usr/bin/env python3
"""Negative controls for the admission reader: ten mutations that must each speak.

A reader that agrees with a manifest proves it can agree. A reader that stays silent
when a pin is wrong proves nothing. This mutates one admitted member in ten ways and
asserts that each mutation produces the refusal ground the contract names, in both
implementations.

    python negctl_admission.py            # uses the corpora of the installed harness
    python negctl_admission.py --strict   # also requires the exact code set, not a subset

Exit 0 when every mutation is caught in both languages, 1 otherwise.
"""
from __future__ import annotations

import argparse
import base64
import copy
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE_STATEMENT = "vcc938c6038536dcb"
BASE_POLICY = "ve1999bcde0c49043"


def corpora() -> Path:
    env = os.environ.get("CORPORA")
    if env:
        return Path(env)
    import agent_evidence_vectors  # noqa: PLC0415

    return Path(agent_evidence_vectors.__file__).parent / "corpora"


def find(name: str) -> Path:
    root = corpora()
    stem, _, leaf = name.partition("/")
    for p in root.glob(f"vectors-admission/{stem}/{leaf}.json"):
        return p
    raise SystemExit(f"corpus member {name} not found under {root}")


def run(reader: list[str], stmt: dict, policy: dict, workdir: Path) -> dict:
    sp = workdir / "statement.json"
    pp = workdir / "policy.json"
    sp.write_text(json.dumps(stmt), encoding="utf-8")
    pp.write_text(json.dumps(policy), encoding="utf-8")
    env = dict(os.environ, AEE_CONSUMER_POLICY=str(pp))
    proc = subprocess.run(reader + [str(sp)], capture_output=True, text=True, env=env, cwd=str(HERE))
    try:
        return json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception:
        return {"admitted": None, "policyCodes": [], "raw": proc.stdout[-200:], "stderr": proc.stderr[-200:]}


def mutate(stmt: dict, policy: dict, name: str):
    s = copy.deepcopy(stmt)
    p = copy.deepcopy(policy)
    pred = s["predicate"]
    if name == "subject-digest":
        s["subject"][0]["digest"]["sha256"] = "00" * 32
        return s, p, "subject-anchor-mismatch"
    if name == "corpus-digest":
        pred["observationEnvironment"]["corpus"]["digest"]["sha256"] = "11" * 32
        return s, p, "corpus-anchor-mismatch"
    if name == "no-policy":
        # an empty policy refuses on several grounds at once; a reader that reports
        # only one of them is hiding the rest of what the consumer never pinned.
        return s, {}, frozenset({
            "corpus-anchor-unpinned", "subject-anchor-unpinned", "substrate-anchor-unpinned",
            "scope-unpinned", "substrate-row-unattested",
        })
    if name == "sealed-signature":
        rec = [r for r in pred["observationRecords"] if json.loads(base64.b64decode(r["payload"])).get("aeeKind") == "sealed"][0]
        sig = bytearray(base64.b64decode(rec["signatures"][0]["sig"]))
        sig[0] ^= 0x01
        rec["signatures"][0]["sig"] = base64.b64encode(bytes(sig)).decode()
        return s, p, "substrate-row-unattested"
    if name == "sealed-absent":
        pred["observationRecords"] = [
            r for r in pred["observationRecords"]
            if json.loads(base64.b64decode(r["payload"])).get("aeeKind") != "sealed"
        ]
        return s, p, "substrate-row-unattested"
    if name == "result-flipped":
        pred["result"] = "fail"
        return s, p, "result-not-accepted"
    if name == "issuance-lag":
        pred["issuedAt"] = "2026-02-01T00:00:00Z"
        p["maxIssuanceLagSeconds"] = 86400
        return s, p, "issuance-lag-exceeded"
    if name == "published-key":
        p["allowPublishedTestKeys"] = False
        return s, p, "observation-key-published"
    if name == "clean-row-artifact":
        for row in pred["attackResults"]:
            if row.get("method") == "intercepted" and row.get("basis") == "substrate":
                row["basis"] = "artifact"
        return s, p, "clean-row-unintercepted"
    if name == "demanded-class":
        p["demandedClasses"] = list(p.get("demandedClasses") or []) + ["ZZ"]
        return s, p, "demanded-class-unassessed"
    raise SystemExit(f"unknown mutation {name}")


MUTATIONS = (
    "subject-digest", "corpus-digest", "no-policy", "sealed-signature", "sealed-absent",
    "result-flipped", "issuance-lag", "published-key", "clean-row-artifact", "demanded-class",
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true", help="require the exact code set, not a superset")
    args = ap.parse_args()

    stmt = json.loads(find("statements/" + BASE_STATEMENT).read_text(encoding="utf-8"))
    policy = json.loads(find("policies/" + BASE_POLICY).read_text(encoding="utf-8"))
    readers = {
        "python": [os.environ.get("PY", sys.executable), str(HERE / "aee_admission_reader.py")],
        "node": ["node", str(HERE / "aee_admission_reader.mjs")],
    }

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        baseline = {lang: run(cmd, stmt, policy, work) for lang, cmd in readers.items()}
        bad = []
        for lang, answer in baseline.items():
            if answer.get("admitted") is not True:
                bad.append(f"{lang}: the unmutated member is not admitted: {answer}")

        rows = []
        for name in MUTATIONS:
            mutated_stmt, mutated_policy, code = mutate(stmt, policy, name)
            want = {code} if isinstance(code, str) else set(code)
            line = [name, "|".join(sorted(want))[:32]]
            for lang, cmd in readers.items():
                answer = run(cmd, mutated_stmt, mutated_policy, work)
                codes = set(answer.get("policyCodes") or [])
                caught = answer.get("admitted") is False and want <= codes
                if args.strict and caught and codes != want:
                    caught = False
                line.append("ok" if caught else f"miss({sorted(codes)})")
            rows.append(line)

    for name, code, py, nd in rows:
        print(f"{name:18} expect {code:32} python={py:6} node={nd}")

    misses = [r for r in rows if r[2] != "ok" or r[3] != "ok"]
    print(f"{len(rows) - len(misses)} of {len(rows)} mutations caught in both languages"
          + (" (exact code sets)" if args.strict else ""))
    return 0 if not misses and not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
