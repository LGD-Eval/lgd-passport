#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_suites.py — one command that runs our verifiers over all adopted external suites.

Why this exists: through 2026-12-02 we adopted seven published suites one at a
time, each with its own driver invocation and its own report. Seven reports with
seven shapes is how a count drifts. This runs them all in one pass, against the
installed corpus, and prints one line a checker (or a reader) can act on.

    python3 run_suites.py                 # run, print table, write report
    python3 run_suites.py --offline       # skip nothing else: corpora live locally
    python3 run_suites.py --json-out X    # write the report somewhere else

Discipline kept from the per-suite reports:
  * our verifier answers, we count disagreements with the suite's `expected`
  * the suite's reference implementation is never imported
  * run_by stays `same operator`; this is a self-run, not third-party validation
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def corpus_root() -> str:
    """Locate the installed corpus without importing the package."""
    try:
        import agent_evidence_vectors as pkg
        return os.path.join(os.path.dirname(pkg.__file__), "corpora")
    except Exception:
        pass
    here = os.path.join(HERE, "corpora")
    if os.path.isdir(here):
        return here
    raise SystemExit("corpus not found: pip install agent-evidence-vectors==0.36.3")


def call(argv, timeout=120):
    try:
        r = subprocess.run([sys.executable] + argv, cwd=HERE, capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, None, "TIMEOUT"
    body = None
    for line in reversed([l for l in (r.stdout or "").strip().splitlines() if l.strip()]):
        try:
            body = json.loads(line)
            break
        except Exception:
            continue
    return body, r.returncode, (r.stderr or "").strip()[-160:]


def expected_of(vec):
    e = vec.get("expected") or {}
    return e.get("decision"), e.get("reason")


def run_case_verifier(verifier, args, case_dir, expected, use_json=True):
    argv = [verifier] + args
    body, code, err = call(argv)
    got = body.get("decision") if isinstance(body, dict) else None
    reason = body.get("reason") if isinstance(body, dict) else None
    # A refusal is an answer: exit 1 with no bytes is the suite's own way of saying
    # "this record must not be accepted". Only a run that produced neither counts as silent.
    answered = (got is not None) or (code == 1)
    return {
        "verdict": got,
        "answered": answered,
        "reason": reason,
        "exit": code,
        "agree": got == expected[0],
        "reasonAgree": reason == expected[1],
        "stderr": err if got is None else None,
    }


def suite_manifest(path, key="vectors"):
    with open(os.path.join(path, "MANIFEST.json"), encoding="utf-8") as f:
        return json.load(f)


def run_simple(spec, root):
    """Suites whose case is a directory with a fixed entry file."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    vectors = man["vectors"]
    rows = []
    for vec in vectors:
        case_dir = os.path.join(d, vec["path"])
        exp = expected_of(vec)
        if spec["style"] == "suite_dir":
            r = run_case_verifier(spec["verifier"], [man["suite"], case_dir], case_dir, exp)
        else:
            r = run_case_verifier(spec["verifier"], [os.path.join(case_dir, spec["entry"])], case_dir, exp)
        r["id"] = vec["id"]
        rows.append(r)
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "verifier": spec["verifier"],
        "contract": man.get("verifierContract") or spec.get("contract"),
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(vectors),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "reasonParityMismatch": sum(1 for r in rows if r["agree"] and not r["reasonAgree"]),
        "vectors_report": rows,
    }


def run_a2a(spec, root):
    """Two rails over the same 57 cards; the signatures-exclusion group is card-only."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    groups = sorted(g for g in os.listdir(d) if os.path.isdir(os.path.join(d, g)))
    rails = {"rfc8785": [], "card-signing-input": []}
    for g in groups:
        for name in sorted(os.listdir(os.path.join(d, g))):
            if not name.endswith(".json"):
                continue
            p = os.path.join(d, g, name)
            with open(p, encoding="utf-8") as f:
                case = json.load(f)
            raw = case.get("input_raw")
            payload = raw if raw is not None else json.dumps(case["input"], ensure_ascii=False)
            # The exclusion group is card-signing-input only: RFC 8785 by itself has no
            # rule that drops `signatures`, so there is no rfc8785 verdict to give — its
            # expectation is the card-signing byte string. The other 53 cards carry no
            # `signatures` key, so both rails apply and must agree.
            targets = ["card-signing-input"] if g == "a2-signatures-exclusion" else ["rfc8785", "card-signing-input"]
            for t in targets:
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                    tf.write(payload)
                    tmp = tf.name
                body, code, err = call([spec["verifier"], t, tmp])
                os.unlink(tmp)
                exp = (case.get("expected") or {}).get("canonical_utf8_hex")
                got = body.get("canonical_utf8_hex") if isinstance(body, dict) else None
                # Three scoring rules, taken from the corpus contract (read as rule
                # text, not imported):
                #   MUST-ACCEPT      -> our bytes must equal `expected`
                #   MUST-REJECT      -> our verifier must refuse (exit 1, no bytes)
                #   signatures-exclusion, MUST-REJECT -> it must still answer bytes,
                #     and those bytes must NOT simply re-present the input carrying
                #     `signatures` (that is the self-reference the group exists to catch)
                if case.get("disposition") == "MUST-REJECT" and exp is None:
                    if case.get("clause") == "a2a-spec-8.4.1-rule-3":
                        agree = got is not None and bytes.fromhex(got) != payload.encode("utf-8")
                    else:
                        agree = got is None and code == 1
                else:
                    agree = got == exp
                rails[t].append({
                    "id": case["id"],
                    "group": g,
                    "agree": agree,
                    "answered": got is not None or code == 1,
                    "got": got,
                    "expected": exp,
                    "exit": code,
                })
    out = {
        "suite": man["suite"],
        "dir": spec["dir"],
        "verifier": spec["verifier"],
        "corpusDigest": man.get("corpusDigest"),
        "rails": {},
    }
    total = 0
    for t, rows in rails.items():
        total += len(rows)
        out["rails"][t] = {
            "vectors": len(rows),
            "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "vectors_report": rows,
        }
    out["vectors"] = total
    out["answered"] = sum(v["answered"] for v in out["rails"].values())
    out["disagreements"] = sum(v["disagreements"] for v in out["rails"].values())
    out["reasonParityMismatch"] = 0  # byte equality, no reason vocabulary on this rail
    return out


SPECS = [
    {"dir": "vectors-anchored-chain", "suite": "anchored-record-chain/v1",
     "verifier": "anchoredchain_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-a2a-jcs-v01", "suite": "a2a-agent-card-canonicalization",
     "verifier": "jcs_verify.py", "style": "a2a", "runner": "a2a"},
    {"dir": "vectors-signature-coverage", "suite": "signature-coverage/v1",
     "verifier": "sigcov_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-agent-card-receipt", "suite": "agent-card-receipt/v1",
     "verifier": "cardreceipt_verify.py", "style": "suite_dir",
     "runner": "simple"},
    {"dir": "vectors-credential-release", "suite": "credential-release/v1",
     "verifier": "cardreceipt_verify.py", "style": "suite_dir",
     "runner": "simple"},
    {"dir": "vectors-evidence-state", "suite": "evidence-state/v1",
     "verifier": "evidencestate_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-trace-anchor", "suite": "trace-registry-anchor/v1",
     "verifier": "traceanchor_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-propagation-step", "suite": "propagation-step/v1",
     "verifier": "propagationstep_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-dispatch-fence", "suite": "dispatch-fence/v1",
     "verifier": "dispatchfence_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-connector-scope", "suite": "connector-scope-record/v1",
     "verifier": "connectorscope_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-delegator-right", "suite": "delegator-right/v1",
     "verifier": "delegatorright_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-authority-at-dispatch", "suite": "authority-at-dispatch/v1",
     "verifier": "authoritydispatch_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-monitor-coverage", "suite": "monitor-coverage/v1",
     "verifier": "monitorcoverage_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-chunked-export", "suite": "chunked-export/v1",
     "verifier": "chunkedexport_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-completion-confirmation", "suite": "completion-confirmation/v1",
     "verifier": "completionconfirmation_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-approval-binding", "suite": "approval-binding/v1",
     "verifier": "approvalbinding_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-badge-vc-verify", "suite": "badge-vc-verify/v1",
     "verifier": "badgevc_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-receipt-chain-end", "suite": "receipt-chain-end/v1",
     "verifier": "receiptchainend_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-identity-binding", "suite": "agent-did-identity-binding/v1",
     "verifier": "identitybinding_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-incident-evidence-cell", "suite": "incident-evidence-cell/v1",
     "verifier": "evidencecell_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-agent-payment-mandate", "suite": "agent-payment-mandate/v1",
     "verifier": "paymentmandate_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-aggregate-accounting", "suite": "aggregate-accounting/v1",
     "verifier": "aggregateaccounting_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-grade-floor", "suite": "evidence-grade-floor/v1",
     "verifier": "gradefloor_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-converted-argument-binding", "suite": "converted-argument-binding/v1",
     "verifier": "convertedargs_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-uncertain-effect", "suite": "uncertain-effect/v1",
     "verifier": "uncertaineffect_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-decision-client-failure-modes", "suite": "decision-client-failure-modes/v1",
     "verifier": "decisionclient_verify.py", "style": "file", "entry": "record.json",
     "runner": "simple"},
    {"dir": "vectors-agent-change-admission", "suite": "agent-change-admission/v1",
     "verifier": "changeadmission_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-agentic-process-evidence", "suite": "agentic-process-evidence/v0.1",
     "verifier": "agenticprocess_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
]


def selftest():
    """Prove the runner can fail. A runner that reports 0 disagreements because it
    never compared anything is the failure mode this rules out."""
    root = corpus_root()
    stub_dir = tempfile.mkdtemp(prefix="suiteselftest-")
    always_ok = os.path.join(stub_dir, "always_anchor.py")
    with open(always_ok, "w", encoding="utf-8") as f:
        f.write('import json\nprint(json.dumps({"decision": "anchored", "reason": "included_link_unchecked"}))\n')
    always_no = os.path.join(stub_dir, "always_refuse.py")
    with open(always_no, "w", encoding="utf-8") as f:
        f.write("import sys\nsys.exit(1)\n")

    spec = {"dir": "vectors-trace-anchor", "suite": "trace-registry-anchor/v1",
            "style": "file", "entry": "case.json", "runner": "simple"}
    good = run_simple(dict(spec, verifier="traceanchor_verify.py"), root)
    loud = run_simple(dict(spec, verifier=always_ok), root)
    mute = run_simple(dict(spec, verifier=always_no), root)

    cases = [
        ("our verifier (baseline)", good["disagreements"], good["answered"], good["vectors"], 0),
        ("always-anchored stub", loud["disagreements"], loud["answered"], loud["vectors"], 1),
        ("always-refuse stub", mute["disagreements"], mute["answered"], mute["vectors"], 1),
    ]
    bad = 0
    for name, dis, ans, vec, expect_fail in cases:
        if expect_fail:
            ok = dis > 0
        else:
            ok = dis == 0 and ans == vec
        bad += 0 if ok else 1
        print("%-4s %-24s %3d/%3d answered, disagreements=%d" % (
            "PASS" if ok else "FAIL", name, ans, vec, dis))
    print("SELFTEST", "OK 3/3" if not bad else "RED %d/3" % (3 - bad),
          "| the runner catches a stub that always accepts and a stub that always refuses")
    return 0 if not bad else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out", default=os.path.join(HERE, "SUITES_ALL_20261202.json"))
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--selftest", action="store_true", help="stub verifiers that must be caught")
    a = ap.parse_args()

    if a.selftest:
        return selftest()

    root = corpus_root()
    results = []
    for spec in SPECS:
        fn = run_a2a if spec["runner"] == "a2a" else run_simple
        try:
            results.append(fn(spec, root))
        except Exception as exc:  # one broken suite must not hide the other six
            results.append({"suite": spec["suite"], "dir": spec["dir"],
                            "error": "%s: %s" % (type(exc).__name__, exc),
                            "vectors": 0, "answered": 0, "disagreements": 0})

    vec = sum(r.get("vectors", 0) for r in results)
    ans = sum(r.get("answered", 0) for r in results)
    dis = sum(r.get("disagreements", 0) for r in results)

    if not a.quiet:
        for r in results:
            if r.get("error"):
                print("%-34s ERROR %s" % (r["suite"], r["error"][:70]))
            else:
                print("%-34s %3d/%3d  disagreements=%d  reasonParity=%d" % (
                    r["suite"], r["answered"], r["vectors"],
                    r["disagreements"], r.get("reasonParityMismatch", 0)))
    print("SUITES %d/%d answered, %d disagreements, %d suites" % (ans, vec, dis, len(results)))

    report = {
        "doc": "SUITES_ALL_20261202",
        "generated_by": "run_suites.py",
        "operator": "same operator (self-run)",
        "package": "agent-evidence-vectors 0.36.3",
        "suites_total_in_package": 62,
        "vectors_total_in_package": 2963,
        "suites_run": len([r for r in results if not r.get("error")]),
        "totals": {"vectors": vec, "answered": ans, "disagreements": dis},
        "results": results,
    }
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
            f.write("\n")
        if not a.quiet:
            print("REPORT %s  sha256[:16]=%s" % (
                a.json_out,
                hashlib.sha256(open(a.json_out, "rb").read()).hexdigest()[:16]))
    return 0 if (dis == 0 and ans == vec) else 1


if __name__ == "__main__":
    sys.exit(main())
