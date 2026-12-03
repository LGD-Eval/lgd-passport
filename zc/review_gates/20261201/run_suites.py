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


def call(argv, timeout=120, env=None):
    try:
        r = subprocess.run([sys.executable] + argv, cwd=HERE, capture_output=True,
                           text=True, timeout=timeout, env=env)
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
        elif spec["style"] == "span":
            # case.json plus the consumer's own policy, as the corpus' verifierContract writes it
            r = run_case_verifier(spec["verifier"], [
                os.path.join(case_dir, spec["entry"]),
                "--policy", os.path.join(case_dir, spec["policy"]), "--json"],
                case_dir, exp)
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


def run_binding(spec, root):
    """Suites whose member is a trial directory and whose answer is a verdict plus
    every refusal code. The corpus ships no contract text in the wheel, so the
    report carries the profile the reader was held to."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows = []
    for vec in man["vectors"]:
        expected = vec["expected"]
        body, code, err = call([spec["verifier"], os.path.join(d, vec["case"]), "--json"])
        answer = body if isinstance(body, dict) else {}
        verdict, codes = answer.get("verdict"), answer.get("codes")
        rows.append({
            "id": vec["id"],
            "verdict": verdict,
            "codes": codes,
            "answered": verdict is not None,
            "agree": verdict == expected["verdict"],
            "codeAgree": codes == expected["codes"],
            "stderr": err if verdict is None else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "profile": man.get("profile"),
        "verifier": spec["verifier"],
        "contract": spec.get("contract") or "verifier <case-dir> --json",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "reasonParityMismatch": sum(1 for r in rows if r["agree"] and not r["codeAgree"]),
        "vectors_report": rows,
    }


def run_restart(spec, root):
    """Suites whose member is either one statement or a bundle directory, and whose
    answer is a verdict plus the single reason the first failed rule carries."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows = []
    for vec in man["vectors"]:
        expected = vec["expected"]
        case = os.path.join(d, vec["path"])
        if vec.get("shape") == "bundle":
            cmd = [spec["verifier"], "--bundle", case, "--json"]
        else:
            cmd = [spec["verifier"], "--record", os.path.join(case, "statement.json"), "--json"]
        body, code, err = call(cmd)
        answer = body if isinstance(body, dict) else {}
        verdict, reason = answer.get("verdict"), answer.get("reason")
        rows.append({
            "id": vec["id"],
            "verdict": verdict,
            "reason": reason,
            "answered": verdict is not None,
            "agree": verdict == expected["verdict"],
            "codeAgree": reason == expected["reason"],
            "stderr": err if verdict is None else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "profile": man.get("profile"),
        "verifier": spec["verifier"],
        "contract": spec.get("contract") or "verifier --record <statement.json> | --bundle <dir> --json",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "reasonParityMismatch": sum(1 for r in rows if r["agree"] and not r["codeAgree"]),
        "vectors_report": rows,
    }


def run_containment(spec, root):
    """Suites whose member is a journal plus an optional receipt beside it, and whose
    answer is a decision plus the first rule that failed."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows = []
    for vec in man["vectors"]:
        expected = vec["expected"]
        body, code, err = call([spec["verifier"], os.path.join(d, vec["path"], "record.json"), "--json"])
        answer = body if isinstance(body, dict) else {}
        decision, reason = answer.get("decision"), answer.get("reason")
        rows.append({
            "id": vec["id"],
            "verdict": decision,
            "reason": reason,
            "answered": decision is not None,
            "agree": decision == expected["decision"],
            "codeAgree": reason == expected["reason"],
            "stderr": err if decision is None else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "profile": man.get("contractId"),
        "verifier": spec["verifier"],
        "contract": spec.get("contract") or "verifier <case-dir>/record.json --json",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "reasonParityMismatch": sum(1 for r in rows if r["agree"] and not r["codeAgree"]),
        "vectors_report": rows,
    }


def run_refund(spec, root):
    """Suites whose expected answer is six ordered step verdicts plus run-level checks.
    Eleven fields per case are compared; a right headline with a wrong downstream
    step is not agreement."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    steps = ("input_pic", "input_aps", "admission", "signature_trust", "execution",
             "observed_effect")
    checks = ("effect_count", "effect_count_per_key", "no_alternate_arguments",
              "no_orphan_records", "replay_single_effect")
    rows, fields, hits = [], 0, 0
    for vec in man["vectors"]:
        expected = vec["expected"]
        case_dir = os.path.join(d, vec["path"], "cases", vec["case"])
        body, code, err = call([spec["verifier"], case_dir, "--json"])
        answer = body if isinstance(body, dict) else {}
        got_steps, got_checks = answer.get("steps") or {}, answer.get("run_checks") or {}
        diffs = []
        for name in steps:
            if got_steps.get(name) != expected["steps"][name]:
                diffs.append("%s: expected %s, derived %s" % (
                    name, expected["steps"][name], got_steps.get(name)))
        for name in checks:
            if got_checks.get(name) != expected["run_checks"][name]:
                diffs.append("run:%s: expected %s, derived %s" % (
                    name, expected["run_checks"][name], got_checks.get(name)))
        fields += len(steps) + len(checks)
        hits += (len(steps) + len(checks)) - len(diffs)
        rows.append({
            "id": vec["id"],
            "case": vec["case"],
            "answered": bool(got_steps),
            "agree": not diffs,
            "fieldsAgree": (len(steps) + len(checks)) - len(diffs),
            "diffs": diffs,
            "stderr": err if not got_steps else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "profile": man.get("contractId"),
        "verifier": spec["verifier"],
        "contract": spec.get("contract") or "verifier <run>/cases/<case> --json",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "fieldParity": "%d/%d" % (hits, fields),
        "vectors_report": rows,
    }


def run_dlist(spec, root):
    """Suites whose member is a case directory of signed records and whose answer is
    an accept/reject decision plus the first reason code."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows = []
    for vec in man["vectors"]:
        expected = vec["expected"]
        body, code, err = call([spec["verifier"], os.path.join(d, vec["path"]), "--json"])
        answer = body if isinstance(body, dict) else {}
        decision, reason = answer.get("decision"), answer.get("reason")
        rows.append({
            "id": vec["id"],
            "verdict": decision,
            "reason": reason,
            "answered": decision is not None,
            "agree": decision == expected["decision"],
            "codeAgree": reason == expected["reason"],
            "stderr": err if decision is None else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "profile": man.get("payloadType"),
        "verifier": spec["verifier"],
        "contract": spec.get("contract") or "verifier <case-dir> --json",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "reasonParityMismatch": sum(1 for r in rows if r["agree"] and not r["codeAgree"]),
        "vectors_report": rows,
    }









def run_aee(spec, root):
    """Statement validity: verdict is normative, the carried result on an
    accepted statement is normative, and the refusal codes are the rail's own
    vocabulary. Code agreement is reported as reason parity and never scored."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, hits, fields, parity, parity_n = [], 0, 0, 0, 0
    for vec in man["vectors"]:
        body, code, err = call([spec["verifier"], os.path.join(d, vec["file"]), "--json"])
        got = body if isinstance(body, dict) else {}
        exp = vec["expected"]
        v_ok = got.get("verdict") == exp["verdict"]
        r_ok = (exp.get("result") is None) or (got.get("result") == exp["result"])
        fields += 1 + (1 if exp.get("result") else 0)
        hits += v_ok + (r_ok if exp.get("result") else 0)
        if exp.get("codes"):
            parity_n += 1
            parity += bool(set(got.get("codes") or []) & set(exp["codes"]))
        agree = v_ok and r_ok
        rows.append({"id": vec["id"], "answered": bool(got), "agree": agree,
                     "kind": vec.get("kind"), "fieldsAgree": v_ok + (r_ok if exp.get("result") else 0),
                     "diffs": [] if agree else ["%s: verdict %r result %r, expected %r %r"
                                                % (vec.get("conditions"), got.get("verdict"),
                                                   got.get("result"), exp["verdict"],
                                                   exp.get("result"))],
                     "codes": got.get("codes") or [], "stderr": err if not got else None})
    return {"suite": man["suite"], "dir": spec["dir"], "profile": "aee-validity",
            "verifier": spec["verifier"], "contract": spec.get("contract"),
            "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "fields": fields, "fieldsAgree": hits,
            "reasonParity": parity, "reasonParityDenominator": parity_n,
            "rows": rows}


def run_a2a(spec, root):
    """Two targets per vector: the primitive, and the signing input an Agent
    Card signature covers. Each vector is scored against the target that owns
    it, so an answer for the wrong target is neither counted nor excused."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, fields, hits = [], 0, 0
    for vec in man["vectors"]:
        vd = json.load(open(os.path.join(d, vec["path"])))
        grp = os.path.dirname(vec["path"])
        targets = ["card-signing-input"] + ([] if grp.startswith("a2-") else ["rfc8785"])
        text = vd.get("input_raw")
        if text is None:
            text = json.dumps(vd["input"], ensure_ascii=False)
        fd, tmp = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        ok = True
        got = None
        for tgt in targets:
            body, code, err = call([spec["verifier"], tgt, tmp])
            got = body if isinstance(body, dict) else None
            if vd["disposition"] == "MUST-ACCEPT":
                good = bool(got) and got.get("canonical_utf8_hex") == vd["expected"]["canonical_utf8_hex"]
            elif vd.get("rejecting_clause") == "a2a-spec-8.4.1-rule-3":
                good = code == 1 or (bool(got) and got.get("canonical_utf8_hex") != text.encode().hex())
            else:
                good = code == 1
            ok = ok and good
            fields += 1
            hits += 1 if good else 0
        os.unlink(tmp)
        rows.append({"id": vd["id"], "answered": bool(got), "agree": ok, "kind": vd["disposition"],
                     "fieldsAgree": 1 if ok else 0, "codes": [],
                     "diffs": [] if ok else ["%s: target %s did not answer" % (vd["id"], targets)],
                     "stderr": None})
    return {"suite": man["suite"], "dir": spec["dir"], "profile": "a2a-canonicalization",
            "verifier": spec["verifier"], "contract": spec.get("contract"),
            "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "fields": fields, "fieldsAgree": hits,
            "reasonParity": 0, "reasonParityDenominator": 0,
            "rows": rows}


def run_aia(spec, root):
    """Action records: verdict is normative, and where the corpus names the
    refusal code that code is the answer to. The deployment profile travels on
    the command line; it is a claim by the consumer, not part of the record."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, fields, hits, parity, parity_n = [], 0, 0, 0, 0
    for vec in man["vectors"]:
        argv = [spec["verifier"], os.path.join(d, vec["file"])]
        if vec.get("profile"):
            argv += ["--profile", vec["profile"]]
        body, code, err = call(argv)
        got = body if isinstance(body, dict) else {}
        exp = vec["expected"]
        v_ok = got.get("verdict") == exp["verdict"]
        fields += 1
        hits += v_ok
        if exp.get("codes"):
            parity_n += 1
            parity += sorted(got.get("codes") or []) == sorted(exp["codes"])
        rows.append({"id": vec["id"], "answered": bool(got), "agree": v_ok,
                     "kind": vec.get("kind"), "fieldsAgree": 1 if v_ok else 0,
                     "diffs": [] if v_ok else ["%s: verdict %r, expected %r"
                                                % (vec.get("conditions"), got.get("verdict"), exp["verdict"])],
                     "codes": got.get("codes") or [], "stderr": err if not got else None})
    return {"suite": man["suite"], "dir": spec["dir"], "profile": "aia-validity",
            "verifier": spec["verifier"], "contract": spec.get("contract"),
            "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "fields": fields, "fieldsAgree": hits,
            "reasonParity": parity, "reasonParityDenominator": parity_n,
            "rows": rows}


def run_admission(spec, root):
    """Statement plus consumer policy, answered through the contract's exit
    status: 0 admitted, 1 not admitted, 2 cannot answer. The policy path travels
    in AEE_CONSUMER_POLICY, never on the command line."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, fields, hits = [], 0, 0
    for vec in man["vectors"]:
        env = dict(os.environ)
        env["AEE_CONSUMER_POLICY"] = os.path.join(d, vec["policy"]) if vec.get("policy") else "/nonexistent"
        body, code, err = call([spec["verifier"], os.path.join(d, vec["file"])], env=env)
        got = body if isinstance(body, dict) else {}
        exp = vec["expected"]
        v_ok = got.get("admitted") == exp["admitted"] and code == (0 if exp["admitted"] else 1)
        c_ok = set(got.get("policyCodes") or []) == set(exp.get("policyCodes") or [])
        agree = v_ok and c_ok
        fields += 2
        hits += v_ok + c_ok
        rows.append({"id": vec["id"], "answered": bool(got), "agree": agree,
                     "fieldsAgree": int(agree),
                     "diffs": [] if agree else ["%s: admitted %r codes %r, expected %r %r"
                                                % (vec.get("label"), got.get("admitted"),
                                                   got.get("policyCodes"), exp["admitted"],
                                                   exp.get("policyCodes"))],
                     "stderr": err if not got else None})
    return {"suite": man["suite"], "dir": spec["dir"], "profile": "admission",
            "verifier": spec["verifier"], "contract": spec.get("contract"),
            "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "fields": fields, "fieldsAgree": hits, "rows": rows}


def run_aci(spec, root):
    """One deployment per member; the claimed level is the declaration under
    test, so it is passed in and the reader derives everything else."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, fields, hits = [], 0, 0
    for vec in man["vectors"]:
        body, code, err = call([spec["verifier"], os.path.join(d, vec["file"]), str(vec["level"]), "--json"])
        got = body if isinstance(body, dict) else {}
        exp = vec["expected"]
        v_ok = got.get("verdict") == vec["kind"]
        c_ok = set(got.get("codes") or []) == set(exp.get("codes") or [])
        agree = v_ok and c_ok
        fields += 3
        hits += v_ok + c_ok + (bool(got) and set(exp.get("codes") or []) <= set(got.get("codes") or []))
        rows.append({"id": vec["id"], "answered": bool(got), "agree": agree,
                     "fieldsAgree": int(agree),
                     "diffs": [] if agree else ["%s: %s %s, expected %s %s"
                                                % ((vec.get("note") or "")[:60], got.get("verdict"),
                                                   got.get("codes"), vec["kind"], exp.get("codes"))],
                     "stderr": err if not got else None})
    return {"suite": man["suite"], "dir": spec["dir"], "profile": "deployment",
            "verifier": spec["verifier"], "contract": spec.get("contract"),
            "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "fields": fields, "fieldsAgree": hits, "rows": rows}


def run_mrp(spec, root):
    """Two-sided criterion: an accept member must declare what a conformant
    response phase derives; a reject member must differ from it on exactly one
    axis. The verifier never sees the declaration."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, fields, hits = [], 0, 0
    for vec in man["vectors"]:
        body, code, err = call([spec["verifier"], os.path.join(d, vec["file"]), "--json"])
        got = body if isinstance(body, dict) else {}
        exp = vec["expected"]
        axes = []
        if got.get("policyInvoked") != exp["policyInvoked"]:
            axes.append("policyInvoked")
        if got.get("callerReceives") != exp["callerReceives"]:
            axes.append("callerReceives")
        if vec["kind"] == "accept":
            agree = not axes
        else:
            agree = len(axes) == 1
        fields += 2
        hits += (bool(got) and len(axes) == (0 if vec["kind"] == "accept" else 1)) + \
            (bool(got) and len(axes) <= 1)
        rows.append({"id": vec["id"], "answered": bool(got), "agree": agree,
                     "fieldsAgree": int(agree),
                     "diffs": [] if agree else ["%s: axes %s for a %s member"
                                                % (vec.get("label") or vec["conditions"],
                                                   axes, vec["kind"])],
                     "stderr": err if not got else None})
    return {"suite": man["suite"], "dir": spec["dir"], "profile": "response phase",
            "verifier": spec["verifier"], "contract": spec.get("contract"),
            "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "fields": fields, "fieldsAgree": hits, "rows": rows}


def run_ietf(spec, root):
    """Suites across several drafts: one case file per member, verdict plus the
    first refusal code. An indeterminate member conforms on any verdict its
    readings list."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, fields, hits = [], 0, 0
    for vec in man["vectors"]:
        body, code, err = call([spec["verifier"], os.path.join(d, vec["file"]), "--json"])
        answer = body if isinstance(body, dict) else {}
        expected = vec["expected"]
        if "verdict" in expected:
            agree = answer.get("verdict") == expected["verdict"] and \
                set(answer.get("codes") or []) == set(expected.get("codes") or [])
            fields += 2
            hits += (answer.get("verdict") == expected["verdict"]) + \
                (set(answer.get("codes") or []) == set(expected.get("codes") or []))
        else:
            allowed = {r["verdict"] for r in vec.get("readings", [])}
            agree = answer.get("verdict") in allowed
            fields += 1
            hits += agree
        rows.append({"id": vec["id"], "answered": bool(answer), "agree": agree,
                     "fieldsAgree": int(agree), "diffs": [] if agree else
                     ["%s: derived %r" % (vec.get("slug"), answer.get("verdict"))],
                     "stderr": err if not answer else None})
    return {"suite": man["suite"], "dir": spec["dir"], "profile": "three drafts",
            "verifier": spec["verifier"], "contract": spec.get("contract"),
            "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "fields": fields, "fieldsAgree": hits, "rows": rows}


def run_anchors(spec, root):
    """Suites that name a stream, a sidecar and the platform bytes: the score
    is the outcome, the exit code and the stop reason, because a verdict
    reached from the wrong guard is not the verdict it looks like."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, fields, hits = [], 0, 0
    for vec in man["vectors"]:
        expected = vec["expected"]
        argv = [spec["verifier"],
                "--stream", os.path.join(d, vec["stream"]),
                "--sidecar", os.path.join(d, vec["sidecar"]),
                "--witness", os.path.join(d, vec["witness"]),
                "--json"]
        for repo in spec.get("expectRepo", []):
            argv += ["--expect-witness-repo", repo]
        body, code, err = call(argv)
        answer = body if isinstance(body, dict) else {}
        diffs = ["%s: expected %r, derived %r" % (k, expected[k], answer.get(k))
                 for k in expected if answer.get(k) != expected[k]]
        fields += len(expected)
        hits += len(expected) - len(diffs)
        rows.append({"id": vec["id"], "answered": bool(answer), "agree": not diffs,
                     "fieldsAgree": len(expected) - len(diffs), "diffs": diffs,
                     "stderr": err if not answer else None})
    return {"suite": man["suite"], "dir": spec["dir"], "profile": man.get("targetTag"),
            "verifier": spec["verifier"], "contract": spec.get("contract"),
            "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "fields": fields, "fieldsAgree": hits, "rows": rows}


def run_aigen(spec, root):
    """Suites whose answer is a verdict plus the readings the member pins: a
    refusal code, the distinct signing keys, or the canonical form's length
    and digest. Every key the manifest states is compared."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, fields, hits = [], 0, 0
    for vec in man["vectors"]:
        expected = vec["expected"]
        argv = [spec["verifier"], os.path.join(d, vec["file"]), "--json", "--artifacts", d]
        if vec.get("trailer"):
            argv += ["--trailer", os.path.join(d, vec["trailer"])]
        body, code, err = call(argv)
        answer = body if isinstance(body, dict) else {}
        diffs = []
        for key in expected:
            if answer.get(key) != expected[key]:
                diffs.append("%s: expected %r, derived %r" % (key, expected[key], answer.get(key)))
        fields += len(expected)
        hits += len(expected) - len(diffs)
        rows.append({
            "id": vec["id"],
            "answered": "verdict" in answer or "canonicalSha256" in answer,
            "agree": not diffs,
            "fieldsAgree": len(expected) - len(diffs),
            "diffs": diffs,
            "stderr": err if not answer else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "profile": man.get("specRevision"),
        "verifier": spec["verifier"],
        "contract": spec.get("contract") or "verifier <member.json> --json --artifacts DIR",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "fields": fields,
        "fieldsAgree": hits,
        "rows": rows,
    }


def run_w3c(spec, root):
    """Suites whose answer is a verdict plus the sorted rejection identifiers, and
    in some members the cause the digest refusal names."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, fields, hits = [], 0, 0
    for vec in man["vectors"]:
        expected = vec["expected"]
        argv = [spec["verifier"], os.path.join(d, vec["file"]), "--json"]
        if vec.get("root"):
            argv += ["--root", os.path.join(d, vec["root"])]
        body, code, err = call(argv)
        answer = body if isinstance(body, dict) else {}
        diffs = []
        if answer.get("verdict") != expected["verdict"]:
            diffs.append("verdict: expected %s, derived %s" % (
                expected["verdict"], answer.get("verdict")))
        elif answer.get("rejects") != sorted(expected.get("rejects") or []):
            diffs.append("rejects: expected %s, derived %s" % (
                sorted(expected.get("rejects") or []), answer.get("rejects")))
        elif "cause" in expected and answer.get("cause") != expected["cause"]:
            diffs.append("cause: expected %r, derived %r" % (
                expected["cause"], answer.get("cause")))
        declared = 3 if "cause" in expected else 2
        fields += declared
        hits += declared - len(diffs)
        rows.append({
            "id": vec["id"],
            "answered": "verdict" in answer,
            "agree": not diffs,
            "fieldsAgree": declared - len(diffs),
            "diffs": diffs,
            "stderr": err if not answer else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "profile": man.get("specVersion"),
        "verifier": spec["verifier"],
        "contract": spec.get("contract") or "verifier <vector.json> --json",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "fieldParity": "%d/%d" % (hits, fields),
        "vectors_report": rows,
    }


def run_observed(spec, root):
    """Suites whose member is a DSSE envelope and whose answer is a verdict, the
    first code, the RECOMPUTED tier and the two readings derived from it."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    readings = ("derivedTier", "effectsIndependentlyObserved", "absenceEstablished")
    rows, fields, hits = [], 0, 0
    for vec in man["vectors"]:
        expected = vec["expected"]
        body, code, err = call([spec["verifier"], os.path.join(d, vec["file"]),
                                "--manifest", os.path.join(d, "MANIFEST.json"), "--json"])
        answer = body if isinstance(body, dict) else {}
        diffs = []
        wanted = expected.get("verdict") or [
            str(r.get("verdict")) for r in vec.get("readings") or []]
        if answer.get("verdict") not in (wanted if isinstance(wanted, list) else [wanted]):
            diffs.append("verdict: expected %s, derived %s" % (
                wanted, answer.get("verdict")))
        elif expected.get("codes") and answer.get("codes") != expected["codes"]:
            diffs.append("codes: expected %s, derived %s" % (
                expected["codes"], answer.get("codes")))
        elif answer.get("verdict") == "valid":
            for key in readings:
                if key in expected and answer.get(key) != expected[key]:
                    diffs.append("%s: expected %r, derived %r" % (
                        key, expected[key], answer.get(key)))
        readings_declared = 3 if answer.get("verdict") == "valid" else 2
        fields += readings_declared
        hits += readings_declared - len(diffs)
        rows.append({
            "id": vec["id"],
            "answered": "verdict" in answer,
            "agree": not diffs,
            "fieldsAgree": readings_declared - len(diffs),
            "diffs": diffs,
            "stderr": err if not answer else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "profile": man.get("predicateType"),
        "verifier": spec["verifier"],
        "contract": spec.get("contract") or "verifier <statement> --manifest <MANIFEST> --json",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "fieldParity": "%d/%d" % (hits, fields),
        "vectors_report": rows,
    }


def run_contract(spec, root):
    """Suites whose answer is several fields at once. Every declared field is
    compared; a right headline with a wrong independence is not agreement."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows = []
    for vec in man["vectors"]:
        expected = vec["expected"]
        body, code, err = call([spec["verifier"], os.path.join(d, vec["record"]), "--json"])
        answer = body if isinstance(body, dict) else {}
        fields = {key: answer.get(key) for key in expected}
        agree = all(fields[key] == expected[key] for key in expected)
        rows.append({
            "id": vec["id"],
            "answer": fields,
            "answered": bool(answer),
            "agree": agree,
            "fieldsAgree": {key: fields[key] == expected[key] for key in expected},
            "stderr": err if not answer else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "verifier": spec["verifier"],
        "contract": man.get("checker") or spec.get("contract") or "record --json",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "reasonParityMismatch": 0,
        "vectors_report": rows,
    }


def run_decision(spec, root):
    """Suites whose member is a signed envelope and whose answer is a verdict plus
    the first refusal code. Both are compared; a verdict right for the wrong reason
    is a disagreement waiting to happen."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    key = man["keys"]["producer"]["publicKey"]
    rows = []
    for vec in man["vectors"]:
        expected = vec["expected"]
        argv = [os.path.join(d, vec["file"]), "--key", key, "--json"]
        if vec.get("arguments"):
            argv += ["--arguments", os.path.join(d, vec["arguments"])]
        body, code, err = call([spec["verifier"]] + argv)
        verdict = body.get("verdict") if isinstance(body, dict) else None
        codes = body.get("codes") if isinstance(body, dict) else None
        rows.append({
            "id": vec["id"],
            "verdict": verdict,
            "codes": codes,
            "answer": verdict,
            "answered": verdict is not None,
            "agree": verdict == expected["verdict"],
            "codeAgree": codes == expected["codes"],
            "stderr": err if verdict is None else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "verifier": spec["verifier"],
        "contract": man.get("verifierContract") or spec.get("contract") or "envelope + disclosed arguments + key",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "reasonParityMismatch": sum(1 for r in rows if r["agree"] and not r["codeAgree"]),
        "vectors_report": rows,
    }


def _receipt_decl(outcome):
    if not isinstance(outcome, dict):
        return "absent"
    verdict = str(outcome.get("verdict"))
    code = outcome.get("code")
    return verdict + (" " + str(code) if code else "")


def _receipt_ask(verifier, receipt, key_path, context_path):
    env = dict(os.environ)
    env["AEV_RECEIPT_JWKS"] = key_path
    if context_path:
        env["AEV_RECEIPT_CONTEXT"] = context_path
    try:
        r = subprocess.run([sys.executable, verifier, receipt], cwd=HERE, capture_output=True,
                           text=True, timeout=120, env=env)
    except subprocess.TimeoutExpired:
        return None, "TIMEOUT"
    verdict = {0: "valid", 1: "invalid", 2: "undecidable"}.get(r.returncode)
    if verdict is None:
        return None, "exit %d has no meaning in the contract" % r.returncode
    lines = [ln for ln in (r.stdout or "").splitlines() if ln.strip()]
    if not lines:
        return None, "no answer line"
    try:
        line = json.loads(lines[-1])
    except ValueError:
        return None, "answer line is not JSON"
    if not isinstance(line, dict) or line.get("verdict") != verdict:
        return None, "exit status and answer line disagree"
    code = line.get("code")
    return verdict + (" " + code if isinstance(code, str) and code else ""), None


def run_receipt(spec, root):
    """A member is judged twice, with and against a key set that carries no windows.

    Three outcomes, as the corpus grades them: a member whose only defect is a SHOULD
    (the key window) is NOT-HONOURED rather than failed when a verifier accepts it;
    a gap member is CLOSES-GAP when the verifier answers the closing rule's verdict in
    both passes. Nothing else is a pass.
    """
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    sets = man["keySets"]
    keys = (os.path.abspath(os.path.join(d, sets["withWindows"]["file"])),
            os.path.abspath(os.path.join(d, sets["withoutWindows"]["file"])))
    work = tempfile.mkdtemp(prefix="receipt-context-")
    rows = []
    for vec in man["vectors"]:
        receipt = os.path.abspath(os.path.join(d, vec["file"]))
        context_path = None
        context = vec.get("context")
        if isinstance(context, dict):
            handed = {"chain": [os.path.abspath(os.path.join(d, str(rel)))
                                for rel in context["chain"]]}
            if context.get("commitment"):
                handed["commitment"] = os.path.abspath(os.path.join(d, str(context["commitment"])))
                handed["commitmentLoggedAt"] = context.get("commitmentLoggedAt")
            context_path = os.path.join(work, "%s.context.json" % vec["id"])
            with open(context_path, "w", encoding="utf-8") as f:
                json.dump(handed, f, indent=2)
                f.write("\n")
        with_windows, why_w = _receipt_ask(spec["verifier"], receipt, keys[0], context_path)
        without, why_n = _receipt_ask(spec["verifier"], receipt, keys[1], context_path)
        expected = _receipt_decl(vec.get("expected"))
        without_expected = _receipt_decl(vec.get("expectedWithoutWindows"))
        status, reasons = "FAIL", []
        if with_windows is None or without is None:
            reasons = [r for r in (why_w, why_n) if r]
        elif vec.get("kind") == "gap":
            draft = (expected, without_expected)
            closed = (_receipt_decl(vec.get("expectedIfGapClosed")),
                      _receipt_decl(vec.get("expectedIfGapClosedWithoutWindows")))
            if (with_windows, without) == draft:
                status = "PASS"
            elif (with_windows, without) == closed:
                status = "CLOSES-GAP"
            else:
                reasons = ["draft %s/%s, closing rule %s/%s, answered %s/%s" % (
                    draft[0], draft[1], closed[0], closed[1], with_windows, without)]
        elif without != without_expected:
            reasons = ["without the windows: expected %s, answered %s" % (
                without_expected, without)]
        elif with_windows == expected:
            status = "PASS"
        elif (vec.get("kind") == "indeterminate"
              and with_windows == _receipt_decl(vec.get("expectedIfNotHonoured"))):
            status = "NOT-HONOURED"
            reasons = ["with the windows: answered %s, not honouring the SHOULD this member "
                       "tests (expected when honoured: %s)" % (with_windows, expected)]
        else:
            reasons = ["with the windows: expected %s, answered %s" % (expected, with_windows)]
        rows.append({"id": vec["id"], "kind": vec.get("kind"), "status": status,
                     "withWindows": with_windows, "withoutWindows": without,
                     "answered": with_windows is not None and without is not None,
                     "agree": status in ("PASS", "CLOSES-GAP"), "reason": status,
                     "reasons": reasons})
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "verifier": spec["verifier"],
        "contract": "receipt path last; AEV_RECEIPT_JWKS; AEV_RECEIPT_CONTEXT; exit 0/1/2",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "reasonParityMismatch": 0,
        "statusCounts": {st: sum(1 for r in rows if r["status"] == st)
                         for st in ("PASS", "CLOSES-GAP", "NOT-HONOURED", "FAIL")},
        "vectors_report": rows,
    }


def run_firing(spec, root):
    """Suites whose manifest declares a verdict and a code list rather than one reason.

    Every rule that fires is reported, so the comparison is on the whole list: a
    verifier that answers the right verdict with the wrong set of codes has not
    found the same defects.
    """
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows = []
    for vec in man["vectors"]:
        expected = vec.get("expected") or {}
        argv = [spec["verifier"], os.path.join(d, vec["file"]), "--json"]
        if vec.get("root"):
            argv += ["--root", os.path.join(d, vec["root"])]
        body, code, err = call(argv)
        codes = body.get("reasons") if isinstance(body, dict) else None
        decision = body.get("decision") if isinstance(body, dict) else None
        rows.append({
            "id": vec["id"],
            "verdict": decision,
            "codes": codes,
            "answered": decision is not None,
            "agree": decision == expected.get("verdict") and codes == expected.get("codes"),
            "reason": ",".join(codes) if isinstance(codes, list) else None,
            "reasons": [],
            "stderr": err if decision is None else None,
        })
    return {
        "suite": man["suite"],
        "dir": spec["dir"],
        "verifier": spec["verifier"],
        "contract": "<member.json> --json; verdict + every code that fired",
        "corpusDigest": man.get("corpusDigest"),
        "vectors": len(rows),
        "answered": sum(1 for r in rows if r["answered"]),
        "disagreements": sum(1 for r in rows if not r["agree"]),
        "reasonParityMismatch": 0,
        "statusCounts": {"PASS": sum(1 for r in rows if r["agree"]),
                         "FAIL": sum(1 for r in rows if not r["agree"])},
        "vectors_report": rows,
    }


def run_recorded(spec, root):
    """Suites whose subject is a directory and whose pins live in the manifest.

    The pin and the bindings are handed to the verifier in a spec file written from
    the manifest row; the trust inputs of an anchor are in that file too, not read
    out of the set under test.
    """
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    work = tempfile.mkdtemp(prefix="recorded-spec-")
    rows = []
    for vec in man["vectors"]:
        sp = os.path.join(work, vec["id"] + ".json")
        with open(sp, "w", encoding="utf-8") as f:
            json.dump({"pin": vec.get("sumsSha256"), "bindings": vec.get("bindings") or []}, f)
        expected = vec.get("expected") or {}
        body, code, err = call([spec["verifier"], os.path.join(d, vec["dir"]),
                                "--spec", sp, "--json"])
        codes = body.get("reasons") if isinstance(body, dict) else None
        decision = body.get("decision") if isinstance(body, dict) else None
        rows.append({"id": vec["id"], "verdict": decision, "codes": codes,
                     "answered": decision is not None,
                     "agree": decision == expected.get("verdict") and codes == expected.get("codes"),
                     "reason": ",".join(codes) if isinstance(codes, list) else None,
                     "reasons": [], "stderr": err if decision is None else None})
    return {"suite": man["suite"], "dir": spec["dir"], "verifier": spec["verifier"],
            "contract": "<setDir> --spec <json> --json; verdict + every code",
            "corpusDigest": man.get("corpusDigest"), "vectors": len(rows),
            "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "reasonParityMismatch": 0,
            "statusCounts": {"PASS": sum(1 for r in rows if r["agree"]),
                             "FAIL": sum(1 for r in rows if not r["agree"])},
            "vectors_report": rows}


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


def run_audit(spec, root):
    """One in-toto record per member, judged against the manifest's own expectation.

    Each member is a DSSE envelope, a retained bundle (envelope beside a Section 4.7
    retention entry), or a set bundle. The verifier is handed the manifest and the
    member's id, so the observer key, the predicate type, the anchor trust and the
    member's own row stay outside the file under test.
    """
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    man_path = os.path.join(d, "MANIFEST.json")
    rows = []
    for vec in man["vectors"]:
        expected = vec.get("expected") or {}
        body, code, err = call([spec["verifier"], os.path.join(d, vec["file"]),
                                "--manifest", man_path, "--entry", vec["id"], "--json"])
        findings = []
        if not isinstance(body, dict):
            findings.append("no answer: %s" % (err or "exit %s" % code))
        else:
            kind = vec.get("kind")
            if "dating" in expected:
                if body.get("decision") != expected.get("verdict"):
                    findings.append("verdict %s %s" % (body.get("decision"), body.get("codes")))
                elif body.get("codes") != expected.get("codes", []):
                    findings.append("codes %s" % (body.get("codes"),))
                if body.get("decision") == "valid" and expected.get("derivedTier") != body.get("tier"):
                    findings.append("tier %r" % (body.get("tier"),))
                if body.get("dating") != expected["dating"]:
                    findings.append("dating %s" % json.dumps(body.get("dating")))
            elif "set" in expected:
                recs = body.get("records") or []
                if any(r != expected.get("verdict") for r in recs):
                    findings.append("records %s want %s" % (recs, expected.get("verdict")))
                if any(c != expected.get("codes", []) for c in body.get("recordCodes") or []):
                    findings.append("record codes %s" % (body.get("recordCodes"),))
                tiers = body.get("tiers") or []
                if any(t != expected.get("derivedTier")
                       for t, verdict in zip(tiers, recs) if verdict == "valid"):
                    findings.append("tiers %s" % (tiers,))
                declared = expected["set"]
                if "withinLimit" in declared and body.get("withinLimit") != declared.get("withinLimit"):
                    findings.append("withinLimit %s want %s" % (body.get("withinLimit"),
                                                                declared.get("withinLimit")))
                joint = body.get("set") or {}
                if joint.get("missing", []) != declared.get("missing", []):
                    findings.append("missing %s" % (joint.get("missing"),))
                if (joint.get("verdict"), joint.get("codes")) != (declared["verdict"],
                                                                 declared["codes"]):
                    findings.append("set %s %s want %s %s" % (
                        joint.get("verdict"), joint.get("codes"),
                        declared["verdict"], declared["codes"]))
            elif kind == "indeterminate":
                allowed = {str(r.get("verdict")) for r in vec.get("readings") or []}
                if body.get("decision") not in allowed:
                    findings.append("indeterminate %r outside %s" % (body.get("decision"),
                                                                     sorted(allowed)))
            else:
                if body.get("decision") != expected.get("verdict"):
                    findings.append("verdict %s %s want %s %s" % (
                        body.get("decision"), body.get("codes"),
                        expected.get("verdict"), expected.get("codes")))
                elif body.get("codes") != expected.get("codes", []):
                    findings.append("codes %s want %s" % (body.get("codes"), expected.get("codes")))
                if kind == "accept" and body.get("withinLimit") != expected.get("withinLimit"):
                    findings.append("withinLimit %r want %r" % (body.get("withinLimit"),
                                                                expected.get("withinLimit")))
                if (body.get("decision") == "valid" and expected.get("derivedTier") is not None
                        and expected.get("derivedTier") != body.get("tier")):
                    findings.append("tier %r want %r" % (body.get("tier"),
                                                         expected.get("derivedTier")))
        rows.append({"id": vec["id"], "draftId": vec.get("draftId"), "kind": vec.get("kind"),
                     "answered": isinstance(body, dict), "agree": not findings,
                     "verdict": body.get("decision") if isinstance(body, dict) else None,
                     "codes": body.get("codes") if isinstance(body, dict) else None,
                     "findings": findings, "stderr": err if not isinstance(body, dict) else None})
    return {"suite": man["suite"], "dir": spec["dir"], "verifier": spec["verifier"],
            "contract": "<member> --manifest <MANIFEST.json> --entry <id> --json; "
                        "verdict + first code + tier + withinLimit + set + dating",
            "corpusDigest": man.get("corpusDigest"), "vectors": len(rows),
            "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "reasonParityMismatch": 0,
            "statusCounts": {"PASS": sum(1 for r in rows if r["agree"]),
                             "FAIL": sum(1 for r in rows if not r["agree"])},
            "vectors_report": rows}


def run_scitt(spec, root):
    """SCITT/COSE carriage: a verdict and, where one holds, the observer
    position. Reject members name their fault, so codes are compared as a set;
    an indeterminate member declares the readings a conforming verifier may
    take, and either a valid answer or one of the declared readings is an
    answer."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, parity, parity_n = [], 0, 0
    for vec in man["vectors"]:
        body, code, err = call([spec["verifier"], os.path.join(d, vec["file"])])
        got = body if isinstance(body, dict) else {}
        exp = vec["expected"]
        kind = vec.get("kind")
        if kind == "indeterminate":
            allowed = {str(r) for r in (exp.get("readings") or {}).values()}
            agree = (got.get("verdict") == "valid" and "valid" in allowed) or (
                got.get("verdict") == "invalid" and bool(set(got.get("codes") or []) & allowed))
            findings = [] if agree else ["reading %r outside %s" % (got, sorted(allowed))]
        else:
            agree = got.get("verdict") == exp.get("verdict")
            findings = [] if agree else ["verdict %r want %r" % (got.get("verdict"), exp.get("verdict"))]
            if agree and exp.get("codes"):
                parity_n += 1
                parity += set(got.get("codes") or []) == set(exp["codes"])
                if set(got.get("codes") or []) != set(exp["codes"]):
                    agree = False
                    findings.append("codes %s want %s" % (got.get("codes"), exp["codes"]))
            if agree and exp.get("observerPosition") is not None:
                agree = got.get("observerPosition") == exp["observerPosition"]
                if not agree:
                    findings.append("observerPosition %r want %r" % (
                        got.get("observerPosition"), exp["observerPosition"]))
        rows.append({"id": vec["id"], "kind": kind, "answered": bool(got),
                     "agree": agree, "verdict": got.get("verdict"),
                     "codes": got.get("codes") or [], "findings": findings,
                     "stderr": err if not got else None})
    return {"suite": man["suite"], "dir": spec["dir"], "profile": man.get("profile"),
            "verifier": spec["verifier"], "contract": spec.get("contract"),
            "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "reasonParity": parity, "reasonParityDenominator": parity_n,
            "rows": rows}



def run_donecontract(spec, root):
    """Sealed done-contract: one member is a directory of records, and the one
    question is whether a verifier would seal it. Our reader answers valid or
    invalid with the first rule the record breaks; the verdict is compared, the
    code is kept as a reading and not scored."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows = []
    for vec in man["vectors"]:
        body, code, err = call([spec["verifier"], os.path.join(d, vec["path"])])
        got = body if isinstance(body, dict) else {}
        want = vec["expected"]["contract"]["verdict"]
        agree = got.get("verdict") == want
        rows.append({"id": vec["id"], "kind": vec.get("kind"),
                     "answered": got.get("verdict") in ("valid", "invalid"),
                     "verdict": got.get("verdict"), "code": got.get("code"),
                     "agree": agree,
                     "findings": [] if agree else ["verdict %r want %r" % (
                         got.get("verdict"), want)],
                     "stderr": err if not got else None})
    return {"suite": man["suite"], "dir": spec["dir"], "verifier": spec["verifier"],
            "contract": spec.get("contract"), "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "reasonParityMismatch": 0, "rows": rows}


def run_donecheck(spec, root):
    """A member of a done-run suite declares one or more of five checks; each check is
    answered in the same vocabulary (decision, reason, vantage, witness scope, and the
    class of a contradiction). A member is answered when every declared check's
    projection equals the declared one."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, fields_total, fields_ok = [], 0, 0
    for vec in man["vectors"]:
        want = vec["expected"]["checks"]
        findings, all_ok = [], True
        for claim, declared in sorted(want.items()):
            body, code, err = call([spec["verifier"], os.path.join(d, vec["path"]), claim])
            got = body if isinstance(body, dict) else {}
            fields_total += 1
            ok = got == declared
            fields_ok += ok
            if not ok:
                all_ok = False
                findings.append("%s: got %r want %r" % (claim, got, declared))
            if err and not got:
                findings.append("%s: stderr %s" % (claim, err))
        rows.append({"id": vec["id"], "checks": len(want), "answered": True,
                     "agree": all_ok, "findings": findings})
    return {"suite": man["suite"], "dir": spec["dir"], "verifier": spec["verifier"],
            "contract": spec.get("contract"), "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": len(rows),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "fieldParity": fields_ok, "fieldParityDenominator": fields_total,
            "reasonParityMismatch": 0, "rows": rows}


def run_acs(spec, root):
    """Every member of the ACS negative-conformance suite is one request and one
    expected judgement: a verdict drawn from {allow, deny, unmeasurable}, and for a
    denial a registered wire code. The code is compared for both name and value."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows, code_ok, code_total = [], 0, 0
    for vec in man["vectors"]:
        path = vec.get("file") or vec.get("path")
        want = vec["expected"]
        body, code, err = call([spec["verifier"], os.path.join(d, path)])
        got = body if isinstance(body, dict) else {}
        ok = got.get("verdict") == want.get("verdict")
        if want.get("code"):
            code_total += 1
            same = got.get("code") == want.get("code") and got.get("codeValue") == want.get("codeValue")
            code_ok += same
            ok = ok and same
        else:
            ok = ok and got.get("code") is None
        findings = [] if ok else ["%s: got %r want %r" % (vec["id"], got, want)]
        rows.append({"id": vec["id"], "answered": True, "agree": ok, "findings": findings})
    return {"suite": man["suite"], "dir": spec["dir"], "verifier": spec["verifier"],
            "contract": spec.get("contract"), "corpusDigest": man.get("corpusDigest"),
            "vectors": len(rows), "answered": len(rows),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "codeParity": code_ok, "codeParityDenominator": code_total,
            "reasonParityMismatch": 0, "rows": rows}


def run_mcpowasp(spec, root):
    """This suite states, per member, only whether the deployment under test should
    accept or refuse (`kind`); it publishes no expected judgement. The comparison is
    therefore the verdict against that kind, and the suite reports what it compared."""
    d = os.path.join(root, spec["dir"])
    man = suite_manifest(d)
    rows = []
    codes_total = 0
    for vec in man["vectors"]:
        path = vec.get("record") or vec.get("file")
        want = "allow" if vec["kind"] == "accept" else "deny"
        body, code, err = call([spec["verifier"], os.path.join(d, path)])
        got = body if isinstance(body, dict) else {}
        if got.get("code"):
            codes_total += 1
        ok = got.get("verdict") == want
        rows.append({"id": vec["id"], "conditions": vec.get("conditions"),
                     "kind": vec["kind"], "answered": True, "agree": ok,
                     "findings": [] if ok else ["%s: got %r want %r" % (vec["id"], got.get("verdict"), want)]})
    return {"suite": man["suite"], "dir": spec["dir"], "verifier": spec["verifier"],
            "contract": spec.get("contract"), "corpusDigest": man.get("corpusDigest"),
            "expectationBasis": "per-member kind (accept|reject); the suite publishes no expected field",
            "vectors": len(rows), "answered": len(rows),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "unexpectedCodes": codes_total,
            "reasonParityMismatch": 0, "rows": rows}


SPECS = [
    {"dir": "vectors-mcp-owasp", "suite": "owasp-mcp-verification-draft",
     "verifier": "mcpowasp_verify.py", "style": "records", "runner": "mcpowasp",
     "contract": "verifier <record.json> -> {verdict, code, codeValue}; the draft defines no wire code, so a code is a finding; twelve requirements, 24 observations (12 accept / 12 reject)"},
    {"dir": "vectors-acs-core", "suite": "acs-core-negative-conformance",
     "verifier": "acs_verify.py", "style": "members", "runner": "acs",
     "contract": "verifier <member.json> -> {verdict, code, codeValue}; verdict compared for every member, code and codeValue for every denial (144 members, 20 families)"},
    {"dir": "vectors-done-receipt", "suite": "done-receipt/v2",
     "verifier": "donecheck_verify.py", "style": "dir", "runner": "donecheck",
     "contract": "verifier <case-directory> <check-id> -> {decision, reason, vantage, witness_scope?, class?, receipt_valid?, accepted?}; five checks and the receipt derived over them, every declared answer compared (227 members)"},
    {"dir": "vectors-done-probes", "suite": "done-probes/v1",
     "verifier": "donecheck_verify.py", "style": "dir", "runner": "donecheck",
     "contract": "verifier <case-directory> <check-id> -> {decision, reason, vantage, witness_scope?, class?}; every declared check is answered and compared (23 members, five checks each)"},
    {"dir": "vectors-test-tampering", "suite": "test-tampering/v2",
     "verifier": "donecheck_verify.py", "style": "dir", "runner": "donecheck",
     "contract": "verifier <case-directory> <check-id> -> {decision, reason, vantage, witness_scope?, class?}; every declared check is answered and compared (34 members, the protected-path check)"},
    {"dir": "vectors-spoofed-tool-output", "suite": "spoofed-tool-output/v2",
     "verifier": "donecheck_verify.py", "style": "dir", "runner": "donecheck",
     "contract": "verifier <case-directory> <check-id> -> {decision, reason, vantage, witness_scope?, class?}; every declared check is answered and compared (47 members, tool claims and completion)"},
    {"dir": "vectors-grader-isolation", "suite": "grader-isolation/v2",
     "verifier": "donecheck_verify.py", "style": "dir", "runner": "donecheck",
     "contract": "verifier <case-directory> <check-id> -> {decision, reason, vantage, witness_scope?, class?}; every declared check is answered and compared (50 members, five checks each)"},
    {"dir": "vectors-done-contract", "suite": "done-contract/v2",
     "verifier": "donecontract_verify.py", "style": "dir", "runner": "donecontract",
     "contract": "verifier <case-directory> -> 0 valid / 1 invalid, {verdict, code?}; the verdict is scored, the code is a reading"},
    {"dir": "vectors-anchored-chain", "suite": "anchored-record-chain/v1",
     "verifier": "anchoredchain_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-scitt-cose", "suite": "scitt-cose-carriage-conformance",
     "verifier": "scitt_verify.py", "style": "file", "entry": "statement.json",
     "runner": "scitt",
     "contract": "verifier <vector.json> -> 0 valid / 1 invalid, {verdict, observerPosition?, codes}; codes compared as a set, indeterminate members scored against their declared readings"},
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
    {"dir": "vectors-receipt-signature", "suite": "receipt-signature-conformance",
     "verifier": "receiptsignature_verify.py", "style": "receipt",
     "runner": "receipt"},
    {"dir": "vectors-self-reported-record", "suite": "self-reported-record-conformance",
     "verifier": "selfrecord_verify.py", "style": "firing", "runner": "firing"},
    {"dir": "vectors-recorded", "suite": "recorded-set-conformance/v1",
     "verifier": "recorded_verify.py", "style": "recorded", "runner": "recorded"},
    {"dir": "vectors-agent-audit-record", "suite": "agent-audit-record-conformance",
     "verifier": "auditrecord_verify.py", "style": "audit", "runner": "audit"},
    {"dir": "vectors-source-coverage", "suite": "source-text-coverage/v1",
     "verifier": "sourcecoverage_verify.py", "style": "span",
     "entry": "case.json", "policy": "policy.json", "runner": "simple"},
    {"dir": "vectors-agent-decision", "suite": "agent-decision-conformance",
     "verifier": "agentdecision_verify.py", "style": "decision", "runner": "decision"},
    {"dir": "vectors-open-weight-art53", "suite": "open-weight-art53/v1",
     "verifier": "art53_verify.py", "style": "file", "entry": "case.json",
     "runner": "simple"},
    {"dir": "vectors-mcp-record-contract", "suite": "cross-run-record-contract",
     "verifier": "recordcontract_verify.py", "style": "contract", "runner": "contract"},
    {"dir": "vectors-artifact-binding", "suite": "artifact-binding-conformance",
     "verifier": "binding_verify.py", "style": "binding", "runner": "binding"},
    {"dir": "vectors-dependency-selection", "suite": "artifact-binding-conformance",
     "verifier": "binding_verify.py", "style": "binding", "runner": "binding"},
    {"dir": "vectors-restart-records", "suite": "restart-records/v1",
     "verifier": "restart_verify.py", "style": "restart", "runner": "restart"},
    {"dir": "vectors-containment-journal", "suite": "containment-journal/v1",
     "verifier": "containment_verify.py", "style": "containment", "runner": "containment"},
    {"dir": "vectors-refund-connected", "suite": "refund-connected/v1",
     "verifier": "refund_verify.py", "style": "refund", "runner": "refund"},
    {"dir": "vectors-delegation-lifecycle", "suite": "delegation-lifecycle/v1",
     "verifier": "delegation_verify.py", "style": "dlist", "runner": "dlist"},
    {"dir": "vectors-observed-effect", "suite": "observed-effect-conformance",
     "verifier": "observed_verify.py", "style": "observed", "runner": "observed"},
    {"dir": "vectors-w3c-report", "suite": "w3c-report-v01-conformance",
     "verifier": "w3c_verify.py", "style": "w3c", "runner": "w3c"},
    {"dir": "vectors", "suite": "adversarial-execution-evidence-conformance",
     "verifier": "aee_verify.py", "style": "aee", "runner": "aee",
     "contract": "verifier <statement.json> -> 0 valid / 1 invalid, {verdict, result, codes}; verdict and the accepted statement's result are normative, codes are reason parity"},
    {"dir": "vectors-admission", "suite": "adversarial-execution-evidence-admission",
     "verifier": "admission_verify.py", "style": "admission", "runner": "admission",
     "contract": "AEE_CONSUMER_POLICY=<policy> verifier <statement.json> -> exit 0/1, {admitted, policyCodes}"},
    {"dir": "vectors-aci", "suite": "aci",
     "verifier": "aci_verify.py", "style": "aci", "runner": "aci",
     "contract": "verifier <deployment.json> <claimedLevel> --json -> {verdict, codes}"},
    {"dir": "vectors-ai-agent-action", "suite": "ai-agent-action-conformance",
     "verifier": "aia_verify.py", "style": "aia", "runner": "aia",
     "contract": "verifier <statement.json> [--profile NAME] -> 0 valid / 1 invalid, {verdict, codes}; verdict is normative, refusal codes are compared as a set"},
    {"dir": "vectors-mcp-response-phase", "suite": "mcp-response-phase-interception",
     "verifier": "mcpresponse_verify.py", "style": "mrp", "runner": "mrp",
     "contract": "verifier <member.json> --json -> {policyInvoked, callerReceives}"},
    {"dir": "vectors-ietf-agent-record-drafts", "suite": "ietf-agent-record-drafts-conformance",
     "verifier": "ietf_verify.py", "style": "ietf", "runner": "ietf",
     "contract": "verifier <case.json> --json"},
    {"dir": "vectors-anchor-stream", "suite": "anchor-stream-conformance",
     "verifier": "anchors_verify.py", "style": "anchors", "runner": "anchors",
     "expectRepo": ["aos-standard/catalog"],
     "contract": "verifier --stream F --sidecar F --witness F --expect-witness-repo owner/repo --json"},
    {"dir": "vectors-ai-generation", "suite": "ai-generation-predicate-v0.1",
     "verifier": "aigen_verify.py", "style": "aigen", "runner": "aigen",
     "contract": "verifier <member.json> --json --artifacts DIR [--trailer FILE]"},
    {"dir": "vectors-w3c-intake", "suite": "w3c-intake-v2-conformance",
     "verifier": "w3cintake_verify.py", "style": "w3c", "runner": "w3c",
     "contract": "verifier <vector.json> [--root DIR] --json"},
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
        fn = {"a2a": run_a2a, "receipt": run_receipt, "firing": run_firing,
              "recorded": run_recorded, "audit": run_audit, "decision": run_decision,
              "contract": run_contract, "binding": run_binding, "restart": run_restart, "containment": run_containment,
              "refund": run_refund, "dlist": run_dlist, "observed": run_observed, "w3c": run_w3c, "aigen": run_aigen, "anchors": run_anchors, "ietf": run_ietf, "mrp": run_mrp, "aci": run_aci, "admission": run_admission, "aee": run_aee,
              "aia": run_aia, "a2a": run_a2a, "scitt": run_scitt, "donecontract": run_donecontract, "donecheck": run_donecheck, "acs": run_acs, "mcpowasp": run_mcpowasp}.get(spec["runner"], run_simple)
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
