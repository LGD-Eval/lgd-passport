"""Third pass: hand each vector exactly the file its MANIFEST names.

Two defects were fixed here, both in the driver and not in any reader:

1. entry selection — read the ``verifierContract`` for the entry filename instead of
   assuming ``record.json``;
2. vector shape — when ``vectors[i].path`` is a *file* (``.../record.json``) pass that
   file as the verifier argument, instead of treating it as a directory and joining an
   entry name onto it.

Suites whose contract needs a suite-level or policy invocation are still not guessed
at; they are listed as skipped with the reason.
"""
import importlib.metadata
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("rs", os.path.join(HERE, "run_suites.py"))
rs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rs)

ROOT = rs.corpus_root()

EXTRA = {
    "vectors-acs-decision-record": "acsdr_verify.py",
    "vectors-actor-marker-survival": "actormarker_verify.py",
    "vectors-agent-identity-statement": "agentid_verify.py",
    "vectors-agent-registration-classification": "regclass_verify.py",
    "vectors-agent-request-proof": "reqproof_verify.py",
    "vectors-assertion-grade": "assertion_verify.py",
    "vectors-ave-id-resolution": "aveidres_verify.py",
    "vectors-budget-lineage": "budgetlineage_verify.py",
    "vectors-capability-requirement": "capabilityrequirement_verify.py",
    "vectors-cbor-receipt-chain": "cborchain_verify.py",
    "vectors-credential-reachability": "credreach_verify.py",
    "vectors-decision-record": "decisionrecord_verify.py",
    "vectors-delegation-chain": "delegationchain_verify.py",
    "vectors-dns-aid-rrset-v01": "dnsaid_rrset_verify.py",
    "vectors-dns-aid-sig-v01": "dnsaid_rrset_verify.py",
    "vectors-empty-interval-statement": "eis_verify.py",
    "vectors-execution-billing-finality": "billing_verify.py",
    "vectors-htx-cases": "htxcases_verify.py",
    "vectors-key-directory-observation": "kdobs_verify.py",
    "vectors-key-revocation-list": "keyrevocation_verify.py",
    "vectors-lifecycle-binding": "lifecyclebinding_verify.py",
    "vectors-mcp-authz": "mcpaz_verify.py",
    "vectors-oasf-record": "oasf_verify.py",
    "vectors-ocsf-decision": "ocsfverify.py",
    "vectors-physical-completion": "physical_verify.py",
    "vectors-principal-action": "principal_verify.py",
    "vectors-principal-binding": "principalbinding_verify.py",
    "vectors-print-witness": "printwitness_verify.py",
    "vectors-refusal-reason-priority": "refusal_verify.py",
    "vectors-responsibility-escalation": "responsibilityescalation_verify.py",
    "vectors-rsa-digestinfo": "rsa_digestinfo_verify.py",
    "vectors-status-receipt-binding": "statusreceipt_verify.py",
    "vectors-telemetry-evidence": "telemetry_verify.py",
    "vectors-x402-evidence-join": "x402join_verify.py",
    "vectors-x402-payment-binding": "x402bind_verify.py",
}

RUNNERS = {"a2a": rs.run_a2a, "receipt": rs.run_receipt, "firing": rs.run_firing,
           "recorded": rs.run_recorded, "audit": rs.run_audit, "decision": rs.run_decision,
           "contract": rs.run_contract, "binding": rs.run_binding, "restart": rs.run_restart,
           "containment": rs.run_containment, "refund": rs.run_refund, "dlist": rs.run_dlist,
           "observed": rs.run_observed, "w3c": rs.run_w3c, "aigen": rs.run_aigen,
           "anchors": rs.run_anchors, "ietf": rs.run_ietf, "mrp": rs.run_mrp,
           "aci": rs.run_aci, "admission": rs.run_admission, "aee": rs.run_aee,
           "aia": rs.run_aia, "scitt": rs.run_scitt, "donecontract": rs.run_donecontract,
           "donecheck": rs.run_donecheck, "acs": rs.run_acs, "mcpowasp": rs.run_mcpowasp}

ENTRY_RE = re.compile(r"verifier\s+(?:<[^>]+>\s+)?([A-Za-z0-9_.\-]+\.json)")


def run_manifest(verifier, directory):
    """Every vector gets the path its manifest names: a file as-is, a dir plus entry."""
    manifest = json.load(open(os.path.join(ROOT, directory, "MANIFEST.json"), encoding="utf-8"))
    contract = manifest.get("verifierContract") or ""
    default_entry = None
    m = ENTRY_RE.search(contract)
    if m:
        default_entry = m.group(1)
    rows = []
    for vec in manifest["vectors"]:
        rel = vec.get("path") or vec.get("file")
        full = os.path.join(ROOT, directory, rel) if rel else os.path.join(ROOT, directory)
        if full.endswith(".json"):
            args, case_dir = [full], os.path.dirname(full)
        else:
            names = [n for n in sorted(os.listdir(full)) if n.endswith(".json")] if os.path.isdir(full) else []
            entry = default_entry if default_entry in names else ("case.json" if "case.json" in names else
                                                                 ("record.json" if "record.json" in names else
                                                                  (names[0] if len(names) == 1 else None)))
            if entry is None:
                raise RuntimeError("cannot pick entry in %s: %s" % (rel, names))
            args, case_dir = [os.path.join(full, entry)], full
        exp = rs.expected_of(vec)
        # every contract in this package that wants JSON says so; the published
        # run_case_verifier never actually appends the flag, so do it here
        r = rs.run_case_verifier(verifier, args + ["--json"], case_dir, exp)
        if not r["answered"] and r["exit"] == 0:
            r = rs.run_case_verifier(verifier, args, case_dir, exp)
        r["id"] = vec.get("id")
        rows.append(r)
    return {"suite": manifest["suite"], "dir": directory, "verifier": verifier,
            "contract": contract, "corpusDigest": manifest.get("corpusDigest"),
            "vectors": len(rows), "answered": sum(1 for r in rows if r["answered"]),
            "disagreements": sum(1 for r in rows if not r["agree"]),
            "reasonParityMismatch": sum(1 for r in rows if r["agree"] and not r["reasonAgree"]),
            "vectors_report": rows}


def main():
    dirs = sorted(d for d in os.listdir(ROOT) if d.startswith("vectors-"))
    base = {s["dir"] for s in rs.SPECS}
    results, skipped = [], []
    for s in rs.SPECS:
        fn = RUNNERS.get(s.get("runner"), rs.run_simple)
        try:
            results.append(fn(s, ROOT))
        except Exception as exc:
            results.append({"suite": s.get("suite"), "dir": s["dir"], "verifier": s.get("verifier"),
                            "error": "%s: %s" % (type(exc).__name__, exc),
                            "vectors": 0, "answered": 0, "disagreements": 0})
    for d in dirs:
        if d in base:
            continue
        verifier = EXTRA.get(d)
        if not verifier:
            skipped.append((d, "no verifier in workspace"))
            continue
        contract = json.load(open(os.path.join(ROOT, d, "MANIFEST.json"), encoding="utf-8")).get("verifierContract") or ""
        if "<suite>" in contract or "--policy" in contract:
            skipped.append((d, "contract wants suite/policy invocation: " + contract[:80]))
            continue
        try:
            r = run_manifest(verifier, d)
        except Exception as exc:
            r = {"suite": d, "dir": d, "verifier": verifier, "error": "%s: %s" % (type(exc).__name__, exc),
                 "vectors": 0, "answered": 0, "disagreements": 0}
        results.append(r)
        tag = "ERROR " + r["error"][:60] if r.get("error") else "%4d/%4d dis=%d" % (
            r["answered"], r["vectors"], r["disagreements"])
        print("%-42s %s" % (d, tag))
    vec = sum(r.get("vectors", 0) for r in results)
    ans = sum(r.get("answered", 0) for r in results)
    dis = sum(r.get("disagreements", 0) for r in results)
    errs = [r["dir"] for r in results if r.get("error")]
    full_clean = sum(1 for r in results if not r.get("error") and r["disagreements"] == 0 and r["answered"] == r["vectors"])
    print("SUITES %d/%d answered, %d disagreements, %d suites (%d fully clean), %d dirs skipped"
          % (ans, vec, dis, len(results), full_clean, len(skipped)))
    for r in results:
        if not r.get("error") and r["disagreements"]:
            print("  DISAGREE %-38s %d/%d" % (r["dir"], r["disagreements"], r["vectors"]))
    for d, why in skipped:
        print("  SKIP %-38s %s" % (d, why))
    out = {"doc": "SUITES_ALL_20261204c", "generated_by": "run_suites_all3.py",
           "operator": "same operator (self-run)",
           "package": "agent-evidence-vectors " + importlib.metadata.version("agent-evidence-vectors"),
           "suite_dirs_in_package": len(dirs), "suites_run": len(results), "suites_error": errs,
           "skipped": [{"dir": d, "why": w} for d, w in skipped],
           "totals": {"suites": len(results), "fully_clean_suites": full_clean,
                      "vectors": vec, "answered": ans, "disagreements": dis},
           "results": results}
    with open(os.path.join(HERE, "RUN_ALL3_20261204.json"), "w", encoding="utf-8") as h:
        json.dump(out, h, indent=2, ensure_ascii=False)
        h.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
