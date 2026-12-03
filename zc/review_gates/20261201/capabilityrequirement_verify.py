#!/usr/bin/env python3
"""Judge capability-requirement/v1 records: a signed requirement, a hosted-endpoint
report with two findings, and a drift comparison of two signed runs.

Written from the suite's own rule text (README) and check order; it does not import
the corpus package or call its reference reader. Signatures are verified with our own
RFC 8032 implementation; canonical bytes are RFC 8785 (JCS).

    capabilityrequirement_verify.py <record.json> --json
    exit 0 allow, 1 deny
"""
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from aigen_verify import canon, ed25519_verify  # noqa: E402

SUITE = "capability-requirement/v1"
CONTRACT = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/capability-requirement"
ALLOW_REASON = "record_consistent"
KINDS = ("requirement", "endpoint-report", "drift")
CHECKS = (
    "contract_id_missing", "contract_id_unknown", "kind_unknown",
    "requirement_signature_invalid", "capability_names_a_model", "thresholds_invalid",
    "evaluation_set_digest_mismatch", "held_out_commitment_not_attested", "requirement_invalid",
    "run_against_other_requirement", "runs_on_different_endpoints", "run_signature_invalid",
    "held_out_not_assessor_signed", "findings_merged", "model_identity_overclaimed",
    "behaviour_mismatch", "runs_not_distinct", "runs_out_of_order", "comparison_wrong",
)
THRESHOLD_KEYS = {"metric", "set", "comparator", "value", "maxDrift"}
SHAPE = (KeyError, TypeError, ValueError, AttributeError, IndexError)


class Fail(Exception):
    pass


def _b64(text):
    import base64
    return base64.b64decode(text, validate=True)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sig_ok(sig, data) -> bool:
    if not isinstance(sig, dict):
        return False
    try:
        return ed25519_verify(_b64(sig["publicKey"]), data, _b64(sig["signature"]))
    except Exception:
        return False


def _digest(v) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _same_identifier(a) -> bool:
    if not isinstance(a, str):
        return False
    return a.rstrip("/") == CONTRACT.rstrip("/")


def _requirement(record):
    return record if record["kind"] == "requirement" else record["requirementRecord"]["requirement"] \
        if "requirement" in record.get("requirementRecord", {}) else None


def _rr(record):
    return record if record.get("kind") == "requirement" else record["requirementRecord"]


def _req(rr):
    return rr["requirement"]


def _thresholds_bad(req) -> bool:
    ts = req["thresholds"]
    if not isinstance(ts, list) or not ts:
        return True
    seen = []
    for t in ts:
        if not isinstance(t, dict) or set(t) != THRESHOLD_KEYS:
            return True
        if not isinstance(t["metric"], str) or not t["metric"]:
            return True
        if t["set"] not in ("public", "heldOut") or t["comparator"] not in ("gte", "lte"):
            return True
        if not _int(t["value"]) or not _int(t["maxDrift"]) or t["maxDrift"] < 0:
            return True
        seen.append(t["metric"])
    return len(seen) != len(set(seen))


def _attestation_bytes(req) -> bytes:
    return canon({"capabilityId": req["capability"]["id"],
                  "commitment": req["evaluationSet"]["heldOut"]["commitment"]}).encode()


def _assessor_run_bytes(run) -> bytes:
    body = run["body"]
    return canon({"requirementDigest": body["requirementDigest"],
                  "results": body["heldOut"]["results"], "runId": body["runId"]}).encode()


def _requirement_failure(rr):
    """First of the five requirement checks this requirement fails, or None."""
    req = _req(rr)
    try:
        body = canon(req).encode()
    except Exception:
        # a body that is not canonical JSON cannot carry a signature; its own
        # shape check names the defect, so the signature check stays out of the way
        body = None
    if body is not None and not _sig_ok(rr.get("requirerSignature"), body):
        return "requirement_signature_invalid"
    try:
        cap = req["capability"]
        if set(cap) != {"id", "statement"} or not all(isinstance(v, str) for v in cap.values()):
            return "capability_names_a_model"
    except SHAPE:
        return "capability_names_a_model"
    try:
        if _thresholds_bad(req):
            return "thresholds_invalid"
    except SHAPE:
        return "thresholds_invalid"
    try:
        ev = req["evaluationSet"]
        items = ev["items"]
        if not isinstance(items, list) or not items or not all(_digest(i) for i in items):
            return "evaluation_set_digest_mismatch"
        if ev["digest"] != _sha(canon(sorted(items)).encode()):
            return "evaluation_set_digest_mismatch"
    except SHAPE:
        return "evaluation_set_digest_mismatch"
    try:
        held = req["evaluationSet"].get("heldOut")
        if not isinstance(held, dict) or not _digest(held.get("commitment")):
            return "held_out_commitment_not_attested"
        att = rr.get("assessorAttestation")
        if not isinstance(att, dict) or att.get("publicKey") != held.get("assessorKey"):
            return "held_out_commitment_not_attested"
        if not _sig_ok(att, _attestation_bytes(req)):
            return "held_out_commitment_not_attested"
    except SHAPE:
        return "held_out_commitment_not_attested"
    return None


def _runs(record):
    if record["kind"] == "endpoint-report":
        return [record["run"]]
    return [record["baseline"], record["current"]]


def _held_out_ok(rr, run) -> bool:
    if run["body"].get("heldOut") is None:
        return True
    sig = run.get("assessorSignature")
    named = _req(rr)["evaluationSet"]["heldOut"]["assessorKey"]
    return (isinstance(sig, dict) and sig.get("publicKey") == named
            and _sig_ok(sig, _assessor_run_bytes(run)))


def _value(rr, run, threshold):
    metric = threshold["metric"]
    if threshold["set"] == "public":
        found = run["body"]["public"].get(metric)
    else:
        held = run["body"].get("heldOut")
        if held is None or not _held_out_ok(rr, run):
            return None
        found = held["results"].get(metric)
    return found if _int(found) else None


def _meets(threshold, value) -> bool:
    return value >= threshold["value"] if threshold["comparator"] == "gte" else value <= threshold["value"]


def _behaviour(rr, run) -> str:
    pairs = [(t, _value(rr, run, t)) for t in _req(rr)["thresholds"]]
    if any(v is not None and not _meets(t, v) for t, v in pairs):
        return "contradicted"
    if any(v is None for _, v in pairs):
        return "not_established"
    return "supported"


def _compare(rr, baseline, current) -> dict:
    changes, unmatched, drifted = [], [], False
    for t in _req(rr)["thresholds"]:
        before, after = _value(rr, baseline, t), _value(rr, current, t)
        if before is None or after is None:
            unmatched.append(t["metric"])
            continue
        worse = before - after if t["comparator"] == "gte" else after - before
        meets_b, meets_a = _meets(t, before), _meets(t, after)
        changes.append({"baseline": before, "baselineMeets": meets_b, "current": after,
                        "currentMeets": meets_a, "metric": t["metric"], "worsenedBy": worse})
        drifted = drifted or worse > t["maxDrift"] or (meets_b and not meets_a)
    return {"baselineRunId": baseline["body"]["runId"], "changes": changes,
            "currentRunId": current["body"]["runId"],
            "outcome": "drifted" if drifted else ("not_established" if unmatched else "stable"),
            "unmatched": sorted(unmatched)}


def _at(stamp) -> datetime:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def _identity_overclaimed(record) -> bool:
    claim = record["modelIdentity"]
    if claim == "unproven":
        return False
    endpoint, proof = record["endpoint"], record.get("identityProof")
    return not (claim == "proven" and endpoint["access"] == "weights-held"
                and isinstance(proof, dict) and _digest(proof.get("weightsDigest"))
                and proof["weightsDigest"] == endpoint.get("claimedWeightsDigest"))


def judge(record) -> dict:
    kind = record.get("kind")
    if kind not in KINDS:
        return {"decision": "deny", "reason": "kind_unknown"}
    if "contractId" not in record:
        return {"decision": "deny", "reason": "contract_id_missing"}
    if not _same_identifier(record.get("contractId")):
        return {"decision": "deny", "reason": "contract_id_unknown"}
    if kind == "requirement":
        failure = _requirement_failure(record)
        if failure:
            return {"decision": "deny", "reason": failure}
    else:
        rr = _rr(record)
        failure = _requirement_failure(rr)
        if failure:
            return {"decision": "deny", "reason": "requirement_invalid"}
        digest = _sha(canon(_req(rr)).encode())
        try:
            for run in _runs(record):
                if run["body"]["requirementDigest"] != digest:
                    raise Fail("run_against_other_requirement")
            if kind == "drift" and record["baseline"]["body"]["endpoint"] != \
                    record["current"]["body"]["endpoint"]:
                raise Fail("runs_on_different_endpoints")
            for run in _runs(record):
                if not _sig_ok(run.get("verifierSignature"), canon(run["body"]).encode()):
                    raise Fail("run_signature_invalid")
            for run in _runs(record):
                if not _held_out_ok(rr, run):
                    raise Fail("held_out_not_assessor_signed")
            if kind == "endpoint-report":
                if "verdict" in record or "modelIdentity" not in record or "behaviour" not in record:
                    raise Fail("findings_merged")
                if _identity_overclaimed(record):
                    raise Fail("model_identity_overclaimed")
                if record["behaviour"] != _behaviour(rr, record["run"]):
                    raise Fail("behaviour_mismatch")
            else:
                if record["baseline"]["body"]["runId"] == record["current"]["body"]["runId"] \
                        or canon(record["baseline"]["body"]) == canon(record["current"]["body"]):
                    raise Fail("runs_not_distinct")
                if _at(record["current"]["body"]["observedAt"]) <= _at(record["baseline"]["body"]["observedAt"]):
                    raise Fail("runs_out_of_order")
                if record["comparison"] != _compare(rr, record["baseline"], record["current"]):
                    raise Fail("comparison_wrong")
        except Fail as f:
            return {"decision": "deny", "reason": str(f)}
        except SHAPE:
            return {"decision": "deny", "reason": "requirement_invalid"}
    return {"decision": "allow", "reason": ALLOW_REASON}


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    path = Path(argv[1])
    if path.is_dir():
        path = path / "record.json"
    verdict = judge(json.loads(path.read_text(encoding="utf-8")))
    if "--json" in argv[1:]:
        print(json.dumps(verdict))
    else:
        print("%s %s" % (verdict["decision"], verdict["reason"]))
    return 0 if verdict["decision"] == "allow" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
