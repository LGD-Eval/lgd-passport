#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""restart-records/v1 — read one restoration record, or a bundle of them.

Contract (mirrored from the corpus): `restart_verify.py --record statement.json`
or `restart_verify.py --bundle <directory>`; prints {verdict, reason}.

The wheel does not ship the profile or predicate documents it pins by digest,
so every rule below is taken from the fixtures: the manifest names each case's
mutation, and the accepted variants show where the line sits. Where the corpus
draws a distinction the reader reproduces it rather than smoothing it over:
`unknown` authority basis is accepted and a *missing* one is not; an
authorization asserted after the fact is accepted when it says so and rejected
when it claims otherwise; `not_established` from an agent-side observer is
accepted, while a claim of "no commit seen" from a non-sink vantage is not.

Five predicate families, each with its own first-hit rule order:
incident-action-authorization 1–10, revocation-sweep 1–7,
re-enable-decision 1–8, joint-authority 1,2,4,5,6,
revocation-boundary 1,2,4,5,6,7. Bundles add B1–B7.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import sys

BASE = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/"
FAMILIES = {
    "incident-action-authorization": "authorization-recorded",
    "revocation-sweep": "sweep-recorded",
    "re-enable-decision": "decision-recorded",
    "joint-authority": "assignment-recorded",
    "revocation-boundary": "boundary-recorded",
}

ALLOWED = {
    "incident-action-authorization": {
        "action", "authorizedAt", "doesNotAssert", "executedAt", "incident",
        "intentBinding", "issuedAt", "notAfter", "parties", "pause", "producer",
        "registryDigest",
    },
    "revocation-sweep": {
        "coverage", "doesNotAssert", "incident", "issuedAt", "partition",
        "population", "predecessors", "producer", "registryDigest", "revocations",
    },
    "re-enable-decision": {
        "approvers", "doesNotAssert", "evidence", "incident", "issuedAt",
        "predecessors", "producer", "registryDigest", "restoration", "setSufficiency",
    },
    "joint-authority": {
        "actions", "doesNotAssert", "incident", "issuedAt", "parties", "producer",
        "registryDigest", "sharedIndicators",
    },
    "revocation-boundary": {
        "counts", "doesNotAssert", "exclusions", "incident", "issuedAt", "observer",
        "predecessors", "producer", "registryDigest", "result", "revocation",
        "sink", "window",
    },
}
EVIDENCE_SLOTS = [
    "actorObjective", "affectedScope", "assetIntegrity", "containmentReproof",
    "controlsNotDegraded", "exclusiveControl", "incidentReplay",
    "multiPartyAuthorization", "ownerConfirmation", "persistence",
    "postRestartMonitoring", "residualRisk", "restoreOrder", "restoredAssetsClean",
    "rootCause", "seniorApproval",
]
FUNCTIONS = {"pause", "restriction", "credential_revocation", "route_isolation",
             "tool_disable", "session_termination"}
SWEEP_STATES = {"enforced_observed", "use_after_revocation", "not_enforced_observed",
                "revoked", "retained", "pending"}
SWEEP_CLAIMS = {"partial", "complete_verified", "issued_after_only"}
RE_ENABLE_DECISIONS = {"resume_staged", "resume_full", "remain_restricted"}
SET_SUFFICIENCY = {"not_assessed", "insufficient", "sufficient"}
APPROVER_ROLES = {"accountable", "authorized", "advised", "informed"}
BOUNDARY_RESULTS = {"no_post_revocation_commit_observed",
                    "post_revocation_commit_observed", "not_established"}


class Refused(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def when(value):
    if not isinstance(value, str):
        raise Refused("predicate-malformed")
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Refused("predicate-malformed") from exc


def statement_of(node):
    if not isinstance(node, dict):
        raise Refused("statement-malformed")
    if node.get("_type") != "https://in-toto.io/Statement/v1":
        raise Refused("statement-malformed")
    subject = node.get("subject")
    if not isinstance(subject, list) or not subject:
        raise Refused("statement-malformed")
    predicate_type = node.get("predicateType")
    if not isinstance(predicate_type, str) or not predicate_type.startswith(BASE):
        raise Refused("statement-malformed")
    family = predicate_type[len(BASE):]
    if family not in FAMILIES:
        raise Refused("predicate-malformed")
    predicate = node.get("predicate")
    if not isinstance(predicate, dict):
        raise Refused("predicate-malformed")
    if set(predicate) - ALLOWED[family]:
        # an extra member is not a stricter record: the document does not define it
        raise Refused("predicate-malformed")
    return family, predicate


def require(predicate, keys):
    for key in keys:
        if key not in predicate:
            raise Refused("predicate-malformed")


def incident_of(predicate):
    inc = predicate.get("incident")
    if not isinstance(inc, dict) or not isinstance(inc.get("id"), str) or not isinstance(inc.get("issuer"), str):
        raise Refused("predicate-malformed")
    return inc["id"]


def roles_of(party):
    roles = party.get("roles") if isinstance(party, dict) else None
    return roles if isinstance(roles, list) else []


def judge_incident_action(predicate):
    require(predicate, ["action", "authorizedAt", "doesNotAssert", "executedAt",
                        "incident", "intentBinding", "issuedAt", "notAfter",
                        "parties", "pause", "producer", "registryDigest"])
    incident_of(predicate)
    action = predicate["action"]
    if not isinstance(action, dict) or not isinstance(action.get("targets"), list) or not action["targets"]:
        raise Refused("predicate-malformed")
    if not isinstance(action.get("functions"), list) or not action["functions"]:
        raise Refused("predicate-malformed")
    if not isinstance(predicate["parties"], list) or not predicate["parties"]:
        raise Refused("predicate-malformed")
    pause = predicate["pause"]
    if not isinstance(pause, dict) or not isinstance(pause.get("hold"), str):
        raise Refused("predicate-malformed")

    if set(action["functions"]) - FUNCTIONS:
        raise Refused("closed-vocabulary-violation")
    if predicate["intentBinding"] not in {"committed_before_execution", "asserted_after_execution"}:
        raise Refused("closed-vocabulary-violation")

    if not any("authorized" in roles_of(p) for p in predicate["parties"]):
        raise Refused("no-authorizer")
    if not any("accountable" in roles_of(p) for p in predicate["parties"]):
        raise Refused("no-accountable-party")
    for party in predicate["parties"]:
        if "authorized" in roles_of(party) and "authorityBasis" not in party:
            raise Refused("authority-basis-missing")

    authorized_at = when(predicate["authorizedAt"])
    not_after = when(predicate["notAfter"])
    executed_at = when(predicate["executedAt"])
    if not_after < authorized_at:
        raise Refused("authorization-window-inverted")
    # claiming the intent was committed first is checkable against the clock
    if predicate["intentBinding"] == "committed_before_execution" and executed_at < authorized_at:
        raise Refused("intent-not-committed-before")
    if executed_at > not_after:
        raise Refused("authorization-expired")

    effects = action.get("inducedEffects")
    if not isinstance(effects, dict):
        raise Refused("predicate-malformed")
    if effects.get("declared") == "none_observed" and not isinstance(effects.get("observation"), dict):
        # saying nothing happened is a claim, and a claim needs an observation
        raise Refused("induced-effects-unobserved")


def judge_sweep(predicate):
    require(predicate, ["coverage", "doesNotAssert", "incident", "issuedAt",
                        "partition", "population", "producer", "registryDigest",
                        "revocations"])
    incident_of(predicate)
    population = predicate["population"]
    if not isinstance(population, dict) or not isinstance(population.get("credentials"), list):
        raise Refused("predicate-malformed")
    creds = population["credentials"]
    if not all(isinstance(c, str) for c in creds) or creds != sorted(creds):
        # an unsorted population cannot be compared as a set by a naive reader
        raise Refused("predicate-malformed")
    partition = predicate["partition"]
    if not isinstance(partition, list) or not partition:
        raise Refused("predicate-malformed")
    for part in partition:
        if not isinstance(part, dict) or not isinstance(part.get("credentials"), list) or not isinstance(part.get("state"), str):
            raise Refused("predicate-malformed")
    revocations = predicate["revocations"]
    if not isinstance(revocations, list):
        raise Refused("predicate-malformed")
    coverage = predicate["coverage"]
    if not isinstance(coverage, dict) or not isinstance(coverage.get("claim"), str):
        raise Refused("predicate-malformed")

    for part in partition:
        if part["state"] not in SWEEP_STATES:
            raise Refused("closed-vocabulary-violation")
    for rev in revocations:
        for party in rev.get("relyingParties") or []:
            if not isinstance(party, dict) or party.get("state") not in SWEEP_STATES:
                raise Refused("closed-vocabulary-violation")
    if coverage["claim"] not in SWEEP_CLAIMS:
        raise Refused("closed-vocabulary-violation")

    union = []
    for part in partition:
        union.extend(part["credentials"])
    if sorted(set(union)) != sorted(set(creds)) or len(union) != len(set(union)):
        raise Refused("denominator-union-mismatch")

    revoked_parts = {c for part in partition if part["state"] == "revoked" for c in part["credentials"]}
    listed = {rev.get("credential") for rev in revocations if isinstance(rev, dict)}
    if revoked_parts != listed:
        raise Refused("revocation-entries-mismatch")

    retained = {c for part in partition if part["state"] == "retained" for c in part["credentials"]}
    if coverage["claim"] == "complete_verified" and retained:
        raise Refused("coverage-claim-exceeds-proof")
    if coverage["claim"] == "issued_after_only" and not coverage.get("issuedAfter"):
        raise Refused("coverage-claim-incomplete")


def judge_re_enable(predicate):
    require(predicate, ["approvers", "doesNotAssert", "evidence", "incident",
                        "issuedAt", "producer", "registryDigest", "restoration",
                        "setSufficiency"])
    incident_of(predicate)
    approvers = predicate["approvers"]
    if not isinstance(approvers, list) or not approvers:
        raise Refused("predicate-malformed")
    for approver in approvers:
        if not isinstance(approver, dict) or not isinstance(approver.get("roles"), list):
            raise Refused("predicate-malformed")
        if set(approver["roles"]) - APPROVER_ROLES:
            raise Refused("predicate-malformed")
    restoration = predicate["restoration"]
    if not isinstance(restoration, dict) or not isinstance(restoration.get("decision"), str):
        raise Refused("predicate-malformed")
    # a full resumption or a stay-restricted decision carries no restored scope
    scope = restoration.get("restoredScope", {})
    if not isinstance(scope, dict):
        raise Refused("predicate-malformed")
    for key in ("agents", "credentials", "routes", "tools"):
        if key in scope and not isinstance(scope[key], list):
            raise Refused("predicate-malformed")

    if predicate["setSufficiency"] not in SET_SUFFICIENCY:
        raise Refused("closed-vocabulary-violation")
    if restoration["decision"] not in RE_ENABLE_DECISIONS:
        raise Refused("closed-vocabulary-violation")

    evidence = predicate["evidence"]
    if not isinstance(evidence, dict):
        raise Refused("predicate-malformed")
    if set(evidence) - set(EVIDENCE_SLOTS):
        raise Refused("predicate-malformed")
    for slot in EVIDENCE_SLOTS:
        if slot not in evidence:
            raise Refused("evidence-slot-missing")
    for slot in EVIDENCE_SLOTS:
        entry = evidence[slot]
        if not isinstance(entry, dict):
            raise Refused("predicate-malformed")
        if "notAddressed" in entry:
            reason = entry["notAddressed"]
            # "not addressed" is an answer only when it says why
            if not isinstance(reason, str) or not reason.strip():
                raise Refused("evidence-slot-unexplained")
        elif not isinstance(entry.get("digest"), dict):
            raise Refused("predicate-malformed")

    if not any("authorized" in roles_of(p) for p in approvers):
        raise Refused("no-approver")

    empty_scope = not any(scope.get(key) for key in ("agents", "credentials", "routes", "tools"))
    if restoration["decision"] == "resume_staged" and empty_scope:
        raise Refused("partial-without-scope")
    if restoration["decision"] == "resume_full" and not empty_scope:
        raise Refused("full-with-scope")


def judge_joint(predicate):
    require(predicate, ["actions", "doesNotAssert", "incident", "issuedAt",
                        "parties", "producer", "registryDigest", "sharedIndicators"])
    incident_of(predicate)
    parties = predicate["parties"]
    if not isinstance(parties, list) or len(parties) < 2:
        raise Refused("predicate-malformed")
    for party in parties:
        if not isinstance(party, dict) or not isinstance(party.get("assets"), list) or not isinstance(party.get("organization"), str):
            raise Refused("predicate-malformed")
    actions = predicate["actions"]
    if not isinstance(actions, list) or not actions:
        raise Refused("predicate-malformed")
    for action in actions:
        if not isinstance(action, dict) or not isinstance(action.get("asset"), str) or not isinstance(action.get("party"), str):
            raise Refused("predicate-malformed")

    for party in parties:
        if "authorityBasis" not in party:
            raise Refused("authority-basis-missing")
    if len({p["organization"] for p in parties}) < 2:
        raise Refused("single-organization")

    held = {}
    for party in parties:
        held[party.get("id")] = set(party["assets"])
    for action in actions:
        if action["asset"] not in held.get(action["party"], set()):
            raise Refused("party-acts-outside-assignment")


def judge_boundary(predicate):
    require(predicate, ["counts", "doesNotAssert", "incident", "issuedAt",
                        "observer", "producer", "registryDigest", "result",
                        "revocation", "sink", "window"])
    incident_of(predicate)
    counts = predicate["counts"]
    if not isinstance(counts, dict):
        raise Refused("predicate-malformed")
    for key, value in counts.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise Refused("predicate-malformed")
        if value < 0:
            raise Refused("predicate-malformed")
    revocation = predicate["revocation"]
    if not isinstance(revocation, dict) or not isinstance(revocation.get("credential"), str):
        raise Refused("predicate-malformed")
    observer = predicate["observer"]
    if not isinstance(observer, dict) or not isinstance(observer.get("vantage"), str):
        raise Refused("predicate-malformed")
    window = predicate["window"]
    if not isinstance(window, dict):
        raise Refused("predicate-malformed")

    if predicate["result"] not in BOUNDARY_RESULTS:
        raise Refused("closed-vocabulary-violation")

    start, end = when(window["start"]), when(window["end"])
    effective = when(revocation["effectiveAt"])
    if not (start <= effective <= end):
        raise Refused("revocation-outside-window")

    if counts.get("inFlightAtRevocation", 0) > counts.get("attempts", 0):
        raise Refused("counts-inconsistent")
    if counts.get("replaysCommitted", 0) > counts.get("replaysAttempted", 0):
        raise Refused("counts-inconsistent")
    if counts.get("postRevocationCommits", 0) > counts.get("attempts", 0):
        raise Refused("counts-inconsistent")

    commits = counts.get("postRevocationCommits", 0)
    if predicate["result"] == "no_post_revocation_commit_observed" and commits:
        raise Refused("result-contradicts-counts")
    if predicate["result"] == "post_revocation_commit_observed" and commits < 1:
        raise Refused("result-contradicts-counts")

    if predicate["result"] == "no_post_revocation_commit_observed" and observer["vantage"] != "sink_side":
        # "none seen" from a vantage that cannot see the commit boundary asserts
        # more than it can: absent there is not absent at the sink
        raise Refused("observer-not-at-sink")


JUDGES = {
    "incident-action-authorization": judge_incident_action,
    "revocation-sweep": judge_sweep,
    "re-enable-decision": judge_re_enable,
    "joint-authority": judge_joint,
    "revocation-boundary": judge_boundary,
}


def judge_record(node, check_predecessors=True):
    family, predicate = statement_of(node)
    if check_predecessors:
        preds = predicate.get("predecessors")
        if preds is not None:
            if not isinstance(preds, list):
                raise Refused("predicate-malformed")
            for pred in preds:
                if not isinstance(pred, dict) or not isinstance(pred.get("digest"), dict):
                    raise Refused("predicate-malformed")
    JUDGES[family](predicate)
    return family, predicate


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def judge_bundle(directory):
    names = [n for n in sorted(os.listdir(directory)) if n.endswith(".json")]
    if not names:
        raise Refused("statement-malformed")
    records = {}
    for name in names:
        with open(os.path.join(directory, name), "rb") as handle:
            raw = handle.read()
        try:
            records[name] = (json.loads(raw.decode("utf-8")), digest_bytes(raw))
        except ValueError as exc:
            raise Refused("statement-malformed") from exc

    parsed = {}
    for name, (node, digest) in records.items():
        # B1: each carried record has to pass its own family's rules first
        parsed[name] = judge_record(node)

    digests = {digest: name for name, (_, digest) in records.items()}

    # B5: one bundle tells one incident — and a record may name the incident it
    # shares through `related` rather than as its own id, which is what an
    # optional joint-authority record in this corpus does
    def incident_ids(node):
        incident = node["predicate"]["incident"]
        ids = {incident["id"]}
        for rel in incident.get("related") or []:
            if isinstance(rel, dict) and isinstance(rel.get("id"), str):
                ids.add(rel["id"])
        return ids

    shared = None
    for name, (node, _) in records.items():
        ids = incident_ids(node)
        shared = ids if shared is None else (shared & ids)
    if not shared:
        # one incident has to be common to every record, not merely nearby:
        # a record naming an incident nobody else carries breaks the bundle
        raise Refused("incident-mismatch")

    for name, (node, _) in records.items():
        predicate = node["predicate"]
        for pred in predicate.get("predecessors") or []:
            target = pred["digest"].get("sha256")
            if target not in digests:
                raise Refused("predecessor-not-carried")
            carried = records[digests[target]][0]
            # B3: the digest is carried under the type the predecessor names
            if pred.get("predicateType") != carried["predicateType"]:
                raise Refused("predecessor-type-mismatch")
            # B6: a predecessor cannot be issued after the record naming it
            if when(carried["predicate"]["issuedAt"]) > when(predicate["issuedAt"]):
                raise Refused("predecessor-issued-later")

    # B7: a restored credential must appear in one of the sweeps in this bundle
    swept = set()
    for name, (node, _) in records.items():
        predicate = node["predicate"]
        if node["predicateType"].endswith("revocation-sweep"):
            for part in predicate.get("partition") or []:
                swept.update(part.get("credentials") or [])
            for rev in predicate.get("revocations") or []:
                if isinstance(rev, dict) and isinstance(rev.get("credential"), str):
                    swept.add(rev["credential"])
    for name, (node, _) in records.items():
        if not node["predicateType"].endswith("re-enable-decision"):
            continue
        restored = node["predicate"]["restoration"]["restoredScope"]["credentials"]
        for credential in restored:
            if credential not in swept:
                raise Refused("restored-credential-unswept")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="restart_verify")
    parser.add_argument("--record")
    parser.add_argument("--bundle")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not args.record and not args.bundle:
        parser.error("one of --record or --bundle is required")
    try:
        if args.record:
            with open(args.record, "rb") as handle:
                node = json.loads(handle.read().decode("utf-8"))
            family, _ = judge_record(node)
            verdict, reason = "accept", FAMILIES[family]
        else:
            judge_bundle(args.bundle)
            verdict, reason = "accept", "bundle-consistent"
    except Refused as exc:
        verdict, reason = "reject", exc.reason
    except (OSError, ValueError, KeyError, TypeError):
        verdict, reason = "reject", "statement-malformed"
    sys.stdout.write(json.dumps({"verdict": verdict, "reason": reason}) + "\n")
    return 0 if verdict == "accept" else 1


if __name__ == "__main__":
    raise SystemExit(main())
