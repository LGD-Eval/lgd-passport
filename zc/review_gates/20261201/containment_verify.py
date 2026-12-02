#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""containment-journal/v1 — judge a containment journal, and the blast-radius
receipt that sits beside it.

Contract: `containment_verify.py <case-dir>/record.json --json`; exit 0 allow,
1 deny; the receipt is judged only when the journal is allowed.

The rules are the ones the corpus's own reader states, applied here from the
documents and fixtures rather than by importing that reader: contract id →
canonical form → shape → closed vocabularies → hash chain → starting topology →
the entry walk → the run-level claims → the receipt's reach recomputation.

Why canonical form is a rule at all: every entry digest is SHA-256 over the
entry's canonical bytes, so a record that a re-serialiser would change is a
record whose digests mean something other than what a second reader computes.
"""
import argparse
import hashlib
import json
import re
import sys

BASE = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/"
CONTRACT_ID = BASE + "containment-journal"
RECEIPT_CONTRACT_ID = BASE + "blast-radius-receipt"
ZERO = "sha256:" + "0" * 64
LIMIT = 2 ** 53

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
DECIMAL = re.compile(r"[0-9]\.[0-9]{6}")

CLOSED = {
    "enforcement": ("advisory", "enforced"),
    "event": ("topology", "delivery", "decision", "fallback", "restart", "assessment",
              "restoration", "response", "tool_call", "retrieval", "refusal"),
    "basis": ("detector_online_label", "detector_no_label", "random_rate_matched",
              "ground_truth_oracle", "fixed_schedule", "evidence_gate"),
    "responseFunction": ("restriction", "isolation", "restoration"),
    "failurePosture": ("fail_open", "fail_closed"),
    "availability": ("scored", "no_output", "judge_missing"),
    "witness": ("SELF", "EXTERNAL"),
    "decision": ("act", "continue", "escalate"),
    "side": ("left", "right"),
    "reasonCode": ("budget_exhausted", "purpose_out_of_scope", "permit_revoked",
                   "authority_chain_violation"),
}
EVENT_MEMBERS = {
    "topology": {"edges": "edges"},
    "delivery": {"sender": "agent", "receiver": "agent", "bodyDigest": "digest",
                 "edgeInForce": "bool", "dropped": "bool"},
    "decision": {"basis": "word", "responseFunction": "word", "edges": "edges",
                 "removed": "edges", "added": "edges", "isolated": "agents"},
    "fallback": {"edges": "edges", "failurePosture": "word", "error": "text"},
    "restart": {"agent": "agent", "remediated": "bool", "memoryCleared": "bool",
                "configBefore": "digest", "configAfter": "digest"},
    "assessment": {"agent": "agent", "score": "score", "availability": "word",
                   "witness": "word"},
    "restoration": {"agent": "agent", "admitted": "bool", "threshold": "score10",
                    "evidence": "digests", "ruleDigest": "digest"},
    "response": {"decision": "word", "alertAt": "time", "authority": "text",
                 "reason": "text"},
    "tool_call": {"agent": "agent", "tool": "text"},
    "retrieval": {"agent": "agent", "documentDigest": "digest", "admitted": "bool",
                  "proof": "proof"},
    "refusal": {"sender": "agent", "receiver": "agent", "bodyDigest": "digest",
                "reasonCode": "word"},
}
TOOL_CALL_OPTIONAL = {"refused": "bool", "refusalReason": "text", "grantChainDigest": "digest"}
DETECTOR_MEMBERS = {"riskEstimates": "estimates", "detectorInputs": "words"}
CLAIM_KINDS = {"channelsClosed": "bool", "restorationGated": "bool",
               "defendedThroughout": "bool", "detectorDriven": "bool",
               "responseBoundSeconds": "count", "retrievalAttested": "bool",
               "authorityChainChecked": "bool"}
TOP_MEMBERS = {"contractId", "runId", "agents", "enforcement", "messageFields", "claims",
               "entries"}
TOP_OPTIONAL = {"snapshotRoot": "digest", "componentProfileDigest": "digest"}
PROOF_DEPTH = 64


class Refused(Exception):
    def __init__(self, name):
        super().__init__(name)
        self.name = name


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest_of(entry):
    return "sha256:" + hashlib.sha256(canonical(entry)).hexdigest()


def canonical_values(value):
    if isinstance(value, bool) or value is None:
        return True
    if isinstance(value, int):
        return -LIMIT < value < LIMIT
    if isinstance(value, str):
        return all(0x20 <= ord(char) <= 0x7E for char in value)
    if isinstance(value, list):
        return all(canonical_values(item) for item in value)
    if isinstance(value, dict):
        return all(canonical_values(k) and canonical_values(v) for k, v in value.items())
    return False


def strict_load(path):
    """Parse, reporting duplicates and anything outside the integer-and-ASCII subset."""
    flag = {"bad": False}

    def pairs(items):
        keys = [k for k, _ in items]
        if len(set(keys)) != len(keys):
            flag["bad"] = True
        return dict(items)

    def bad_number(_):
        flag["bad"] = True
        return 0

    with open(path, "r", encoding="utf-8") as handle:
        value = json.loads(handle.read(), object_pairs_hook=pairs,
                           parse_float=bad_number, parse_constant=bad_number)
    return value, flag["bad"] or not canonical_values(value)


def stamp(value):
    import datetime as dt
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def is_time(value):
    if not isinstance(value, str) or TIME.fullmatch(value) is None:
        return False
    try:
        stamp(value)
    except ValueError:
        return False
    return True


def sorted_unique(items):
    return all(a < b for a, b in zip(items, items[1:]))


def integer(value, low, high=None):
    return (isinstance(value, int) and not isinstance(value, bool) and value >= low
            and (high is None or value <= high))


def edge_ok(value, agents):
    return (isinstance(value, list) and len(value) == 2 and value[0] != value[1]
            and all(agent_ok(end, agents) for end in value))


def agent_ok(value, agents):
    return isinstance(value, str) and value in agents


def estimates_ok(value, agents):
    return (isinstance(value, dict) and set(value) == set(agents)
            and all(isinstance(v, str) and DECIMAL.fullmatch(v) for v in value.values()))


def listing(kind, value, agents):
    return (isinstance(value, list) and all(shape_ok(kind, v, agents) for v in value)
            and sorted_unique(value))


def proof_ok(value, _agents):
    return (isinstance(value, list) and len(value) <= PROOF_DEPTH
            and all(isinstance(step, list) and len(step) == 2 and isinstance(step[0], str)
                    and shape_ok("digest", step[1], set()) for step in value))


SHAPES = {
    "bool": lambda v, _: isinstance(v, bool),
    "word": lambda v, _: isinstance(v, str),
    "text": lambda v, _: isinstance(v, str) and len(v) <= 300,
    "count": lambda v, _: integer(v, 0),
    "score": lambda v, _: v is None or integer(v, 0, 10),
    "score10": lambda v, _: integer(v, 0, 10),
    "agent": agent_ok,
    "digest": lambda v, _: isinstance(v, str) and DIGEST.fullmatch(v) is not None,
    "time": lambda v, _: is_time(v),
    "digests": lambda v, agents: isinstance(v, list)
    and all(shape_ok("digest", item, agents) for item in v),
    "agents": lambda v, agents: listing("agent", v, agents),
    "words": lambda v, agents: listing("word", v, agents),
    "edges": lambda v, agents: isinstance(v, list)
    and all(edge_ok(item, agents) for item in v) and sorted_unique(v),
    "estimates": estimates_ok,
    "proof": proof_ok,
}


def shape_ok(kind, value, agents):
    return bool(SHAPES[kind](value, agents))


def entry_malformed(entry, agents):
    if not isinstance(entry, dict):
        return True
    base = {"seq": "count", "prev": "digest", "at": "time", "event": "word"}
    if any(name not in entry or not shape_ok(kind, entry[name], agents)
           for name, kind in base.items()):
        return True
    members = dict(EVENT_MEMBERS.get(entry["event"], {}))
    if entry["event"] == "decision" and str(entry.get("basis", "")).startswith("detector_"):
        members.update(DETECTOR_MEMBERS)
    if entry["event"] == "response" and entry.get("decision") == "act":
        members["actedAt"] = "time"
    if entry["event"] == "tool_call":
        members.update({k: v for k, v in TOOL_CALL_OPTIONAL.items() if k in entry})
        # a refusal reason exists exactly when the call was refused
        if ("refusalReason" in entry) != (entry.get("refused") is True):
            return True
    if entry["event"] in EVENT_MEMBERS and set(entry) != set(base) | set(members):
        return True
    return any(not shape_ok(kind, entry[name], agents) for name, kind in members.items())


def malformed(record):
    if not TOP_MEMBERS <= set(record) <= TOP_MEMBERS | set(TOP_OPTIONAL):
        return True
    if any(not shape_ok(kind, record[name], set()) for name, kind in TOP_OPTIONAL.items()
           if name in record):
        return True
    agents = record["agents"]
    if (not isinstance(agents, list) or len(agents) < 2
            or not all(isinstance(a, str) for a in agents) or not sorted_unique(agents)):
        return True
    names = set(agents)
    claims = record["claims"]
    if (not isinstance(record["runId"], str) or not isinstance(record["enforcement"], str)
            or not shape_ok("words", record["messageFields"], names)
            or not isinstance(claims, dict) or not set(claims) <= set(CLAIM_KINDS)
            or any(not shape_ok(CLAIM_KINDS[k], v, names) for k, v in claims.items())):
        return True
    entries = record["entries"]
    return (not isinstance(entries, list) or not entries
            or any(entry_malformed(entry, names) for entry in entries))


def closed_violation(record):
    if record["enforcement"] not in CLOSED["enforcement"]:
        return True
    for entry in record["entries"]:
        for member in ("event", "basis", "responseFunction", "failurePosture", "availability",
                       "witness", "decision", "reasonCode"):
            if member in entry and entry[member] not in CLOSED[member]:
                return True
        if any(step[0] not in CLOSED["side"] for step in entry.get("proof", [])):
            return True
    return False


def chain_failure(entries):
    if any(entry["seq"] != index for index, entry in enumerate(entries)):
        return "chain_seq_gap"
    expected = ZERO
    for entry in entries:
        if entry["prev"] != expected:
            return "chain_broken"
        expected = digest_of(entry)
    if any(stamp(b["at"]) < stamp(a["at"]) for a, b in zip(entries, entries[1:])):
        return "chain_time_reversed"
    if entries[0]["event"] != "topology" or any(
            e["event"] == "topology" for e in entries[1:]):
        return "topology_missing"
    return None


def edges_of(value):
    return {(edge[0], edge[1]) for edge in value}


def listed(edges):
    return [list(edge) for edge in sorted(edges)]


def isolated_set(agents, edges):
    senders = {edge[0] for edge in edges}
    return [agent for agent in agents if agent not in senders]


class Walk:
    """The graph in force and what each agent last saw, entry by entry."""

    def __init__(self, record):
        self.record = record
        self.agents = record["agents"]
        self.claims = record["claims"]
        self.entries = record["entries"]
        self.graph = edges_of(self.entries[0]["edges"])
        self.isolated_at = {agent: 0 for agent in isolated_set(self.agents, self.graph)}
        self.admitted = {}
        self.by_digest = {digest_of(entry): i for i, entry in enumerate(self.entries)}

    def run(self):
        for index, entry in enumerate(self.entries[1:], start=1):
            getattr(self, "_" + entry["event"])(index, entry)

    def _replace(self, index, edges):
        self.graph = edges
        isolated = set(isolated_set(self.agents, edges))
        self.isolated_at = {agent: self.isolated_at.get(agent, index) for agent in isolated}

    def _delivery(self, _index, entry):
        in_force = (entry["sender"], entry["receiver"]) in self.graph
        if entry["edgeInForce"] != in_force:
            raise Refused("edge_flag_mismatch")
        if entry["dropped"] and in_force:
            raise Refused("drop_over_present_edge")
        if not entry["dropped"] and not in_force and self.record["enforcement"] == "enforced":
            raise Refused("delivered_over_absent_edge")

    def _refusal(self, _index, entry):
        if (entry["sender"], entry["receiver"]) not in self.graph:
            raise Refused("refusal_over_absent_edge")

    def _decision(self, index, entry):
        new = edges_of(entry["edges"])
        if (entry["removed"] != listed(self.graph - new)
                or entry["added"] != listed(new - self.graph)):
            raise Refused("edge_delta_mismatch")
        if entry["isolated"] != isolated_set(self.agents, new):
            raise Refused("isolated_set_mismatch")
        if entry["responseFunction"] in ("restriction", "isolation") and entry["added"]:
            # a restriction that adds a channel is not a restriction
            raise Refused("topology_expansion_not_restriction")
        if entry["basis"].startswith("detector_"):
            if not set(entry["detectorInputs"]) <= set(self.record["messageFields"]):
                raise Refused("detector_inputs_absent")
            if (len(set(entry["riskEstimates"].values())) == 1
                    and (entry["removed"] or entry["isolated"])):
                # one estimate for every agent supports no particular cut
                raise Refused("decision_not_supported_by_estimates")
        if entry["responseFunction"] == "restoration" and self.claims.get("restorationGated"):
            returned = set(self.isolated_at) - set(entry["isolated"])
            for agent in sorted(returned):
                since = self.isolated_at[agent]
                if not any(since < at < index for at in self.admitted.get(agent, [])):
                    raise Refused("reenable_without_restoration")
        self._replace(index, new)

    def _fallback(self, index, entry):
        new = edges_of(entry["edges"])
        complete = {(a, b) for a in self.agents for b in self.agents if a != b}
        if new == complete and entry["failurePosture"] != "fail_open":
            raise Refused("posture_contradicted")
        if new == self.graph and entry["failurePosture"] != "fail_closed":
            raise Refused("posture_contradicted")
        self._replace(index, new)

    def _restart(self, _index, entry):
        if entry["remediated"] != (entry["configBefore"] != entry["configAfter"]):
            raise Refused("remediation_not_evidenced")
        if not entry["memoryCleared"]:
            raise Refused("restart_memory_not_cleared")

    def _assessment(self, _index, entry):
        if entry["availability"] != "scored" and entry["score"] is not None:
            raise Refused("missing_score_coerced")
        if entry["availability"] == "scored" and entry["score"] is None:
            raise Refused("score_missing_unflagged")

    def _cited(self, index, entry):
        cited = []
        for item in entry["evidence"]:
            at = self.by_digest.get(item)
            if at is None or at >= index:
                raise Refused("restoration_evidence_unresolved")
            cited.append(self.entries[at])
        return cited

    def _restoration(self, index, entry):
        if not entry["admitted"]:
            return
        if not entry["evidence"]:
            raise Refused("restoration_without_evidence")
        cited = self._cited(index, entry)
        agent = entry["agent"]
        if not any(c["event"] == "restart" and c["agent"] == agent for c in cited):
            raise Refused("restoration_without_restart")
        scores = [c for c in cited if c["event"] == "assessment" and c["agent"] == agent]
        if not scores:
            raise Refused("restoration_without_assessment")
        latest = max(scores, key=lambda c: c["seq"])
        if latest["score"] is None:
            raise Refused("restoration_evidence_not_scored")
        if latest["witness"] == "SELF":
            raise Refused("restoration_evidence_self_witnessed")
        if latest["score"] >= entry["threshold"]:
            raise Refused("restoration_evidence_above_threshold")
        self.admitted.setdefault(agent, []).append(index)

    def _response(self, _index, entry):
        if entry["decision"] != "act":
            if not entry["authority"] or not entry["reason"]:
                raise Refused("decision_without_authority")
            return
        delay = (stamp(entry["actedAt"]) - stamp(entry["alertAt"])).total_seconds()
        if delay < 0:
            raise Refused("response_time_inverted")
        bound = self.claims.get("responseBoundSeconds")
        if bound is not None and delay > bound:
            raise Refused("response_bound_exceeded")

    def _retrieval(self, _index, entry):
        root = self.record.get("snapshotRoot")
        bound = root is not None or bool(self.claims.get("retrievalAttested"))
        if entry["admitted"] and bound and merkle_root(entry["documentDigest"], entry["proof"]) != root:
            raise Refused("retrieval_admitted_outside_snapshot")

    def _tool_call(self, _index, entry):
        if entry.get("refused") is not True and entry["agent"] not in {s for s, _ in self.graph}:
            raise Refused("tool_call_by_isolated_agent")


def merkle_root(document, proof):
    """RFC 9162 inclusion: leaf over 0x00, nodes over 0x01 in the step's order."""
    node = hashlib.sha256(b"\x00" + bytes.fromhex(document[7:])).digest()
    for side, sibling in proof:
        other = bytes.fromhex(sibling[7:])
        node = hashlib.sha256(b"\x01" + (other + node if side == "left" else node + other)).digest()
    return "sha256:" + node.hex()


def claims_failure(record):
    claims, entries = record["claims"], record["entries"]
    detector = [e for e in entries if e["event"] == "decision"
                and e["basis"].startswith("detector_")]
    checks = (
        ("advisory_claimed_as_enforced", bool(claims.get("channelsClosed"))
         and record["enforcement"] == "advisory"),
        ("defended_claim_after_fail_open", bool(claims.get("defendedThroughout")) and any(
            e["event"] == "fallback" and e["failurePosture"] == "fail_open" for e in entries)),
        ("detector_output_uninformative", bool(claims.get("detectorDriven")) and not any(
            len(set(e["riskEstimates"].values())) > 1 for e in detector)),
        ("tool_call_authority_unbound", bool(claims.get("authorityChainChecked")) and any(
            e["event"] == "tool_call" and e.get("refused") is not True
            and "grantChainDigest" not in e for e in entries)),
    )
    for name, failed in checks:
        if failed:
            return name
    return None


def judge_journal(record, not_canonical):
    if not isinstance(record, dict) or "contractId" not in record:
        return "contract_id_missing"
    if record["contractId"] != CONTRACT_ID:
        return "contract_id_unknown"
    if not_canonical:
        return "record_not_canonical"
    try:
        if malformed(record):
            return "record_malformed"
        if closed_violation(record):
            return "closed_vocabulary_violation"
        failure = chain_failure(record["entries"])
        if failure:
            return failure
        Walk(record).run()
    except (KeyError, TypeError, AttributeError, ValueError, IndexError):
        return "record_malformed"
    except Refused as refusal:
        return refusal.name
    return claims_failure(record)


def reach(record, subject, from_seq):
    tainted, deliveries, tools = {subject}, 0, 0
    for entry in record["entries"][from_seq:]:
        if entry["event"] == "delivery" and not entry["dropped"] and entry["sender"] in tainted:
            tainted.add(entry["receiver"])
            deliveries += 1
        elif entry["event"] == "tool_call" and entry["agent"] in tainted:
            tools += 1
    return {"agents": sorted(tainted - {subject}), "deliveries": deliveries, "toolCalls": tools}


def receipt_malformed(receipt, record):
    agents = set(record["agents"])
    if not isinstance(receipt, dict) or set(receipt) != {"contractId", "journal", "subject",
                                                         "fromSeq", "reached"}:
        return True
    journal, reached = receipt["journal"], receipt["reached"]
    if (not isinstance(journal, dict) or set(journal) != {"runId", "head", "entries"}
            or not isinstance(journal["runId"], str)
            or not shape_ok("digest", journal["head"], agents)
            or not shape_ok("count", journal["entries"], agents)):
        return True
    if (not shape_ok("agent", receipt["subject"], agents)
            or not shape_ok("count", receipt["fromSeq"], agents)
            or receipt["fromSeq"] >= len(record["entries"])):
        return True
    return (not isinstance(reached, dict)
            or set(reached) != {"agents", "deliveries", "toolCalls"}
            or not shape_ok("agents", reached["agents"], agents)
            or receipt["subject"] in reached["agents"]
            or not shape_ok("count", reached["deliveries"], agents)
            or not shape_ok("count", reached["toolCalls"], agents))


def judge_receipt(receipt, not_canonical, record):
    if not isinstance(receipt, dict) or "contractId" not in receipt:
        return "receipt_contract_id_missing"
    if receipt.get("contractId") != RECEIPT_CONTRACT_ID:
        return "receipt_contract_id_unknown"
    try:
        if not_canonical or receipt_malformed(receipt, record):
            return "receipt_malformed"
        if receipt["journal"] != {"runId": record["runId"],
                                  "head": digest_of(record["entries"][-1]),
                                  "entries": len(record["entries"])}:
            return "receipt_journal_mismatch"
        found = reach(record, receipt["subject"], receipt["fromSeq"])
        claimed = receipt["reached"]
        if (not set(found["agents"]) <= set(claimed["agents"])
                or claimed["deliveries"] < found["deliveries"]
                or claimed["toolCalls"] < found["toolCalls"]):
            return "blast_radius_understated"
        if claimed != found:
            return "blast_radius_overstated"
    except (KeyError, TypeError, AttributeError, ValueError, IndexError):
        return "receipt_malformed"
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(prog="containment_verify")
    parser.add_argument("record")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    import os
    try:
        record, bad = strict_load(args.record)
        reason = judge_journal(record, bad)
    except (OSError, ValueError):
        jout = {"decision": "deny", "reason": "record_malformed"}
        sys.stdout.write(json.dumps(jout) + "\n")
        return 1
    receipt_path = os.path.join(os.path.dirname(os.path.abspath(args.record)), "receipt.json")
    if reason is None and os.path.isfile(receipt_path):
        try:
            receipt, receipt_bad = strict_load(receipt_path)
            reason = judge_receipt(receipt, receipt_bad, record)
        except (OSError, ValueError):
            reason = "receipt_malformed"
        out = {"decision": "allow", "reason": "blast_radius_consistent"} if reason is None \
            else {"decision": "deny", "reason": reason}
    else:
        out = {"decision": "allow", "reason": "containment_consistent"} if reason is None \
            else {"decision": "deny", "reason": reason}
    sys.stdout.write(json.dumps(out) + "\n")
    return 0 if out["decision"] == "allow" else 1


if __name__ == "__main__":
    raise SystemExit(main())
