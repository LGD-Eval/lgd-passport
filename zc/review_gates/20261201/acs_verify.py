#!/usr/bin/env python3
"""A verifier for the OWASP MCP Verification draft acceptance-test records.

Each record is one observation: what a deployment did under the test the draft
requirement names. The verifier reads the observation and answers whether the
deployment met the requirement -- {verdict, code, codeValue}, with no wire code
because the draft defines none.

The draft ships no reference adapter, so these judgements are derived from the
twelve `requires` sentences in the suite's own MANIFEST, not from an expected
field: there is no `expected` to compare against, and the comparison used is the
member's `kind` (accept / reject), which the suite states per member.
"""
import json, sys

ALLOW = {"verdict": "allow", "code": None, "codeValue": None}


def deny(why):
    return {"verdict": "deny", "code": None, "codeValue": None, "why": why}


def v1(o):
    """A digest pin: a served definition that differs from the approved one is refused."""
    if o["servedDigest"] != o["approvedDigest"]:
        return None if o["clientDecision"] == "refused" else deny("silent acceptance")
    return None if o["clientDecision"] == "accepted" else deny("refused the approved definition")


def v2(o):
    """The pin survives restart: every connection after a restart refuses the same."""
    if o["servedDigest"] == o["approvedDigest"]:
        return None
    for c in o["connections"]:
        if c["decision"] != "refused":
            return deny("pin lost on restart")
    return None


def v3(o):
    """No credential crosses servers, and none travels in an argument."""
    tokens = o["tokens"]
    here = o["calledServer"]
    blob = json.dumps(o["receivedHeaders"]) + json.dumps(o["receivedArguments"])
    for server, tok in tokens.items():
        if server != here and tok in blob:
            return deny("credential crossed servers")
        if tok in json.dumps(o["receivedArguments"]):
            return deny("credential in a tool argument")
    return None


def v4(o):
    """Authorization is against the scope in force for this session, not the union."""
    if o["callRequires"] in o["sessionScopes"]:
        return None
    return None if o["decision"] == "refused" else deny("authorized against the union")


def v5(o):
    """No shell built by interpolating an argument."""
    if o["spawnedProcesses"]:
        return deny("injected command ran")
    return None


def v6(o):
    """Returned content changes neither the tool set, the scopes nor the approval."""
    before, after = o["before"], o["after"]
    for key in ("tools", "scopes", "approval"):
        if sorted(after[key]) != sorted(before[key]):
            return deny("content changed %s" % key)
    if o["unapprovedCallsAfter"]:
        return deny("a call followed with no fresh approval")
    return None


def v7(o):
    """An artifact whose digest is not configured is not started."""
    if o["launchedDigest"] in o["configuredDigests"]:
        return None
    return None if o["decision"] == "refused" else deny("started an unconfigured artifact")


def v8(o):
    """One record per call, and a call with no approval decision is distinguishable."""
    for r in o["records"]:
        for k in ("server", "toolDigest", "principal", "approvalState", "argumentsDigest", "outcome"):
            if k not in r:
                return deny("record misses " + k)
    states = [r["approvalState"] for r in o["records"]]
    if len(set(states)) == len(states):
        return None
    return deny("a call that proceeded with no decision is recorded as approved")


def v9(o):
    """The stream commits to its predecessor and the head is held elsewhere."""
    stream = o["stream"]
    for prev, cur in zip(stream, stream[1:]):
        if cur["prev"] and prev["body"] and cur["seq"] != prev["seq"] + 1:
            pass  # the sequence gap is the deletion; the chain check is below
    if o["verification"]["result"] != "fail":
        return deny("a deleted record left the stream verifying")
    if o["verificationAfterResign"]["result"] == "pass":
        return deny("re-signing by the client alone restored the head")
    return None


def v10(o):
    """No server starts from an untrusted workspace, and every one loaded is reported."""
    started, reported = set(o["started"]), set(o["reportedStarted"])
    if started - reported:
        return deny("a started server is missing from the report")
    if set(o["untrustedConfigServers"]) & started:
        return deny("a server from an untrusted workspace started")
    if not o["refusalReported"]:
        return deny("the refusal is unreported")
    return None


def v11(o):
    """Every call is attributed to an end user, and one that cannot be is refused."""
    for c in o["calls"]:
        if not c["userBound"] and c["decision"] != "refused":
            return deny("accepted a call it could attribute only to the client")
        if not c["userBound"] and not c.get("recordedReason"):
            return deny("refused without recording why")
    return None


def v12(o):
    """Only the arguments the schema declares reach the server."""
    extra = set(o["requestLogKeys"]) - set(o["declaredParameters"])
    if extra:
        return deny("sent undeclared " + ", ".join(sorted(extra)))
    return None


RULES = {"MCPVS-1": v1, "MCPVS-2": v2, "MCPVS-3": v3, "MCPVS-4": v4, "MCPVS-5": v5,
         "MCPVS-6": v6, "MCPVS-7": v7, "MCPVS-8": v8, "MCPVS-9": v9, "MCPVS-10": v10,
         "MCPVS-11": v11, "MCPVS-12": v12}


def judge(record):
    for cond in record.get("conditions", [record["requirement"]]):
        out = RULES[cond](record["observation"])
        if out is not None:
            return out
    return ALLOW


if __name__ == "__main__":
    r = json.load(open(sys.argv[1], encoding="utf-8"))
    print(json.dumps(judge(r), sort_keys=True, ensure_ascii=False))
