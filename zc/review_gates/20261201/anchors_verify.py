#!/usr/bin/env python3
"""ANCHORS stream verifier — our reader, written from the vendored contract text
(aos-standard/catalog anchors-verify-v0.4, commit 44c40ba, specDigest
bf7245d2…94ff) and from the ten conditions the suite states.

Reads: the stream bytes, its sidecar, and the witness blob the platform serves
for every commit the stream names. Prints {outcome, exit, stopReason}.

Standard library only. No socket: the witness is handed in as a file, which is
the whole point of the pinned-bytes design (a verdict that depends on a live
fetch cannot be reproduced).
"""
import base64
import hashlib
import json
import sys

KNOWN_RULES = {"witness-ref-v1", "signature-suite-v1", "position-binding-v1"}
EVENTS = {"witness_ref_introduced", "signature_suite_introduced", "position_binding_introduced"}
RECORD_FIELDS = {"date", "asset_id", "sha256", "size_bytes"}
EXIT = {"VERIFY OK": 0, "VERIFY FAILED": 1, "VERIFY UNATTESTED": 2,
        "VERIFY PARTIAL": 3, "VERIFY UNPINNED": 4}


class Stop(Exception):
    def __init__(self, reason):
        self.reason = reason


def stored_lines(raw):
    """Stored bytes per line. The digest covers the line as stored: every line
    but the last carries its newline byte; a final line that carries none is
    hashed without one, which is what makes an unterminated stream a different
    stream (ans-c-2)."""
    if not raw:
        return []
    out = []
    start = 0
    while True:
        nl = raw.find(b"\n", start)
        if nl < 0:
            if start < len(raw):
                out.append(raw[start:])
            return out
        out.append(raw[start:nl + 1])
        start = nl + 1
        if start == len(raw):
            return out


def blobbytes(entry):
    return base64.b64decode(entry["bytesBase64"])


def examine(stream_path, sidecar_path, witness_path, expect_repo):
    raw = open(stream_path, "rb").read()
    side = json.load(open(sidecar_path))
    wit = json.load(open(witness_path))
    lines = stored_lines(raw)
    answer = {"lines": len(lines), "attestedPrefixLines": 0}

    if len(side.get("line_sha256", [])) < len(lines):
        raise Stop("sidecar-coverage")
    digests = side["line_sha256"]

    parsed = []
    for i, line in enumerate(lines):
        got = hashlib.sha256(line).hexdigest()
        if i >= len(digests) or got != digests[i]:
            raise Stop("digest-mismatch")
        try:
            parsed.append(json.loads(line.decode("utf-8")))
        except Exception:
            raise Stop("malformed-row")

    # boundary rules: what a recognised event row may carry, and which rule
    # sets are known (ans-c-6, ans-c-7).
    seen = {"witness_ref_introduced": False, "signature_suite_introduced": False,
            "position_binding_introduced": False}
    bindings = []
    witness_commits = []
    for index, row in enumerate(parsed, start=1):
        event = row.get("event")
        if event is None:
            continue
        if event not in EVENTS:
            raise Stop("malformed-row")
        if row.get("rule_version") not in KNOWN_RULES:
            raise Stop("unknown-rule-version")
        if RECORD_FIELDS & set(row):
            raise Stop("malformed-row")
        seen[event] = True
        if event == "witness_ref_introduced":
            witness_commits.append((row.get("witness") or {}).get("commit"))
        if event == "position_binding_introduced":
            att = row.get("attestation") or {}
            w = att.get("witness") or {}
            if not w.get("repo"):
                raise Stop("binding-repo-absent")
            if expect_repo and w.get("repo") != expect_repo:
                raise Stop("witness-unreachable")
            prefix = att.get("prefix") or {}
            bindings.append((w.get("commit"), prefix, index))

    byref = {r.get("commit"): r for r in wit.get("byRef", [])}
    for commit, prefix, row_index in bindings:
        entry = byref.get(commit)
        if entry is None:
            raise Stop("witness-unreachable")
        if entry.get("reachableFromDefaultBranch") is False:
            raise Stop("witness-unreachable")
        lc, bl, sh = prefix.get("line_count"), prefix.get("byte_length"), prefix.get("sha256")
        for field, code in (("line_count", "invalid-line-count"), ("byte_length", "invalid-byte-length")):
            v = prefix.get(field)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise Stop(code)
        served = blobbytes(entry)
        wl = stored_lines(served)
        if lc > len(wl):
            raise Stop("truncation")
        if bl > len(served):
            raise Stop("truncation")
        wprefix = b"".join(wl[:lc])
        if hashlib.sha256(wprefix).hexdigest() != sh:
            raise Stop("truncation")
        # the presented stream must carry the same attested prefix bytes
        if lc > len(lines):
            raise Stop("truncation")
        if hashlib.sha256(b"".join(lines[:lc])).hexdigest() != sh:
            raise Stop("truncation")
        if len(b"".join(lines[:lc])) != bl:
            raise Stop("truncation")
        # The binding row itself sits at the head of the sync it announces, so
        # every line up to and including it is covered; a line appended after
        # it is not (that is the unattested tip).
        answer["attestedPrefixLines"] = lc
        answer["bindingRows"] = answer.get("bindingRows", 0) + 1

    # Truncation is a comparison against the pinned artifact, never against a
    # moving branch: a stream and its sidecar shortened together are internally
    # consistent, so the only place the missing bytes show is the platform
    # snapshot for the commit the stream itself names.
    attested = answer["attestedPrefixLines"] + answer.get("bindingRows", 0)
    if len(lines) > attested:
        commit = witness_commits[-1] if witness_commits else wit.get("activeWitness", {}).get("commit")
        served = None
        if commit and commit in byref:
            served = blobbytes(byref[commit])
        elif wit.get("activeWitness", {}).get("commit") == commit:
            served = blobbytes(wit["activeWitness"])
        if served is not None and len(stored_lines(served)) > len(lines):
            raise Stop("truncation")

    n = len(lines)
    answer["attestedPrefixLines"] = attested
    if answer["attestedPrefixLines"] == 0:
        return {**answer, "outcome": "VERIFY UNATTESTED"}
    if answer["attestedPrefixLines"] >= n:
        return {**answer, "outcome": "VERIFY OK"}
    return {**answer, "outcome": "VERIFY PARTIAL"}


def main(argv):
    stream = sidecar = witness = None
    expect = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--stream":
            stream = argv[i + 1]; i += 2
        elif a == "--sidecar":
            sidecar = argv[i + 1]; i += 2
        elif a == "--witness":
            witness = argv[i + 1]; i += 2
        elif a == "--expect-witness-repo":
            expect = argv[i + 1]; i += 2
        elif a == "--json":
            i += 1
        else:
            i += 1
    try:
        res = examine(stream, sidecar, witness, expect)
        res["exit"] = EXIT[res["outcome"]]
        res["stopReason"] = None
    except Stop as exc:
        res = {"outcome": "VERIFY FAILED", "exit": 1, "stopReason": exc.reason}
    print(json.dumps(res))
    return res["exit"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
