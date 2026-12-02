#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recorded-set-conformance — independent verifier (stdlib only).

A recorded set is a directory of files from one live run, kept byte for byte beside
the `SHA256SUMS` its publisher wrote. What is checked is narrow on purpose: that the
bytes are still the bytes that were published, and that each OpenTimestamps binding
the manifest declares still commits to the file it names.

Usage (our own contract, since this suite has no external-verifier one):
    recorded_verify.py <setDir> --spec <json> --json
`--spec` is {"pin": "<sha256 of SHA256SUMS or null>", "bindings": [...]}, taken from
the corpus manifest by the runner; the trust inputs (the 80-byte header, its height
and its id) come from there and are not read out of the set.

Answers {"decision": "verified"|"failed", "reason": <first code>, "reasons": [...]};
exit 0 verified, 1 failed, 2 could not run.

The header is a trust input: this verifier checks no proof of work and does not ask
whether the block is on the chain with the most work.
"""
import hashlib
import json
import os
import re
import sys

SUMS = "SHA256SUMS"
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_VERSION = 0x01
OTS_SHA256, OTS_APPEND, OTS_PREPEND = 0x08, 0xF0, 0xF1
OTS_BITCOIN = bytes.fromhex("0588960d73d71901")
OTS_TOLERANCE = 7200
LINE = re.compile(rb"^([0-9a-f]{64}) [ *](.+)$")
MAX_BYTES, MAX_DEPTH = 4096, 256
BINDING_OTS = "opentimestamps-file-digest"
BINDING_BTC = "opentimestamps-bitcoin-header"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        if self.at + n > len(self.data):
            raise ValueError("truncated")
        out = self.data[self.at:self.at + n]
        self.at += n
        return out

    def varuint(self):
        value, shift = 0, 0
        while True:
            byte = self.take(1)[0]
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
            if shift > 56:
                raise ValueError("varuint too long")

    def varbytes(self):
        n = self.varuint()
        if n > MAX_BYTES:
            raise ValueError("varbytes too long")
        return self.take(n)


def ots_attestations(proof, subject_digest):
    """Every (message, kind, payload) in a DetachedTimestampFile over that digest."""
    r = Reader(proof)
    if r.take(len(OTS_MAGIC)) != OTS_MAGIC or r.varuint() != 1:
        raise ValueError("not an OpenTimestamps proof")
    if r.take(1)[0] != OTS_SHA256 or r.take(32) != subject_digest:
        raise ValueError("the proof is over another digest")
    out = []
    _timestamp(r, subject_digest, out, 0)
    if r.at != len(proof):
        raise ValueError("trailing bytes")
    return out


def _timestamp(r, message, out, depth):
    if depth > MAX_DEPTH:
        raise ValueError("too deep")
    while True:
        tag = r.take(1)[0]
        more = tag == 0xFF
        if more:
            tag = r.take(1)[0]
        _item(r, tag, message, out, depth)
        if not more:
            return


def _item(r, tag, message, out, depth):
    if tag == 0x00:
        out.append((message, r.take(8), r.varbytes()))
        return
    if tag == OTS_SHA256:
        result = hashlib.sha256(message).digest()
    elif tag in (OTS_APPEND, OTS_PREPEND):
        argument = r.varbytes()
        result = message + argument if tag == OTS_APPEND else argument + message
    else:
        raise ValueError("operation this verifier does not define")
    if len(result) > MAX_BYTES:
        raise ValueError("message too long")
    _timestamp(r, result, out, depth + 1)


def unsafe(path):
    parts = path.split("/")
    return (not path or path.startswith("/") or "\\" in path or path == SUMS
            or any(p in ("", ".", "..") for p in parts))


def parse_sums(data):
    if not data.endswith(b"\n"):
        return None, {"sums-malformed"}
    entries, codes = {}, set()
    for line in data[:-1].split(b"\n"):
        match = LINE.match(line)
        if match is None:
            return None, {"sums-malformed"}
        try:
            path = match.group(2).decode("utf-8")
        except UnicodeDecodeError:
            return None, {"sums-malformed"}
        path = path[2:] if path.startswith("./") else path
        if unsafe(path) or path in entries:
            codes.add("path-unsafe")
            continue
        entries[path] = match.group(1).decode("ascii")
    return entries, codes


def present(directory):
    found, linked = set(), False
    for root, dirs, files in os.walk(directory):
        for name in dirs + files:
            full = os.path.join(root, name)
            if os.path.islink(full):
                linked = True
        for name in files:
            full = os.path.join(root, name)
            if os.path.islink(full):
                continue
            rel = os.path.relpath(full, directory).replace(os.sep, "/")
            if rel != SUMS:
                found.add(rel)
    return found, linked


def header_time(header):
    return int.from_bytes(header[68:72], "little")


def block_id(header):
    return hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()


def pointer(document, ptr):
    if not ptr.startswith("/"):
        raise KeyError(ptr)
    for token in ptr[1:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(document, dict) and token in document:
            document = document[token]
        elif isinstance(document, list) and token.isdigit() and int(token) < len(document):
            document = document[int(token)]
        else:
            raise KeyError(ptr)
    return document


def held_header(binding):
    block = binding.get("block")
    if not isinstance(block, dict) or type(block.get("height")) is not int:
        return None
    try:
        header = bytes.fromhex(str(block.get("header")))
    except ValueError:
        return None
    if len(header) != 80 or block_id(header) != block.get("id"):
        return None
    return block["height"], header


def subject_integer(subject, ptr):
    try:
        value = pointer(json.loads(subject), ptr)
    except (ValueError, KeyError):
        return None
    return value if type(value) is int else None


def bitcoin_attestations(proof, subject):
    try:
        found = []
        for message, kind, payload in ots_attestations(proof, hashlib.sha256(subject).digest()):
            if kind == OTS_BITCOIN:
                reader = Reader(payload)
                found.append((reader.varuint(), message))
                if reader.at != len(payload):
                    return None
        return found
    except ValueError:
        return None


def ots_digest(proof):
    head = len(OTS_MAGIC)
    if (not proof.startswith(OTS_MAGIC) or len(proof) < head + 34
            or proof[head] != OTS_VERSION or proof[head + 1] != OTS_SHA256):
        return None
    return proof[head + 2:head + 34].hex()


def anchor_codes(binding, proof, subject):
    held = held_header(binding)
    heights = bitcoin_attestations(proof, subject)
    if held is None or heights is None:
        return {"binding-malformed"}
    height, header = held
    codes = set()
    if (height, header[36:68]) not in heights:
        codes.add("anchor-mismatch")
    for key, code in (("after", "anchor-not-after-seen"), ("statedTime", "stated-after-anchor")):
        if key not in binding:
            continue
        value = subject_integer(subject, str(binding[key]))
        if value is None:
            return {"binding-malformed"}
        if key == "after" and value >= height:
            codes.add(code)
        if key == "statedTime" and value > header_time(header) + OTS_TOLERANCE:
            codes.add(code)
    return codes


def check_binding(directory, binding, listed):
    proof, subject = binding.get("proof"), binding.get("subject")
    if (binding.get("type") not in (BINDING_OTS, BINDING_BTC) or proof not in listed
            or subject not in listed
            or not os.path.isfile(os.path.join(directory, str(proof)))
            or not os.path.isfile(os.path.join(directory, str(subject)))):
        return {"binding-malformed"}
    proof_bytes = open(os.path.join(directory, str(proof)), "rb").read()
    subject_bytes = open(os.path.join(directory, str(subject)), "rb").read()
    committed = ots_digest(proof_bytes)
    if committed is None:
        return {"binding-malformed"}
    if committed != sha256(subject_bytes):
        return {"binding-mismatch"}
    if binding["type"] == BINDING_BTC:
        return anchor_codes(binding, proof_bytes, subject_bytes)
    return set()


def check_set(directory, spec):
    sums = os.path.join(directory, SUMS)
    if not os.path.isfile(sums) or os.path.islink(sums):
        return ["sums-missing"]
    data = open(sums, "rb").read()
    codes = set()
    pin = spec.get("pin")
    if pin is not None and sha256(data) != pin:
        codes.add("sums-unpinned")
    listed, parse_codes = parse_sums(data)
    codes |= parse_codes
    if listed is None:
        return sorted(codes)
    found, linked = present(directory)
    if linked:
        codes.add("path-unsafe")
    for path, digest in listed.items():
        if path not in found:
            codes.add("file-missing")
        elif sha256(open(os.path.join(directory, path), "rb").read()) != digest:
            codes.add("digest-mismatch")
    if found - set(listed):
        codes.add("file-unlisted")
    for binding in spec.get("bindings") or []:
        codes |= check_binding(directory, binding, listed)
    return sorted(codes)


def main(argv):
    spec, rest = {}, []
    i = 1
    while i < len(argv):
        if argv[i] == "--spec" and i + 1 < len(argv):
            spec = json.load(open(argv[i + 1], "rb"))
            i += 2
            continue
        if not argv[i].startswith("--"):
            rest.append(argv[i])
        i += 1
    if not rest:
        return 2
    directory = rest[-1]
    if not os.path.isdir(directory):
        print(json.dumps({"decision": "failed", "reason": "set-missing", "reasons": ["set-missing"]}))
        return 2
    codes = check_set(directory, spec)
    verdict = "failed" if codes else "verified"
    print(json.dumps({"decision": verdict, "reason": codes[0] if codes else None,
                      "reasons": codes}, sort_keys=True))
    return 1 if codes else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
