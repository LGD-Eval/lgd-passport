#!/usr/bin/env python3
"""AI Agent Action v0.1 (#588 @ a5dd509) conformance reader.

Checks a Statement and, where the corpus carries one, the JSONL sidecar its
chain hash is taken over: JCS canonical bytes, safe integers, string
well-formedness, chain walk, genesis/break rooting, checkpoints and the
content digest a statement carries.

    python aia_verify.py <statement.json> [--profile NAME]
"""
import hashlib
import json
import os
import re
import struct
import sys

import jcs_strict as jcs

PTYPE = "https://in-toto.io/attestation/ai-agent-action/v0.1"
STYPE = "https://in-toto.io/Statement/v1"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
TYPES = ("tool_call", "checkpoint", "chain_break")
PROFILES = {"conflicted": None, "default": "permitted",
            "compromised-attestor-resistant": "forbidden"}


def ishex(v):
    return isinstance(v, str) and bool(HEX64.match(v))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def string_ok(s):
    for ch in s:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            return False
    return True


def strings_ok(v):
    if isinstance(v, dict):
        return all(string_ok(k) and strings_ok(x) for k, x in v.items())
    if isinstance(v, list):
        return all(strings_ok(x) for x in v)
    if isinstance(v, str):
        return string_ok(v)
    return True


def squeeze(b):
    """Drop JSON whitespace outside strings, byte for byte."""
    out, i, n = [], 0, len(b)
    instr = esc = False
    while i < n:
        c = b[i:i + 1]
        if instr:
            out.append(c)
            if esc:
                esc = False
            elif c == b"\\":
                esc = True
            elif c == b'"':
                instr = False
        else:
            if c == b'"':
                instr = True
                out.append(c)
            elif c in b" \t\r\n":
                pass
            else:
                out.append(c)
        i += 1
    return b"".join(out)


def depth_of(v, d=1):
    if isinstance(v, dict):
        return max([d] + [depth_of(x, d + 1) for x in v.values()])
    if isinstance(v, list):
        return max([d] + [depth_of(x, d + 1) for x in v])
    return 0


def es_number(x):
    """ECMAScript Number::toString, which RFC 8785 section 3.2.2.3 adopts."""
    if x == 0:
        return "0"
    neg = x < 0
    r = repr(abs(x))
    if "e" in r:
        mant, e = re.split("[eE]", r)
        e = int(e)
        s = mant.replace(".", "").rstrip("0")
        n = e + 1
    else:
        ip, _, fp = r.partition(".")
        s = (ip + fp).lstrip("0") or "0"
        n = len(ip.lstrip("0"))
        s = s.rstrip("0")
        if not s:
            return "0"
    k = len(s)
    if k <= n <= 21:
        out = s + "0" * (n - k)
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + s
    else:
        out = s[0] + ("." + s[1:] if k > 1 else "") + "e" + ("+" if n - 1 >= 0 else "-") + str(abs(n - 1))
    return ("-" if neg else "") + out


class Reader:
    def __init__(self, stmt, records_path=None, profile=None):
        self.stmt = stmt
        self.records_path = records_path
        self.profile = profile
        self.codes = []

    def bad(self, code):
        if code not in self.codes:
            self.codes.append(code)

    # ---------- statement ----------
    def run(self):
        st = self.stmt
        if not isinstance(st, dict):
            self.bad("statement-malformed")
            return self.report()
        if st.get("_type") != STYPE or st.get("predicateType") != PTYPE:
            self.bad("statement-malformed")
        subj = st.get("subject")
        if not isinstance(subj, list) or len(subj) != 1 or \
                not ishex((subj[0].get("digest") or {}).get("sha256") if isinstance(subj[0], dict) else None):
            self.bad("subject-cardinality")
        self.root_claimed = subj[0]["digest"]["sha256"] if isinstance(subj, list) and subj and \
            isinstance(subj[0], dict) else None
        pred = st.get("predicate")
        if not isinstance(pred, dict):
            self.bad("statement-malformed")
            return self.report()
        self.pred = pred
        obj = pred.get("action")
        if not isinstance(obj, dict) or obj.get("type") not in TYPES:
            self.bad("statement-malformed")
            return self.report()
        self.type = obj.get("type")
        self.action = obj
        if not isinstance(obj.get("timestamp"), str):
            self.bad("statement-malformed")
        if self.type == "tool_call":
            for m in ("method", "toolName", "durationMs", "success"):
                if m not in obj:
                    self.bad("statement-malformed")
            if not (isinstance(obj.get("durationMs"), int) and not isinstance(obj.get("durationMs"), bool)):
                self.bad("non-integer-in-signed-field")
            if obj.get("protocol") != "mcp":
                self.bad("protocol-vocabulary")
            chain = pred.get("chain")
            if not isinstance(chain, dict) or "previousHash" not in chain:
                self.bad("chain-missing")
            else:
                self.check_prevhash(chain.get("previousHash"))
        if self.type == "checkpoint":
            chain, cp = pred.get("chain"), pred.get("checkpoint")
            if not isinstance(cp, dict) or "previousHash" not in cp:
                self.bad("statement-malformed")
            elif isinstance(chain, dict) and chain.get("previousHash") != cp.get("previousHash"):
                self.bad("checkpoint-not-linked")
        if self.type == "chain_break":
            cb = pred.get("chainBreak")
            if not isinstance(cb, dict):
                self.bad("statement-malformed")
                return self.report()
            for m in ("priorHead", "priorSequence", "priorRecordCount"):
                if m not in cb:
                    self.bad("statement-malformed")
            chain = pred.get("chain")
            if cb.get("priorHead") is None:
                if isinstance(chain, dict):
                    self.bad("break-chain-present")
            else:
                if not ishex(cb.get("priorHead")):
                    self.bad("previoushash-not-canonical")
                if not isinstance(chain, dict) or chain.get("previousHash") != cb.get("priorHead"):
                    self.bad("chain-missing")
        ext = pred.get("extensions")
        if isinstance(ext, dict):
            for k in ext:
                if any(ord(c) >= 0x10000 for c in k):
                    self.bad("non-bmp-member-name")
        self.check_content_digest()
        self.check_response_digest()
        self.check_records()
        return self.report()

    def check_prevhash(self, v):
        if not isinstance(v, str) or not (v == "genesis" or ishex(v)):
            self.bad("previoushash-not-canonical")

    def check_content_digest(self):
        cd = self.pred.get("contentDigest")
        name = self.action.get("toolName")
        if not isinstance(cd, dict) or not isinstance(name, str):
            return
        m = re.match(r"^canonicalize_([0-9a-f]{16})$", name)
        if not m:
            return
        try:
            x = struct.unpack(">d", bytes.fromhex(m.group(1)))[0]
            pre = b'{"value":' + es_number(x).encode() + b"}"
        except Exception:
            self.bad("content-digest-mismatch")
            return
        req = ((cd.get("request") or {}).get("sha256"))
        if sha(pre) != req:
            self.bad("content-digest-mismatch")

    def check_response_digest(self):
        """A response digest must cover a result or an error member, never the
        member that is not there: a digest over null is the absence itself."""
        cd = self.pred.get("contentDigest")
        if not isinstance(cd, dict) or self.action.get("success") is not False:
            return
        resp = (cd.get("response") or {}).get("sha256")
        if resp == sha(b"null"):
            self.bad("content-digest-mismatch")

    # ---------- records ----------
    def check_records(self):
        path = self.records_path
        if not path or not os.path.exists(path):
            return
        raw = open(path, "rb").read().splitlines()
        recs, hashes = [], []
        for i, line in enumerate(raw):
            if not line.strip():
                continue
            try:
                obj = jcs.loads_strict(line)
            except jcs.Malformed as e:
                msg = str(e)
                if "duplicate" in msg:
                    self.bad("duplicate-member")
                elif "float" in msg:
                    self.bad("non-integer-in-signed-field")
                elif "safe range" in msg:
                    self.bad("unsafe-integer")
                elif "surrogate" in msg:
                    self.bad("ill-formed-string")
                else:
                    self.bad("noncanonical-bytes")
                continue
            if not strings_ok(obj):
                self.bad("ill-formed-string")
                continue
            if depth_of(obj) > 128:
                self.bad("depth-exceeded")
            ext = obj.get("extensions")
            nonbmp = isinstance(ext, dict) and any(any(ord(c) >= 0x10000 for c in k) for k in ext)
            if nonbmp:
                self.bad("non-bmp-member-name")
                continue
            try:
                canon = jcs.dumps(obj).encode()
            except (jcs.Malformed, UnicodeEncodeError):
                self.bad("noncanonical-bytes")
                canon = None
            if canon is not None and canon != line:
                # whitespace is a transcription artefact; any other difference is
                # a serializer that does not write JCS (ordering, escaping)
                if squeeze(line) != line:
                    self.bad("noncanonical-bytes")
                else:
                    self.bad("chain-hash-mismatch")
            att = obj.get("attestation")
            if att is not None and not (isinstance(att, str) and re.match(r"^([0-9a-f]{64}|[0-9a-f]{128})$", att)):
                self.bad("attestation-encoding")
            recs.append(obj)
            hashes.append(sha(line))
        self.records = recs
        self.hashes = hashes
        if not recs:
            return
        ids = [r.get("id") for r in recs]
        if len(set(map(str, ids))) != len(ids):
            self.bad("duplicate-id")
        prevs = []
        for r in recs:
            ph = r.get("previousHash")
            if r.get("type") == "chain_break":
                ph = r.get("priorHead")
            prevs.append(ph)
            if ph is not None and ph != "genesis" and not ishex(ph):
                self.bad("previoushash-not-canonical")
            if r.get("type") not in TYPES:
                self.bad("record-type-unknown")
        genesis = [i for i, p in enumerate(prevs) if p == "genesis"]
        if len(genesis) > 1:
            self.bad("duplicate-genesis")
        # injectivity: one record per previousHash
        seen = {}
        for i, p in enumerate(prevs):
            if p is None or p == "genesis" or len(genesis) > 1:
                continue
            if p in seen:
                if "checkpoint" in (recs[i].get("type"), recs[seen[p]].get("type")):
                    self.bad("checkpoint-not-linked")
                else:
                    self.bad("chain-fork")
            seen[p] = i
        # strict walk from the first record
        cur = 0
        for i in range(1, len(recs)):
            if prevs[i] != hashes[cur]:
                if not self.codes:
                    self.bad("chain-walk-broken")
                break
            cur = i
        self.chain_head = hashes[cur]
        # rooting
        first = recs[0]
        self.root = hashes[0]
        if not (prevs[0] == "genesis" or (first.get("type") == "chain_break" and prevs[0] is None)):
            self.bad("subject-not-chain-root")
        if self.root_claimed and self.root_claimed != self.root:
            if first.get("type") == "chain_break" and prevs[0] is None:
                self.bad("break-rooted-foreign-identifier")
            else:
                self.bad("subject-not-chain-root")
        # profile
        if self.profile and PROFILES.get(self.profile) == "forbidden" and first.get("type") == "chain_break" \
                and prevs[0] is None:
            self.bad("null-priorhead-forbidden")
        # statement mirrors the last record
        last = recs[-1]
        for a, b in (("type", "type"), ("toolName", "toolName"),
                     ("durationMs", "durationMs"), ("success", "success")):
            if self.type == "tool_call" and a in self.action and last.get(b) != self.action.get(a):
                self.bad("statement-record-mismatch")
        if self.type == "tool_call":
            ph = last.get("previousHash")
            if (self.pred.get("chain") or {}).get("previousHash") != ph:
                self.bad("statement-record-mismatch")

    def report(self):
        valid = not self.codes
        out = {"verdict": "valid" if valid else "invalid", "codes": self.codes}
        return out


def main(argv):
    path = argv[0]
    profile = None
    if "--profile" in argv:
        profile = argv[argv.index("--profile") + 1]
    try:
        st = jcs.loads_strict(open(path, "rb").read())
    except jcs.Malformed as e:
        msg = str(e)
        code = "duplicate-member" if "duplicate" in msg else \
            "unsafe-integer" if "safe range" in msg else \
            "non-integer-in-signed-field" if "float" in msg else \
            "ill-formed-string" if "surrogate" in msg else "statement-malformed"
        print(json.dumps({"verdict": "invalid", "codes": [code]}))
        return 1
    if depth_of(st) > 128:
        print(json.dumps({"verdict": "invalid", "codes": ["depth-exceeded"]}))
        return 1
    if not strings_ok(st):
        print(json.dumps({"verdict": "invalid", "codes": ["ill-formed-string"]}))
        return 1
    base = os.path.basename(path)
    rid = base[:-5] if base.endswith(".json") else base
    recs = os.path.join(os.path.dirname(os.path.dirname(path)), "records", rid + ".jsonl")
    out = Reader(st, recs if os.path.exists(recs) else None, profile).run()
    print(json.dumps(out))
    return 0 if out["verdict"] == "valid" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
