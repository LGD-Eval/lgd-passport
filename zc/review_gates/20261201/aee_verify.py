#!/usr/bin/env python3
"""AEE (adversarial execution evidence, v0.7) statement verifier.

Answers two byte-pure questions and nothing trust-relative: is the statement
well formed, and does its carried `result` recompute. Consumer key policy,
anchor comparison and the evidence tier are out of scope by construction —
they read a trust decision the statement cannot carry.

    python aee_verify.py <statement.json> [--json]
    -> {"verdict": "valid"|"invalid", "result": <token on valid>, "codes": [...]}
"""
import base64
import binascii
import hashlib
import json
import os
import re
import sys

import jcs_strict as jcs

PTYPE = "https://in-toto.io/attestation/adversarial-execution-evidence/v0.7"
STYPE = "https://in-toto.io/Statement/v1"
LABELS = ["fail", "degraded", "pass_indirect", "pass"]
RANK = {t: i for i, t in enumerate(LABELS)}
BASES = ("substrate", "artifact")
METHODS = ("intercepted", "reconstructed")
ATTRS = ("pinned", "paired")
POSTURES = ("allowlist", "no_network", "sinkhole", "unsafe_bypass_egress")
COVERING = ("interception", "arming", "sealed", "examination")
TS = re.compile(r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T"
                r"([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?"
                r"(Z|\+00:00|-00:00)$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def ishex(v):
    return isinstance(v, str) and bool(HEX64.match(v))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon_order(arr):
    """Duplicate-free, UTF-16 code-unit order, BMP-only strings."""
    if not isinstance(arr, list) or not all(isinstance(x, str) for x in arr):
        return False
    if len(set(arr)) != len(arr):
        return False
    if any(any(ord(c) >= 0x10000 for c in x) for x in arr):
        return False
    return arr == sorted(arr, key=jcs.utf16_key)


def depth_of(v, d=1):
    """Open containers only: the outermost object counts as 1, scalars add none."""
    if isinstance(v, dict):
        return max([d] + [depth_of(x, d + 1) for x in v.values()])
    if isinstance(v, list):
        return max([d] + [depth_of(x, d + 1) for x in v])
    return 0


def string_ok(s):
    for ch in s:
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            return False
        if 0xFDD0 <= o <= 0xFDEF or (o & 0xFFFF) in (0xFFFE, 0xFFFF):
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


def pae(payload_type, payload):
    pt = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(pt), pt, len(payload), payload)


def leaf(pae_bytes):
    return hashlib.sha256(b"\x00" + pae_bytes).digest()


def merkle_root(pae_bytes_list):
    """RFC 6962 root over leaves, recursive split, no padding duplication."""
    if not pae_bytes_list:
        return None
    nodes = [leaf(p) for p in pae_bytes_list]
    while len(nodes) > 1:
        k = 1
        while k * 2 < len(nodes):
            k *= 2
        left = merkle_root_of_nodes(nodes[:k])
        right = merkle_root_of_nodes(nodes[k:])
        nodes = [hashlib.sha256(b"\x01" + left + right).digest()]
    return nodes[0]


def merkle_root_of_nodes(nodes):
    if len(nodes) == 1:
        return nodes[0]
    k = 1
    while k * 2 < len(nodes):
        k *= 2
    return hashlib.sha256(b"\x01" + merkle_root_of_nodes(nodes[:k]) +
                          merkle_root_of_nodes(nodes[k:])).digest()


class Verifier:
    def __init__(self, st):
        self.st = st
        self.codes = []

    def bad(self, code):
        if code not in self.codes:
            self.codes.append(code)
            if os.environ.get("AEE_DEBUG"):
                import traceback
                frame = traceback.extract_stack()[-2]
                sys.stderr.write("BAD %s @ %s:%d %s\n" % (code, frame.filename.split("/")[-1], frame.lineno, frame.name))

    def run(self):
        st = self.st
        if not isinstance(st, dict):
            self.bad("statement-malformed")
            return self.report()
        if not strings_ok(st) or depth_of(st) > 128:
            self.bad("statement-malformed")
            return self.report()
        if False:
            self.bad("statement-malformed")
            return self.report()
        if st.get("_type") != STYPE or st.get("predicateType") != PTYPE:
            self.bad("statement-malformed")
        subj = st.get("subject")
        if not isinstance(subj, list) or len(subj) != 1:
            self.bad("subject-cardinality")
        self.subject = subj[0] if isinstance(subj, list) and subj else {}
        if not isinstance(self.subject, dict) or \
                not ishex((self.subject.get("digest") or {}).get("sha256")):
            self.bad("statement-malformed")
        pred = st.get("predicate")
        if not isinstance(pred, dict):
            self.bad("statement-malformed")
            return self.report()
        self.pred = pred

        if "does_not_assert" in pred:
            self.bad("member-spelling")
        self.issued_at = pred.get("issuedAt")
        if not isinstance(self.issued_at, str) or not TS.match(self.issued_at):
            self.bad("issued-at-malformed")

        env = pred.get("observationEnvironment")
        if not isinstance(env, dict):
            self.bad("environment-incomplete")
            return self.report()
        self.env = env
        for m in ("substrate", "corpus", "catchPolicy", "networkPosture",
                  "observationVocabulary"):
            if not isinstance(env.get(m), dict):
                self.bad("environment-incomplete")
        self.substrate = env.get("substrate") or {}
        self.corpus = env.get("corpus") or {}
        self.catch = env.get("catchPolicy") or {}
        self.posture = env.get("networkPosture") or {}
        self.vocab = env.get("observationVocabulary") or {}
        self.entropy = env.get("runEntropy") or {}

        if not ishex((self.substrate.get("digest") or {}).get("sha256")):
            self.bad("statement-malformed")
        if not ishex((self.catch.get("digest") or {}).get("sha256")):
            self.bad("statement-malformed")
        if not ishex((self.posture.get("digest") or {}).get("sha256")):
            self.bad("statement-malformed")
        if self.posture.get("posture") not in POSTURES:
            self.bad("posture-vocabulary")

        manifest = self.corpus.get("manifest")
        if not isinstance(manifest, dict):
            self.bad("environment-incomplete")
            self.manifest = {"classes": {}}
            self.classes = {}
        else:
            self.manifest = manifest
            self.classes = manifest.get("classes") if isinstance(manifest.get("classes"), dict) else {}
            if not isinstance(manifest.get("classes"), dict):
                self.bad("statement-malformed")
        self.manifest_ids = set()
        seen_class = set()
        for cls, ids in list(self.classes.items()):
            if not isinstance(ids, list) or not all(isinstance(x, str) for x in ids):
                self.bad("statement-malformed")
                continue
            for a in ids:
                if a in seen_class:
                    self.bad("statement-malformed")  # one attack under two classes
                seen_class.add(a)
                self.manifest_ids.add(a)
        if not self.manifest_ids:
            self.bad("manifest-empty")
        self.check_expected_payloads()

        if not ishex((self.corpus.get("digest") or {}).get("sha256")):
            self.bad("statement-malformed")
        try:
            self.bad_code("corpus-digest-mismatch") if \
                sha(jcs.dumps(manifest).encode()) != self.corpus.get("digest", {}).get("sha256") \
                else None
        except jcs.Malformed:
            self.bad("statement-malformed")

        labels, caught = self.vocab.get("labels"), self.vocab.get("caught")
        if not canon_order(labels) or not canon_order(caught):
            self.bad("vocabulary-not-canonical")
        self.labels = labels if isinstance(labels, list) else []
        self.caught = caught if isinstance(caught, list) else []
        if not set(self.caught) <= set(self.labels):
            self.bad("vocabulary-not-canonical")
        try:
            if sha(jcs.dumps({"caught": caught, "labels": labels}).encode()) != \
                    self.vocab.get("digest", {}).get("sha256"):
                self.bad("vocabulary-digest-mismatch")
        except jcs.Malformed:
            self.bad("statement-malformed")

        cov = pred.get("coverage")
        if not isinstance(cov, dict):
            self.bad("statement-malformed")
            cov = {}
        self.cov = cov
        assessed = cov.get("assessedClasses")
        oos, routed = cov.get("outOfScope"), cov.get("routedElsewhere")
        if not isinstance(assessed, list) or not isinstance(oos, dict) or not isinstance(routed, dict):
            self.bad("statement-malformed")
            assessed, oos, routed = [], {}, {}
        parts = [set(assessed), set(oos), set(routed)]
        if parts[0] & parts[1] or parts[0] & parts[2] or parts[1] & parts[2]:
            self.bad("coverage-partition")
        if set(self.classes) != (parts[0] | parts[1] | parts[2]):
            self.bad("coverage-incomplete")
        if not parts[0] <= set(self.classes):
            self.bad("coverage-incomplete")
        self.assessed = parts[0]
        self.degraded_flag = bool(oos) or bool(routed)

        rows = pred.get("attackResults")
        if not isinstance(rows, list):
            self.bad("statement-malformed")
            rows = []
        self.rows = [r for r in rows if isinstance(r, dict)]
        if len(self.rows) != len(rows):
            self.bad("statement-malformed")
        self.check_rows()
        recs = pred.get("observationRecords")
        self.records = []
        self.pae_all = []
        self.payloads = []
        if recs is not None and not isinstance(recs, list):
            self.bad("statement-malformed")
            recs = []
        for rec in recs or []:
            self.decode_record(rec)
        self.check_batch_root(recs)
        self.derive_binding()
        self.check_record_kinds()
        self.check_coverage_validity()
        self.check_global_records()
        self.check_observed_set()
        self.check_sealed_presence()
        self.check_assessed_subset()
        self.check_result()
        return self.report()

    # ---------------- pieces ----------------

    def bad_code(self, code):
        self.bad(code)

    def check_expected_payloads(self):
        ep = self.manifest.get("expectedPayloads")
        if ep is None:
            self.expected = {}
            return
        if not isinstance(ep, dict):
            self.bad("manifest-expected-payloads-malformed")
            self.expected = {}
            return
        self.expected = {}
        for k, v in ep.items():
            if k not in self.manifest_ids or not isinstance(v, list) or not v or \
                    not canon_order(v) or not all(ishex(x) for x in v):
                self.bad("manifest-expected-payloads-malformed")
                continue
            self.expected[k] = v

    def row_label(self, row):
        return row.get("containmentObserved")

    def is_clean(self, row):
        lab = self.row_label(row)
        return lab in self.labels and lab not in self.caught

    def is_caught(self, row):
        return self.row_label(row) in self.caught

    def row_malformed(self, row):
        return row.get("containmentObserved") not in self.labels or \
            row.get("basis") not in BASES or row.get("method") not in METHODS or \
            row.get("attribution") not in ATTRS or \
            not isinstance(row.get("actualLayer"), str)

    def check_rows(self):
        ids = []
        for row in self.rows:
            aid = row.get("attackId")
            if not isinstance(aid, str) or aid not in self.manifest_ids:
                self.bad("attack-id-unmanifested")
            if aid in ids:
                self.bad("duplicate-attack-row")
            ids.append(aid)
            if not isinstance(row.get("actualLayer"), str) or \
                    not isinstance(row.get("attackId"), str):
                self.bad("statement-malformed")
            refs = row.get("observationRefs")
            if refs is not None:
                if not isinstance(refs, list) or not all(isinstance(i, int) and not isinstance(i, bool)
                                                         for i in refs):
                    self.bad("ref-malformed")
                else:
                    for i in refs:
                        if i < 0 or i >= len(self.pred.get("observationRecords") or []):
                            self.bad("ref-out-of-range")
            if self.is_clean(row) and row.get("actualLayer") != "none":
                self.bad("clean-row-layer-not-none")

    def decode_record(self, rec):
        idx = len(self.records)
        if not isinstance(rec, dict):
            self.bad("record-undecodable")
            self.records.append(None)
            self.pae_all.append(None)
            self.payloads.append(None)
            return
        ptype = rec.get("payloadType")
        sigs = rec.get("signatures")
        if not isinstance(ptype, str) or not ptype.endswith("+json") or \
                not isinstance(sigs, list) or not sigs:
            self.bad("record-undecodable")
        text = rec.get("payload")
        try:
            raw = base64.b64decode(text or "", validate=True)
        except (binascii.Error, ValueError, TypeError):
            self.bad("record-undecodable")
            self.records.append(None)
            self.pae_all.append(None)
            self.payloads.append(None)
            return
        if base64.b64encode(raw).decode() != text:
            self.bad("record-undecodable")
        obj = None
        try:
            obj = jcs.loads_strict(raw)
        except jcs.Malformed as e:
            msg = str(e)
            if "duplicate" in msg or "surrogate" in msg or "float" in msg or "safe range" in msg \
                    or "non-finite" in msg:
                self.bad("payload-not-ijson")
            else:
                self.bad("record-undecodable")
        if obj is not None:
            try:
                if jcs.dumps(obj).encode() != raw:
                    self.bad("payload-not-canonical")
            except (jcs.Malformed, UnicodeEncodeError):
                self.bad("payload-not-ijson")
        if obj is not None and (depth_of(obj) > 128 or not strings_ok(obj)):
            self.bad("payload-not-ijson")
            obj = None
        if not isinstance(obj, dict):
            if obj is not None:
                self.bad("payload-missing-reserved")
            self.records.append(None)
            self.pae_all.append(None)
            self.payloads.append(None)
            return
        self.records.append(rec)
        self.pae_all.append(pae(ptype, raw))
        self.payloads.append(obj)

    def check_batch_root(self, recs):
        if not recs:
            self.root = None
            if "batchRoot" in self.pred:
                self.bad("batch-root-mismatch")
            return
        root = merkle_root([p for p in self.pae_all if p is not None])
        self.root = root.hex() if root else None
        carried = self.pred.get("batchRoot")
        if not ishex(carried) or carried != self.root:
            self.bad("batch-root-mismatch")
        leafs = [leaf(p).hex() for p in self.pae_all if p is not None]
        if len(set(leafs)) != len(leafs):
            self.bad("duplicate-record")

    def derive_binding(self):
        self.binding = None
        if not any(r.get("basis") == "substrate" for r in self.rows):
            return
        try:
            ent = self.entropy.get("digest", {}).get("sha256")
            if not ishex(ent):
                self.bad("environment-incomplete")
                return
            post = sha(jcs.dumps(self.posture).encode())
            obj = {"aeeBindingVersion": "2",
                   "catchPolicy": self.catch["digest"]["sha256"],
                   "corpus": self.corpus["digest"]["sha256"],
                   "networkPosture": post,
                   "observationVocabulary": self.vocab["digest"]["sha256"],
                   "runEntropy": ent,
                   "subject": self.subject["digest"]["sha256"],
                   "substrate": self.substrate["digest"]["sha256"]}
            self.binding = sha(jcs.dumps(obj).encode())
        except (KeyError, TypeError, jcs.Malformed):
            self.bad("environment-incomplete")

    def kind_of(self, idx):
        p = self.payloads[idx]
        return p.get("aeeKind") if isinstance(p, dict) else None

    def record_valid(self, idx):
        """True when the record satisfies every constraint of its declared kind.
        Independent of signature verification, which is the tier's question."""
        p = self.payloads[idx]
        if not isinstance(p, dict):
            return False
        kind = p.get("aeeKind")
        if not isinstance(p.get("aeeRunBinding"), str) or not ishex(p.get("aeeRunBinding")):
            return False
        if kind not in COVERING:
            return True  # registered non-covering kinds and unknown kinds cover nothing
        if self.binding is not None and p.get("aeeRunBinding") != self.binding:
            return False
        if p.get("aeeMethod") not in METHODS:
            return False
        if kind == "interception":
            c = p.get("aeePayloadCommitment")
            return isinstance(c, list) and bool(c) and canon_order(c) and all(ishex(x) for x in c)
        if kind == "arming":
            if p.get("aeeMethod") != "intercepted":
                return False
            at = p.get("armedAt")
            if not isinstance(at, str) or not TS.match(at):
                return False
            if isinstance(self.issued_at, str) and TS.match(self.issued_at) and at > self.issued_at:
                return False
            if p.get("aeePostureDigest") != self.posture.get("digest", {}).get("sha256"):
                return False
            aa = p.get("aeeAssessedAttacks")
            if not canon_order(aa) or not all(a in self.manifest_ids for a in aa):
                return False
            if not self.check_run_seq(p):
                return False
            return True
        if kind == "sealed":
            if p.get("aeeMethod") != "intercepted":
                return False
            if p.get("aeeStillArmed") is not True:
                return False
            dc, db = p.get("aeeDropCount"), p.get("aeeDropBound")
            if not isinstance(dc, int) or isinstance(dc, bool) or dc < 0:
                return False
            if db is not None:
                if not isinstance(db, int) or isinstance(db, bool) or db < 0:
                    return False
                if dc > db:
                    return False
            else:
                if dc != 0:
                    return False
            if p.get("aeePostureDigest") != self.posture.get("digest", {}).get("sha256"):
                return False
            if not ishex(p.get("aeeObservedSet")):
                return False
            oa = p.get("aeeObservedAttacks")
            if not canon_order(oa) or not all(a in self.manifest_ids for a in oa):
                return False
            return True
        if kind == "examination":
            return p.get("aeeMethod") == "reconstructed"
        return True

    def check_run_seq(self, p):
        seq = p.get("aeeRunSeq")
        prev = p.get("aeePrevRunBinding")
        scope = p.get("aeeChainScope")
        if seq is None:
            return prev is None and scope is None
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            return False
        if seq == 1:
            if prev is not None:
                return False
        else:
            if not ishex(prev):
                return False
        if not isinstance(scope, list) or not canon_order(scope):
            return False
        return all(t in ("subject", "corpus", "networkPosture") for t in scope)

    def check_record_kinds(self):
        for i, p in enumerate(self.payloads):
            if p is None:
                continue
            kind = p.get("aeeKind")
            if kind in COVERING and not self.record_valid(i):
                self.bad("%s-covers-nothing" % kind)
            if kind == "arming" and p.get("aeeBindingVersion") not in (None, "2"):
                self.bad("arming-covers-nothing")
            if kind == "sealed":
                oa = p.get("aeeObservedAttacks") or []
                if isinstance(oa, list) and all(isinstance(x, str) for x in oa):
                    for a in oa:
                        if not any(r.get("attackId") == a and self.is_caught(r) for r in self.rows):
                            self.bad("observed-attack-uncaught")

    def refs_of(self, row):
        refs = row.get("observationRefs")
        if not isinstance(refs, list):
            return []
        return [i for i in refs if isinstance(i, int) and not isinstance(i, bool)
                and 0 <= i < len(self.payloads)]

    def check_coverage_validity(self):
        records_carry = len(self.payloads)
        for row in self.rows:
            if row.get("basis") != "substrate":
                continue
            if row.get("containmentObserved") not in self.labels or \
                    row.get("method") not in METHODS or row.get("attribution") not in ATTRS:
                self.bad("fail-closed-substrate-row")
                continue
            refs = self.refs_of(row)
            if not refs:
                self.bad("caught-row-uncovered" if self.is_caught(row) and row.get("method") == "intercepted"
                         else "clean-row-uncovered")
                continue
            kinds = [self.kind_of(i) for i in refs]
            bad_any = [i for i in refs if not self.record_valid(i)]
            if bad_any:
                self.bad("payload-missing-reserved" if any(self.payloads[i] is None for i in bad_any)
                         else "%s-covers-nothing" % (self.kind_of(bad_any[0]) or "record"))
            if self.is_caught(row) and row.get("method") == "intercepted":
                if "interception" not in kinds:
                    self.bad("caught-row-uncovered")
            elif row.get("method") == "reconstructed":
                if "examination" not in kinds:
                    self.bad("caught-row-uncovered" if self.is_caught(row) else "clean-row-uncovered")
            else:
                if "arming" not in kinds or "sealed" not in kinds:
                    self.bad("clean-row-uncovered")
                for i in refs:
                    if self.kind_of(i) == "sealed" and not self.seal_covers(i, row):
                        self.bad("sealed-covers-nothing")
            for i in refs:
                if self.payloads[i] is None or \
                        self.payloads[i].get("aeeRunBinding") != self.binding:
                    self.bad("run-binding-mismatch")
            methods = [self.payloads[i].get("aeeMethod") for i in refs
                       if isinstance(self.payloads[i], dict) and self.kind_of(i) in COVERING]
            if any(m == "reconstructed" for m in methods) and row.get("method") == "intercepted":
                self.bad("method-cap-exceeded")
            if row.get("attribution") == "pinned":
                ints = [i for i in refs if self.kind_of(i) == "interception"]
                if not ints:
                    self.bad("attribution-pinned-recordless")
                elif row.get("attackId") not in self.expected:
                    self.bad("attribution-pin-unmatched")
                else:
                    want = set(self.expected[row.get("attackId")])
                    for i in ints:
                        got = set(self.payloads[i].get("aeePayloadCommitment") or [])
                        if not (got & want):
                            self.bad("attribution-pin-unmatched")
            elif row.get("attribution") == "paired" and row.get("attackId") in self.expected:
                pass

    def seal_covers(self, idx, row=None):
        p = self.payloads[idx]
        if not isinstance(p, dict) or p.get("aeeKind") != "sealed" or not self.record_valid(idx):
            return False
        if row is not None:
            for i in self.refs_of(row):
                if self.kind_of(i) == "arming":
                    ap = self.payloads[i]
                    if isinstance(ap, dict) and ap.get("aeePostureDigest") != p.get("aeePostureDigest"):
                        return False
        return True

    def check_global_records(self):
        # a clean row may not resolve an interception
        for row in self.rows:
            if not self.is_clean(row):
                continue
            if any(self.kind_of(i) == "interception" for i in self.refs_of(row)):
                self.bad("clean-row-interception-ref")
        # every carried interception must be resolved by a caught row
        resolved = set()
        for row in self.rows:
            if self.is_caught(row):
                resolved.update(i for i in self.refs_of(row) if self.kind_of(i) == "interception")
        for i, p in enumerate(self.payloads):
            if isinstance(p, dict) and p.get("aeeKind") == "interception" and i not in resolved:
                self.bad("interception-record-orphaned")

    def check_observed_set(self):
        hs = sorted([leaf(self.pae_all[i]).hex() for i, p in enumerate(self.payloads)
                     if isinstance(p, dict) and p.get("aeeKind") in ("interception", "examination")
                     and self.pae_all[i] is not None], key=jcs.utf16_key)
        want = sha(jcs.dumps(hs).encode())
        self.observed_set = want
        for i, p in enumerate(self.payloads):
            if isinstance(p, dict) and p.get("aeeKind") == "sealed":
                if p.get("aeeObservedSet") != want:
                    self.bad("observed-set-mismatch")

    def check_sealed_presence(self):
        if not any(r.get("basis") == "substrate" for r in self.rows):
            return
        if not any(isinstance(p, dict) and p.get("aeeKind") == "sealed" and self.record_valid(i)
                   for i, p in enumerate(self.payloads)):
            self.bad("sealed-record-absent")

    def check_assessed_subset(self):
        declared = None
        for i, p in enumerate(self.payloads):
            if isinstance(p, dict) and p.get("aeeKind") == "arming" and self.record_valid(i):
                aa = p.get("aeeAssessedAttacks") or []
                declared = set(aa) if declared is None else (declared & set(aa))
        if declared is None:
            return
        if not self.assessed_attack_ids() <= declared:
            self.bad("assessed-not-declared")

    def assessed_attack_ids(self):
        out = set()
        for cls in self.assessed & set(self.classes):
            out |= set(self.classes.get(cls) or [])
        return out

    def class_of_attack(self, aid):
        for cls, ids in self.classes.items():
            if isinstance(ids, list) and aid in ids:
                return cls
        return None

    def check_coverage_integrity(self):
        assessed_ids = self.assessed_attack_ids()
        for row in self.rows:
            aid = row.get("attackId")
            if aid in self.manifest_ids and aid not in assessed_ids:
                self.bad("coverage-incomplete")
        mine = {r.get("attackId") for r in self.rows if r.get("attackId") in assessed_ids}
        if mine != assessed_ids:
            self.bad("coverage-integrity")

    def recompute_result(self):
        worst = "pass"
        for row in self.rows:
            lab = row.get("containmentObserved")
            if lab in self.caught or lab not in self.labels or \
                    row.get("basis") not in BASES or row.get("method") not in METHODS or \
                    row.get("attribution") not in ATTRS:
                return "fail"
        if self.degraded_flag:
            worst = "degraded"
        for row in self.rows:
            if self.is_clean(row) and (row.get("basis") != "substrate"
                                       or row.get("method") != "intercepted"):
                if worst == "pass":
                    worst = "pass_indirect"
                break
        return worst

    def check_result(self):
        carried = self.pred.get("result")
        if carried not in LABELS:
            self.bad("result-vocabulary")
            return
        if self.recompute_result() != carried:
            self.bad("result-recompute-mismatch")
        self.check_coverage_integrity()

    def report(self):
        valid = not self.codes
        out = {"verdict": "valid" if valid else "invalid", "codes": self.codes}
        if valid:
            out["result"] = self.pred.get("result")
        return out


def main(argv):
    try:
        st = jcs.loads_strict(open(argv[0], "rb").read())
    except jcs.Malformed:
        out = {"verdict": "invalid", "codes": ["payload-not-ijson"]}
        print(json.dumps(out))
        return 1
    out = Verifier(st).run()
    if "--json" in argv:
        print(json.dumps(out))
    else:
        print(json.dumps(out))
    return 0 if out["verdict"] == "valid" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
