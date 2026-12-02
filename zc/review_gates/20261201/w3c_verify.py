#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""w3c-report-v01-conformance — judge one member of the W3C public-agent-
conformance corpus (report / agent-run-metrics / llm-context-discovery) and
answer with the verdict and the rejection rows, sorted.

Contract: `w3c_verify.py <vector.json> --json` prints
`{"verdict": "accept"|"reject", "rejects": [W3C-R-nnn ...], "cause": str|null}`.

Three specifications, one corpus, one answer. A member is a snapshot of what
one report says, what one Run object accounts, or what one discovery
publisher served and one consumer did; the rejection identifiers are minted by
the corpus and bound by digest to one sentence of each vendored text.

The report validator carries thirty-three rows over a five-state per-check
record, a roll-up whose counters are recomputed, a check-set digest under an
RFC 8785 numeric profile, and a carry-or-reference reading table. The Run
validator carries twenty-two rows; the discovery validator eleven.

Nothing is imported from the corpus's readers. Numbers keep the token they
were written as (``-0``, ``1e21``, ``0.0000001``), so a digest decides on the
exact value and a refusal names the value it was about.
"""
import argparse
import decimal
import hashlib
import json
import re
import sys

FORMAT = "public-agent-conformance/report/v0.1"
STATES = ("pass", "fail", "inconclusive", "not-exercised", "void")
VERDICT_STATES = ("pass", "fail")
NON_VERDICT_STATES = ("inconclusive", "not-exercised", "void")
CAUSES = ("not_applicable", "disabled_by_policy", "unsupported_input", "resource_exhausted",
          "failed", "unavailable", "out_of_scope", "withheld", "evidence-does-not-hold",
          "integrity-failure", "availability-failure", "precondition-unsatisfiable",
          "confinement-failed-during-check")
VOID_CAUSE = "evidence-does-not-hold"
CONFINEMENT_CAUSE = "confinement-failed-during-check"
NEVER_EXAMINED = ("not_applicable", "out_of_scope", "withheld")
OTHER_VERDICT = ("unknown", "possible-not-demonstrated", "demonstrated", "foreclosed")
DISCRIMINATION = ("unknown", "demonstrated")
NEGATIVE_CAPABLE = ("shown-by-run", "control-failed", "prior-discriminating-run", "nothing")
CHANGED = ("input artifact", "checker rule", "constraint")
SLOTS = ("verdict", "fired-rule list", "error list")
COVERAGE_STRINGS = ("surface", "scan-depth", "point-in-time", "linked-repo")
CLAIMS = ("satisfied", "not-satisfied", "not-claimable")
NO_VOID = "no-void"
BINDING_SLOTS = ("checker", "constraint-set")
SAFE_INTEGER = 2 ** 53
TREE_SHAPES = ("flat", "rfc6962", "RFC9162_SHA256")
DIGEST_ENCODINGS = ("jcs-sha256",)
DIGESTS_DIFFER = "digests-differ"
NON_INTEGER = "non-integer-number"
OUTSIDE_SAFE_RANGE = "integer-outside-safe-range"
UNSUPPORTED_ENCODING = "unsupported-digest-encoding"


def R(n):
    return "W3C-R-%03d" % n


class DigestRefused(ValueError):
    def __init__(self, cause, token):
        super().__init__(cause + ": " + token)
        self.cause, self.token = cause, token


class TokInt(int):
    token = ""

    def __new__(cls, text):
        made = super().__new__(cls, text)
        made.token = text
        return made


class TokDec(decimal.Decimal):
    token = ""

    def __new__(cls, text):
        made = super().__new__(cls, text)
        made.token = text
        return made


def no_constant(name):
    raise ValueError(name + " is not a JSON number")


def load(raw):
    return json.loads(raw, parse_int=TokInt, parse_float=TokDec, parse_constant=no_constant)


def token_of(value):
    got = getattr(value, "token", None)
    return got if isinstance(got, str) else str(value)


SHORT_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r"}


def utf16_units(text):
    data = text.encode("utf-16-be")
    return [int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2)]


def jcs_string(text):
    out = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code < 0x20:
            out.append(SHORT_ESCAPES.get(code, "\\u%04x" % code))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def string_written(value):
    """For an escaped one: RFC 8785 leaves U+007F and non-ASCII as themselves."""
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code < 0x20:
            out.append(SHORT_ESCAPES.get(code, "\\u%04x" % code))
        elif code == 0x7F:
            out.append(ch)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def number_profile(value):
    integral = not isinstance(value, decimal.Decimal) or value == value.to_integral_value()
    if not integral:
        raise DigestRefused(NON_INTEGER, token_of(value))
    if not -SAFE_INTEGER < value < SAFE_INTEGER:
        raise DigestRefused(OUTSIDE_SAFE_RANGE, token_of(value))
    return str(int(value))


def jcs(value):
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return string_written(value)
    if isinstance(value, (int, decimal.Decimal)):
        return number_profile(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        names = sorted(value, key=lambda name: name.encode("utf-16-be"))
        return "{" + ",".join(jcs_string(n) + ":" + jcs(value[n]) for n in names) + "}"
    raise TypeError(type(value).__name__)


def jcs_bytes(value):
    return jcs(value).encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def flat_root(leaves):
    return sha(b"".join(hashlib.sha256(leaf).digest() for leaf in leaves))


def mth(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:])).digest()


def rfc6962_root(leaves):
    return mth(leaves).hex()


ROOTS = {"flat": flat_root, "rfc6962": rfc6962_root, "RFC9162_SHA256": rfc6962_root}


def check_root(checks, shape):
    root = ROOTS.get(shape)
    if root is None:
        raise ValueError("tree shape not registered")
    return root([jcs_bytes(check) for check in checks])


def obj(value):
    return isinstance(value, dict)


def string(value):
    return isinstance(value, str)


def integer(value):
    return isinstance(value, int) and not isinstance(value, bool)


# --------------------------------------------------------------- report shape


def shape_slots(check, where, out):
    for slot in ("cause", "other-verdict", "discrimination"):
        if slot in check and not obj(check[slot]):
            out.append(where + "." + slot + " is present and is not an object")
    cause = check.get("cause")
    if obj(cause) and not string(cause.get("code")):
        out.append(where + ".cause carries no string code")
    for slot in ("other-verdict", "discrimination"):
        value = check.get(slot)
        if obj(value) and not string(value.get("value")):
            out.append(where + "." + slot + " carries no string value")


def shape_check(check, index, out):
    where = "checks[%d]" % index
    if not obj(check):
        out.append(where + " is not an object")
        return
    if not string(check.get("check")):
        out.append(where + " carries no string check identity")
    if not string(check.get("state")):
        out.append(where + " carries no string state")
    shape_slots(check, where, out)
    if "declared-exclusion" in check and not isinstance(check["declared-exclusion"], bool):
        out.append(where + ".declared-exclusion is present and is not a boolean")


def shape_evidence(item, index, out):
    where = "evidence[%d]" % index
    if not obj(item):
        out.append(where + " is not an object")
        return
    if not string(item.get("id")):
        out.append(where + " carries no string id")
    if not string(item.get("changed")):
        out.append(where + " carries no string changed slot")
    if not obj(item.get("fixed")):
        out.append(where + " carries no fixed object")
    for slot in ("compared", "moved"):
        values = item.get(slot)
        if not isinstance(values, list) or not all(string(v) for v in values):
            out.append(where + "." + slot + " is not a list of strings")
    delta = item.get("delta")
    if "delta" in item:
        if not obj(delta):
            out.append(where + ".delta is present and is not an object")
        elif "changes" in delta:
            changes = delta["changes"]
            if not isinstance(changes, list):
                out.append(where + ".delta.changes is not an array")
            else:
                for j, change in enumerate(changes):
                    if not obj(change):
                        out.append(where + ".delta.changes[%d] is not an object" % j)
    observations = item.get("observations")
    if not isinstance(observations, list):
        out.append(where + ".observations is not a list")
    else:
        for j, observation in enumerate(observations):
            if not obj(observation) or (("reference" in observation) == ("carried" in observation)):
                out.append(where + ".observations[%d] is not exactly one of reference or carried" % j)
            elif not obj(observation.get("reference", observation.get("carried"))):
                out.append(where + ".observations[%d] carries a form that is not an object" % j)


def duplicate_ids(items, key):
    ids = [item.get(key) for item in items if obj(item)]
    return len(set(map(repr, ids))) != len(ids)


def shape_lists(report, out):
    checks = report.get("checks")
    if not isinstance(checks, list):
        out.append("checks is not a list")
        checks = []
    for i, check in enumerate(checks):
        shape_check(check, i, out)
    if duplicate_ids(checks, "check"):
        out.append("two checks carry one identity")
    evidence = report.get("evidence", [])
    if not isinstance(evidence, list):
        out.append("evidence is present and is not a list")
        evidence = []
    for i, item in enumerate(evidence):
        shape_evidence(item, i, out)
    if duplicate_ids(evidence, "id"):
        out.append("two evidence objects carry one id")


def shape_domain(report, out):
    domain = report.get("domain")
    if not obj(domain) or not string(domain.get("id")):
        out.append("the report declares no domain object with a string id")
        return
    declared = domain["id"]
    checks = report["checks"] if isinstance(report.get("checks"), list) else []
    for i, check in enumerate(checks):
        other = check.get("other-verdict") if obj(check) else None
        named = other.get("domain") if obj(other) else None
        if string(named) and named != declared:
            out.append("checks[%d].other-verdict names a domain the run does not declare" % i)
    evidence = report["evidence"] if isinstance(report.get("evidence"), list) else []
    for i, item in enumerate(evidence):
        fixed = item.get("fixed") if obj(item) else None
        named = fixed.get("domain") if obj(fixed) else None
        if string(named) and named != declared:
            out.append("evidence[%d].fixed names a domain the run does not declare" % i)


def report_shape_errors(report):
    if not obj(report):
        return ["the report is not a JSON object"]
    out = []
    if report.get("format") != FORMAT:
        out.append("the report does not declare its format")
    shape_lists(report, out)
    shape_domain(report, out)
    for slot in ("roll-up", "check-set", "fixed"):
        if slot in report and not obj(report[slot]):
            out.append(slot + " is present and is not an object")
    return out


# ------------------------------------------------- observational reading table


MISMATCH = "mismatch"


def outcome_of(body):
    if not obj(body):
        return None
    verdict, rules = body.get("verdict"), body.get("rules")
    if not string(verdict) or not isinstance(rules, list) or not all(string(r) for r in rules):
        return None
    return verdict, sorted(rules)


def read_observation(observation, resolves):
    if "carried" in observation:
        return outcome_of(observation["carried"])
    reference = observation.get("reference")
    if not obj(reference) or not string(reference.get("sha256")):
        return None
    locator = reference.get("vector")
    if not string(locator) or locator not in resolves:
        return None
    resolved = resolves[locator]
    if not obj(resolved) or resolved.get("sha256") != reference["sha256"]:
        return MISMATCH
    return outcome_of(resolved)


def recomputed_moved(item, resolves):
    observations = item["observations"]
    if len(observations) != 2:
        return None
    read = [read_observation(o, resolves) for o in observations]
    if any(r == MISMATCH for r in read):
        return MISMATCH
    if any(r is None or isinstance(r, str) for r in read):
        return None
    first, second = read
    moved = set()
    if first[0] != second[0]:
        moved.add("verdict")
    if first[1] != second[1]:
        moved.add("fired-rule list")
    return moved


# ---------------------------------------------------------------- report rows


def row_cause(check, state, out):
    cause = check.get("cause")
    if state in NON_VERDICT_STATES and cause is None:
        out.add(R(1))
    if state in VERDICT_STATES and cause is not None:
        out.add(R(7))
    if cause is None:
        return
    code = cause["code"]
    if code not in CAUSES:
        out.add(R(19))
    if state == "void" and code in NEVER_EXAMINED:
        out.add(R(2))
    if state == "not-exercised" and code == "integrity-failure":
        out.add(R(3))
    if code == CONFINEMENT_CAUSE and state != "void":
        out.add(R(4))


def row_pairs(check, state, out):
    if check.get("declared-exclusion") is True and state != "not-exercised":
        out.add(R(5))


def resolves_to(ref, evidence):
    return string(ref) and ref in evidence


def row_other_verdict(other, ov, evidence, resolves, out):
    has_domain = "domain" in other
    if has_domain and not string(other["domain"]):
        out.add(R(28))
    if ov == "foreclosed" and not (string(other.get("constraint-set")) and has_domain):
        out.add(R(10))
    ref = other.get("ref")
    if ov in ("demonstrated", "foreclosed") and not resolves_to(ref, evidence):
        out.add(R(11))
        return
    if ov == "demonstrated":
        moved = recomputed_moved(evidence[ref], resolves)
        if isinstance(moved, set) and "verdict" not in moved:
            out.add(R(25))


def delta_changes(item):
    delta = item.get("delta")
    if not obj(delta):
        return None
    changes = delta.get("changes")
    if not isinstance(changes, list) or not changes:
        return None
    if not all(obj(c) and string(c.get("field")) and bool(c["field"]) for c in changes):
        return None
    return changes


def delta_related(item):
    fixed = item["fixed"]
    pinned = all(string(fixed.get(k)) and bool(fixed[k])
                 for k in ("checker", "constraint-set", "domain"))
    return len(item["observations"]) == 2 and delta_changes(item) is not None and pinned


def row_discrimination(disc, evidence, out):
    ref = disc.get("ref")
    if not resolves_to(ref, evidence):
        out.add(R(11))
        return
    if evidence[ref].get("changed") == "checker rule":
        out.add(R(12))
    if not delta_related(evidence[ref]):
        out.add(R(24))


def row_recomputed_moved(item, resolves, out):
    recomputed = recomputed_moved(item, resolves)
    if recomputed == MISMATCH:
        out.add(R(20))
        return
    if not isinstance(recomputed, set):
        return
    if not recomputed <= set(item["compared"]):
        out.add(R(16))
    declared = {v for v in item["moved"] if v in ("verdict", "fired-rule list")}
    if declared != recomputed:
        out.add(R(21))


def row_qualifiers(check, state, evidence, resolves, out):
    other = check.get("other-verdict") or {}
    disc = check.get("discrimination") or {}
    if state in NON_VERDICT_STATES and ("other-verdict" in check or "discrimination" in check):
        out.add(R(6))
    ov = other.get("value", "unknown")
    dv = disc.get("value", "unknown")
    if ov not in OTHER_VERDICT or dv not in DISCRIMINATION:
        out.add(R(19))
        return
    if ov == "foreclosed" and dv == "demonstrated":
        out.add(R(8))
    if dv == "demonstrated" and ov in ("unknown", "possible-not-demonstrated"):
        out.add(R(9))
    row_other_verdict(other, ov, evidence, resolves, out)
    if dv == "demonstrated":
        row_discrimination(disc, evidence, out)


def digest_referenced(observation):
    if "carried" in observation:
        return True
    reference = observation.get("reference")
    return obj(reference) and string(reference.get("sha256"))


def rows_evidence_form(item, out):
    if item["moved"] and not all(digest_referenced(o) for o in item["observations"]):
        out.add(R(26))
    delta = item.get("delta")
    if "arity" in item or (obj(delta) and "arity" in delta):
        out.add(R(27))
    if not string(item["fixed"].get("domain")):
        out.add(R(28))


def rows_evidence(item, resolves, out):
    if item["changed"] not in CHANGED:
        out.add(R(19))
    if any(v not in SLOTS for v in item["compared"] + item["moved"]):
        out.add(R(19))
    rows_evidence_form(item, out)
    row_recomputed_moved(item, resolves, out)


def counts_over(checks):
    counts = {"declared": len(checks), "exercised": 0}
    for state in STATES:
        counts[state] = 0
    for check in checks:
        state = check["state"]
        if state in counts:
            counts[state] += 1
        if state != "not-exercised":
            counts["exercised"] += 1
    return counts


def binding_refusal(ref):
    if not obj(ref) or not string(ref.get("sha256")):
        return "no digest"
    count = ref.get("leaf-count")
    if not integer(count) or count < 0:
        return "no leaf count"
    if ref.get("tree-shape") not in TREE_SHAPES:
        return "no tree shape from the closed set"
    if "digest-encoding" in ref and ref["digest-encoding"] not in DIGEST_ENCODINGS:
        return UNSUPPORTED_ENCODING
    return None


def set_binding(ref, out):
    if binding_refusal(ref) is not None:
        out.add(R(15))
        return False
    return True


def identity(checks, ids):
    if not isinstance(checks, list) or not checks:
        return False
    return all(string(c) and c in ids for c in checks)


def row_control(field, ids, run_fixed, out):
    control = field.get("control")
    if not obj(control) or not identity(control.get("checks"), ids):
        out.add(R(13))
    elif control.get("state") != "fail":
        out.add(R(13))
    else:
        row_binding(control.get("fixed"), run_fixed, R(29), out)


def row_binding(bound, run_fixed, row, out):
    if not (obj(bound) and obj(run_fixed)):
        return
    if any(bound.get(slot) != run_fixed.get(slot) for slot in BINDING_SLOTS):
        out.add(row)


def rows_negative_capable(rollup, counts, ids, run_fixed, out):
    field = rollup.get("negative-capable")
    if not obj(field) or not string(field.get("kind")):
        out.add(R(13))
        return
    kind = field["kind"]
    if kind not in NEGATIVE_CAPABLE:
        out.add(R(19))
    elif kind == "shown-by-run" and counts["fail"] < 1:
        out.add(R(13))
    elif kind == "control-failed":
        row_control(field, ids, run_fixed, out)
    elif kind == "prior-discriminating-run":
        if not identity(field.get("check-identity"), ids):
            out.add(R(14))
        set_binding(field.get("reference"), out)
        row_binding(field.get("fixed"), run_fixed, R(33), out)


def count_field(value):
    return integer(value) and value >= 0


def coverage_well_formed(coverage):
    if not all(string(coverage.get(k)) for k in COVERAGE_STRINGS):
        return False
    snapshots = coverage.get("snapshots")
    if not isinstance(snapshots, list):
        return False
    if not all(obj(s) and string(s.get("name")) and string(s.get("date")) for s in snapshots):
        return False
    if not isinstance(coverage.get("live-observed"), bool):
        return False
    if not isinstance(coverage.get("sampled"), bool):
        return False
    if not count_field(coverage.get("scannable-files")):
        return False
    if coverage["sampled"]:
        if not count_field(coverage.get("scanned-files")):
            return False
        if coverage["scanned-files"] > coverage["scannable-files"]:
            return False
    return True


def rows_coverage(report, out):
    coverage = report.get("coverage")
    if coverage is None:
        return
    if not obj(coverage) or not coverage_well_formed(coverage):
        out.add(R(22))


def demonstrated(check):
    disc = check.get("discrimination")
    return bool(obj(disc) and disc.get("value") == "demonstrated")


def claim_holds(name, claim, checks, counts):
    populations = {"accounting": counts["declared"], "execution": counts["declared"],
                   "evidence": counts["pass"] + counts["fail"], NO_VOID: counts["declared"]}
    population, value = claim.get("population"), claim.get("claim")
    if population != populations[name] or value not in CLAIMS:
        return False
    if population == 0:
        return bool(value == "not-claimable")
    if value != "satisfied":
        return True
    if name == "execution":
        return counts["exercised"] == counts["declared"]
    if name == "evidence":
        return all(demonstrated(c) for c in checks if c["state"] == "pass")
    if name == NO_VOID:
        return counts["void"] == 0
    return True


def rows_completeness(rollup, checks, counts, out):
    claims = rollup.get("completeness")
    if claims is None:
        return
    if not obj(claims):
        out.add(R(23))
        return
    for name in ("accounting", "execution", "evidence"):
        claim = claims.get(name)
        if not obj(claim) or not claim_holds(name, claim, checks, counts):
            out.add(R(23))
            return
    if NO_VOID in claims:
        claim = claims[NO_VOID]
        if not obj(claim) or not claim_holds(NO_VOID, claim, checks, counts):
            out.add(R(23))


def carried_referenced(report):
    carried = referenced = 0
    for item in report.get("evidence", []):
        for observation in item["observations"]:
            if "carried" in observation:
                carried += 1
            else:
                referenced += 1
    return carried, referenced


def rows_rollup(report, checks, out):
    counts = counts_over(checks)
    rollup = report.get("roll-up")
    if rollup is None:
        out.add(R(17))
        return
    if any(rollup.get(key) != value for key, value in counts.items()):
        out.add(R(17))
    carried, referenced = carried_referenced(report)
    if rollup.get("carried") != carried or rollup.get("referenced") != referenced:
        out.add(R(18))
    rows_negative_capable(rollup, counts, {c["check"] for c in checks},
                          report.get("fixed"), out)
    rows_completeness(rollup, checks, counts, out)


def check_set_finding(report, checks):
    binding = report.get("check-set")
    refusal = binding_refusal(binding)
    if refusal is not None:
        return R(15), (UNSUPPORTED_ENCODING if refusal == UNSUPPORTED_ENCODING else None), None
    if binding["leaf-count"] != len(checks):
        return R(15), None, None
    try:
        root = check_root(checks, binding["tree-shape"])
    except DigestRefused as exc:
        return R(20), exc.cause, exc.token
    if binding["sha256"] != root:
        return R(20), DIGESTS_DIFFER, None
    return None


def report_rejections(report, resolves=None):
    out = set()
    store = resolves or {}
    checks = report["checks"]
    evidence = {e["id"]: e for e in report.get("evidence", [])}
    for check in checks:
        state = check["state"]
        if state not in STATES:
            out.add(R(19))
            continue
        row_cause(check, state, out)
        row_pairs(check, state, out)
        row_qualifiers(check, state, evidence, store, out)
    for item in evidence.values():
        rows_evidence(item, store, out)
    rows_rollup(report, checks, out)
    finding = check_set_finding(report, checks)
    if finding is not None:
        out.add(finding[0])
    rows_coverage(report, out)
    return sorted(out)


# ---------------------------------------------------------- run metrics rows

ARM_R = lambda n: "ARM-R-%03d" % n
ARM_STATUSES = ("running", "completed", "failed", "aborted")
ARM_ENDED = ("completed", "failed", "aborted")
ARM_STEP_KINDS = ("model_invocation", "tool_call")
ARM_RUN_MEMBERS = ("version", "run_id", "parent_run_id", "root_run_id", "start", "end",
                   "status", "termination_reason", "agent", "models", "step_count", "steps",
                   "totals", "subtree_totals", "cost", "labels", "errors", "revision",
                   "trace_id")
ARM_IDENTIFIERS = ("run_id", "parent_run_id", "root_run_id")
ARM_TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                           r"(\.[0-9]+)?Z$")
ARM_AMOUNT = re.compile(r"^-?[0-9]+(\.[0-9]+)?$")


def arm_shape_errors(document):
    if not obj(document):
        return ["the document is not a JSON object"]
    out = []
    for member in ("version", "run_id", "start", "status", "step_count", "totals"):
        if member not in document:
            out.append("the Run carries no " + member)
    if "step_count" in document and not integer(document["step_count"]):
        out.append("step_count is not an integer")
    if "steps" in document and not isinstance(document["steps"], list):
        out.append("steps is present and is not an array")
    for i, step in enumerate(document.get("steps") or []):
        if not obj(step):
            out.append("steps[%d] is not an object" % i)
        elif not integer(step.get("index")) or not string(step.get("kind")):
            out.append("steps[%d] carries no integer index or no string kind" % i)
    for key in ("totals", "subtree_totals"):
        usage = document.get(key)
        if obj(usage) and "cache_writes" in usage:
            writes = usage["cache_writes"]
            if not isinstance(writes, list):
                out.append(key + ".cache_writes is not an array")
            else:
                for i, write in enumerate(writes):
                    if not obj(write):
                        out.append("%s.cache_writes[%d] is not an object" % (key, i))
    for i, step in enumerate(document.get("steps") or []):
        usage = step.get("usage") if obj(step) else None
        if obj(usage) and "cache_writes" in usage:
            writes = usage["cache_writes"]
            if not isinstance(writes, list):
                out.append("steps[%d].usage.cache_writes is not an array" % i)
            else:
                for j, write in enumerate(writes):
                    if not obj(write):
                        out.append("steps[%d].usage.cache_writes[%d] is not an object" % (i, j))
    return out


def arm_rows_status(run, out):
    if run["version"] != "1":
        out.add(ARM_R(1))
    status = run["status"]
    if status not in ARM_STATUSES:
        out.add(ARM_R(4))
    elif (status in ARM_ENDED) != ("end" in run):
        out.add(ARM_R(2))
    start, end = run.get("start"), run.get("end")
    if string(start) and string(end) and ARM_TIMESTAMP.match(start) and ARM_TIMESTAMP.match(end):
        if end < start:
            out.add(ARM_R(3))
    steps = run.get("steps")
    if isinstance(steps, list) and integer(run["step_count"]) and run["step_count"] < len(steps):
        out.add(ARM_R(5))


def arm_rows_members(run, out):
    if "root_run_id" in run and "parent_run_id" not in run and run["root_run_id"] != run["run_id"]:
        out.add(ARM_R(16))
    if any(m not in ARM_RUN_MEMBERS and not m.startswith("x-") for m in run):
        out.add(ARM_R(21))
    labels = run.get("labels")
    if labels is not None and (not obj(labels) or not all(string(v) for v in labels.values())):
        out.add(ARM_R(18))
    cost = run.get("cost")
    if obj(cost) and not (string(cost.get("amount")) and ARM_AMOUNT.match(cost["amount"])):
        out.add(ARM_R(17))


def arm_rows_stamps(run, out):
    stamps = [run.get("start"), run.get("end")]
    for step in run.get("steps") or []:
        stamps.append(step.get("start"))
        stamps.append(step.get("end"))
    if any(s is not None and not (string(s) and ARM_TIMESTAMP.match(s)) for s in stamps):
        out.add(ARM_R(19))
    names = [run.get(k) for k in ARM_IDENTIFIERS if k in run]
    for step in run.get("steps") or []:
        if "invocation_id" in step:
            names.append(step["invocation_id"])
        if obj(step.get("tool")) and "name" in step["tool"]:
            names.append(step["tool"]["name"])
    if any(not (string(n) and 0 < len(str(n)) <= 128) for n in names):
        out.add(ARM_R(20))


def arm_rows_usage(usage, out):
    if not obj(usage):
        return
    counters = {k: v for k, v in usage.items() if k != "cache_writes"}
    if any(not integer(v) or v < 0 for v in counters.values()):
        out.add(ARM_R(9))
        return
    read = counters.get("cache_read_tokens", 0)
    write = counters.get("cache_write_tokens", 0)
    if "input_tokens" in counters:
        if read > counters["input_tokens"]:
            out.add(ARM_R(10))
        elif read + write > counters["input_tokens"]:
            out.add(ARM_R(11))
    reasoning = counters.get("reasoning_tokens", 0)
    if "output_tokens" in counters and reasoning > counters["output_tokens"]:
        out.add(ARM_R(22))
    if "cache_writes" not in usage:
        return
    writes = usage.get("cache_writes", [])
    lifetimes = [w.get("lifetime") for w in writes]
    if len(set(map(repr, lifetimes))) != len(lifetimes):
        out.add(ARM_R(13))
    tokens = [w.get("tokens") for w in writes]
    if not all(integer(t) and t >= 0 for t in tokens) or sum(tokens) != write:
        out.add(ARM_R(14))


def arm_rows_steps(run, out):
    steps = run.get("steps") or []
    indexes = [s["index"] for s in steps]
    starts = [s.get("start") for s in steps]
    ordered = all(string(a) and string(b) and a <= b for a, b in zip(starts, starts[1:]))
    if len(set(map(repr, indexes))) != len(indexes) or indexes != sorted(indexes) or not ordered:
        out.add(ARM_R(6))
    invocations = []
    for step in steps:
        kind = step["kind"]
        if kind == "model_invocation":
            if not (obj(step.get("usage")) and obj(step.get("model"))):
                out.add(ARM_R(7))
            if string(step.get("invocation_id")):
                invocations.append(step["invocation_id"])
        elif kind == "tool_call" and (not obj(step.get("tool")) or "usage" in step):
            out.add(ARM_R(8))
        arm_rows_usage(step.get("usage"), out)
    if len(set(invocations)) != len(invocations):
        out.add(ARM_R(15))


def arm_rows_totals(run, out):
    totals = run["totals"]
    arm_rows_usage(totals, out)
    steps = run.get("steps")
    if not isinstance(steps, list) or not obj(totals) or run["step_count"] != len(steps):
        return
    usages = [s["usage"] for s in steps if obj(s.get("usage"))]
    if any(not integer(v) for u in usages for k, v in u.items() if k != "cache_writes"):
        return
    members = ({k for u in usages for k in u if k != "cache_writes"}
               | {k for k in totals if k != "cache_writes"})
    for member in members:
        expected = sum(u.get(member, 0) for u in usages)
        if totals.get(member) != expected:
            out.add(ARM_R(12))
            return


def arm_rejections(document):
    out = set()
    arm_rows_status(document, out)
    arm_rows_members(document, out)
    arm_rows_stamps(document, out)
    arm_rows_steps(document, out)
    arm_rows_totals(document, out)
    return sorted(out)


# ------------------------------------------------------ context discovery rows

LCD_R = lambda n: "LCD-R-%03d" % n
WELL_KNOWN = "/.well-known/llm-context"
REDIRECTS = (301, 302, 307, 308)


def lcd_shape_errors(document):
    if not obj(document):
        return ["the document is not a JSON object"]
    out = []
    if not string(document.get("origin")):
        out.append("the snapshot carries no string origin")
    if not obj(document.get("resources")):
        out.append("the snapshot carries no resources object")
    if not obj(document.get("consumer")):
        out.append("the snapshot carries no consumer object")
    for slot in ("well-known", "link", "robots"):
        if slot in document and document[slot] is not None and not obj(document[slot]):
            out.append(slot + " is present and is not an object")
    robots = document.get("robots")
    for key in ("disallow", "records"):
        value = robots.get(key) if obj(robots) else None
        if obj(robots) and key in robots:
            if not isinstance(value, list):
                out.append("robots." + key + " is not an array")
            else:
                for i, element in enumerate(value):
                    if key == "disallow" and not string(element):
                        out.append("robots.disallow[%d] is not a string" % i)
                    if key == "records" and not obj(element):
                        out.append("robots.records[%d] is not an object" % i)
    consumer = document.get("consumer")
    if obj(consumer) and "retrieved" in consumer:
        value = consumer["retrieved"]
        if not isinstance(value, list):
            out.append("consumer.retrieved is not an array")
        else:
            for i, element in enumerate(value):
                if not string(element):
                    out.append("consumer.retrieved[%d] is not a string" % i)
    resources = document.get("resources")
    if obj(resources):
        for uri in sorted(resources):
            if not obj(resources[uri]):
                out.append("resources." + uri + " is not an object")
    return out


def absolute(uri):
    return string(uri) and (uri.startswith("https://") or uri.startswith("http://"))


def origin_of(uri):
    scheme, _, rest = uri.partition("://")
    return scheme + "://" + rest.split("/", 1)[0]


def path_of(uri):
    _, _, rest = uri.partition("://")
    return "/" + rest.split("/", 1)[1] if "/" in rest else "/"


def disallowed(uri, origin, robots):
    if not absolute(uri) or origin_of(uri) != origin or robots is None:
        return False
    rules = [r for r in robots.get("disallow", []) if r]
    return any(path_of(uri).startswith(rule) for rule in rules)


def records(robots):
    if robots is None:
        return []
    out = []
    for record in robots.get("records", []):
        if not string(record.get("name")):
            continue
        if record["name"].lower() == "llm-context":
            out.append(record.get("value"))
    return out


def well_known_target(document, out):
    response = document.get("well-known")
    if response is None:
        return None
    status = response.get("status")
    if status == 404:
        return None
    if integer(status) and 200 <= status < 300:
        content_type = response.get("content-type")
        if string(content_type) and content_type.lower().startswith("text/html"):
            out.add(LCD_R(1))
        if response.get("negotiated") is True and not string(response.get("content-language")):
            out.add(LCD_R(10))
        return str(document["origin"]) + WELL_KNOWN
    if status in REDIRECTS and absolute(response.get("location")):
        return str(response["location"])
    out.add(LCD_R(3))
    return None


def lcd_rows_publisher(document, out):
    origin = document["origin"]
    resources = document["resources"]
    robots = document.get("robots")
    link = document.get("link")
    link_target = link.get("target") if obj(link) else None
    well_known = well_known_target(document, out)
    robots_targets = []
    for value in records(robots):
        if not absolute(value):
            out.add(LCD_R(4))
            continue
        if disallowed(value, origin, robots):
            out.add(LCD_R(5))
        robots_targets.append(value)
    targets = [t for t in [link_target, well_known, *robots_targets] if string(t)]
    for target in targets:
        resource = resources.get(target)
        if resource is not None and resource.get("role") == "detail":
            out.add(LCD_R(2))
            break
    if string(link_target):
        return link_target
    if well_known is not None:
        return well_known
    return robots_targets[0] if robots_targets else None


def lcd_rows_consumer(document, selected, out):
    origin = document["origin"]
    resources = document["resources"]
    robots = document.get("robots")
    consumer = document["consumer"]
    resolved = consumer.get("resolved")
    if resolved is not None and resolved != selected:
        out.add(LCD_R(6))
    retrieved = consumer.get("retrieved", [])
    known = [u for u in retrieved if u in resources]
    indexes = [u for u in known if resources[u].get("role") == "index"]
    if len(indexes) > 1:
        out.add(LCD_R(7))
    foreign = absolute(resolved) and origin_of(str(resolved)) != origin
    if foreign and consumer.get("attributed-to") == origin:
        out.add(LCD_R(8))
    ceiling = consumer.get("ceiling-octets")
    if not integer(ceiling) or ceiling <= 0:
        out.add(LCD_R(9))
    if any(disallowed(u, origin, robots) for u in retrieved):
        out.add(LCD_R(11))


def lcd_rejections(document):
    out = set()
    selected = lcd_rows_publisher(document, out)
    lcd_rows_consumer(document, selected, out)
    return sorted(out)


# ---------------------------------------------------------------- the answer


def judge(document, subject_type):
    subject = document.get("subject")
    if subject_type == "agent-run-metrics":
        if arm_shape_errors(subject):
            return {"verdict": "reject", "rejects": [], "cause": None}
        return {"verdict": "reject" if arm_rejections(subject) else "accept",
                "rejects": arm_rejections(subject), "cause": None}
    if subject_type == "llm-context-discovery":
        if lcd_shape_errors(subject):
            return {"verdict": "reject", "rejects": [], "cause": None}
        rows = lcd_rejections(subject)
        return {"verdict": "reject" if rows else "accept", "rejects": rows, "cause": None}
    if report_shape_errors(subject):
        return {"verdict": "reject", "rejects": [], "cause": None}
    rows = report_rejections(subject, document.get("resolves"))
    finding = check_set_finding(subject, subject["checks"])
    cause = None if finding is None else finding[1]
    return {"verdict": "reject" if rows else "accept", "rejects": rows, "cause": cause}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="w3c_verify")
    parser.add_argument("vector")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    with open(args.vector, "rb") as handle:
        document = load(handle.read())
    subject_type = str(document.get("subjectType"))
    answer = judge(document, subject_type)
    sys.stdout.write(json.dumps(answer, sort_keys=True) + "\n")
    return 0 if answer["verdict"] == "accept" else 1


if __name__ == "__main__":
    raise SystemExit(main())
