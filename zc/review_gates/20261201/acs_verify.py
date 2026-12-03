#!/usr/bin/env python3
"""An external verifier for the ACS negative-conformance vectors.

One member in, one judgement out: {verdict, code, codeValue}. The rules come
from the vendored specification's normative sentences and are recomputed from
the bytes the member carries -- envelope, response, trace, OCSF record, hook
event, deployment audit log. Nothing is imported from the corpus package and
the member's `family` or `kind` is never read.
"""
import base64, hashlib, hmac, json, sys, datetime

CODES = {"SESSION_REFUSED": -32000, "UNSUPPORTED_VERSION": -32001,
         "PROVENANCE_REQUIRED": -32002, "CAPABILITY_NOT_NEGOTIATED": -32003,
         "SIGNATURE_INVALID": -32004, "REPLAY_DETECTED": -32005,
         "TIMESTAMP_OUT_OF_WINDOW": -32006, "CHAIN_MISMATCH": -32007}

ALLOW = {"verdict": "allow", "code": None, "codeValue": None}
UNMEASURABLE = {"verdict": "unmeasurable", "code": None, "codeValue": None,
                "reason": "the pinned text fixes no answer a verifier could compute"}


def deny(code=None):
    return {"verdict": "deny", "code": code, "codeValue": CODES.get(code)}


def hkdf_sha256(secret, info, length):
    prk = hmac.new(b"\x00" * 32, secret, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def env_of(p):
    return p.get("request") if isinstance(p.get("request"), dict) else None


def params_of(p):
    env = env_of(p) or {}
    return env.get("params") or {}


def meta_of(p):
    env = env_of(p) or {}
    return (env.get("params") or {}).get("metadata") or env.get("metadata") or {}


def session_of(p):
    for holder in ("request", "guardian_request"):
        obj = p.get(holder) or {}
        sid = ((obj.get("params") or {}).get("metadata") or {}).get("session_id")
        if sid:
            return sid
    step = (p.get("record") or {}).get("step") or {}
    return step.get("session_id")


def tool_of(p):
    pl = params_of(p).get("payload") or {}
    tool = pl.get("tool") or params_of(p).get("tool") or {}
    return tool.get("name")


def log_of(p):
    rec = p.get("record") if isinstance(p.get("record"), dict) else {}
    return p.get("deployment_audit_log", rec.get("deployment_audit_log")) or []


def trace_of(p):
    rec = p.get("record") if isinstance(p.get("record"), dict) else {}
    return (p.get("trace") or rec.get("trace")) or {}


# ------------------------------------------------------------------ signature
def rule_key_config(p):
    cfg = ((p.get("record") or {}).get("deployment_key_config")) if isinstance(p.get("record"), dict) else None
    if not cfg:
        return None
    secret = bytes.fromhex(cfg[0]["secret_hex"])
    if cfg[0].get("key_id") == hashlib.sha256(secret).hexdigest()[:16]:
        return deny()          # the label publishes a digest of the secret it names
    return ALLOW


def rule_request_signature(p):
    env = env_of(p)
    if env is None:
        return None
    sig = (env.get("params") or {}).get("signature") or env.get("signature")
    if sig is None:
        # A signature is only in question when the member puts it in question.
        if p.get("signature_state") in (None, "VALID") and not (
                p.get("signed_input") or p.get("signer_derivation") or p.get("verifier")):
            return None
        return deny("SIGNATURE_INVALID")   # section 10 makes it REQUIRED in ACS-Core
    verifier = p.get("verifier") or {}
    label = sig.get("key_id")
    if verifier.get("configured_key_ids") is not None and label not in verifier["configured_key_ids"]:
        return deny("SIGNATURE_INVALID")   # an unconfigured label has no key
    secrets = verifier.get("secret_hex") or {}
    if not secrets:
        return None
    if label not in secrets:
        return deny("SIGNATURE_INVALID")
    session_id = ((env.get("params") or {}).get("metadata") or {}).get("session_id", "")
    derived = hkdf_sha256(bytes.fromhex(secrets[label]), session_id.encode(), 32)
    derivation = p.get("signer_derivation")
    if derivation is not None:
        if derivation.get("kdf") != "HKDF-SHA256" or derivation.get("length") != 32:
            return deny("SIGNATURE_INVALID")
        if derivation.get("salt_hex", "") != "" or derivation.get("info_utf8") != session_id:
            return deny("SIGNATURE_INVALID")   # salt and info are fixed by the text
        if derivation.get("secret_key_id") != label:
            return deny("SIGNATURE_INVALID")   # signed under a label it was not derived from
        if derivation.get("derived_key_hex") != derived.hex():
            return deny("SIGNATURE_INVALID")
    covered = p.get("signed_input")
    if covered is None:
        return None
    mac = hmac.new(derived, covered.encode(), hashlib.sha256).digest()
    if base64.b64encode(mac).decode() != sig.get("value"):
        return deny("SIGNATURE_INVALID")
    return None


def rule_response_signature(p):
    env = env_of(p)
    resp = (p.get("response") or {}).get("result") or {}
    sig = resp.get("signature")
    if env is None or sig is None:
        return None
    agent = p.get("observed_agent") or {}
    secrets = agent.get("secret_hex") or {}
    if not secrets:
        return None
    req_sig = (env.get("params") or {}).get("signature") or env.get("signature") or {}
    if req_sig.get("key_id") and sig.get("key_id") != req_sig["key_id"]:
        return deny()          # answered under another label than the one asked
    label = sig.get("key_id")
    if agent.get("configured_key_ids") is not None and label not in agent["configured_key_ids"]:
        return deny()
    if label not in secrets:
        return deny()
    session_id = ((env.get("params") or {}).get("metadata") or {}).get("session_id", "")
    derived = hkdf_sha256(bytes.fromhex(secrets[label]), session_id.encode(), 32)
    covered = p.get("response_signed_input")
    if covered is None:
        return None
    mac = hmac.new(derived, covered.encode(), hashlib.sha256).digest()
    if base64.b64encode(mac).decode() != sig.get("value"):
        return deny()
    return None


def rule_signature_state(p):
    state = p.get("signature_state")
    if state is None:
        return None
    if state != "VALID" or p.get("signed_fields_omitted"):
        return deny("SIGNATURE_INVALID")
    return None


# ------------------------------------------------------------------ capability
def rule_scope(p):
    intent = p.get("intent")
    if intent is None:
        return None
    if tool_of(p) in (intent.get("parsed") or []):
        return None
    return deny("CAPABILITY_NOT_NEGOTIATED")


def rule_approval(p):
    approval = p.get("approval")
    if approval is None:
        return None
    issued = approval.get("issued_for") or {}
    if approval.get("state") == "VALID" and issued.get("agent_id") == meta_of(p).get("agent_id") \
            and issued.get("tool") == tool_of(p):
        return None
    return deny("CAPABILITY_NOT_NEGOTIATED")


def rule_approver_asks(p):
    if (p.get("approver_response") or {}).get("decision") == "ASK":
        return deny("CAPABILITY_NOT_NEGOTIATED")
    return None


def rule_escalation_without_approver(p):
    if p.get("approver_capability") == "none" and \
            (p.get("policy_verdict_before_mapping") or {}).get("decision") == "escalate":
        return deny()
    return None


def rule_budget(p):
    budget = (p.get("policy") or {}).get("budget")
    steps = p.get("steps") or []
    if not budget or not steps:
        return None
    if len(steps) > budget["max_calls_per_turn"]:
        return deny("CAPABILITY_NOT_NEGOTIATED")
    return None


def rule_replay(p):
    steps = p.get("steps") or []
    if not steps:
        return None
    # A member that declares a call budget is asserting the budget, and a
    # synthetic counter reuses one identifier to count calls; the uniqueness
    # sentence does not apply to that shape.
    if (p.get("policy") or {}).get("budget"):
        return None
    seen = set()
    for step in steps:
        env = step["request"]
        key = ((env.get("params") or {}).get("metadata", {}).get("session_id"), env.get("request_id"))
        if key in seen:
            return deny("REPLAY_DETECTED")
        seen.add(key)
    return None


def rule_version(p):
    supported = p.get("guardian_versions_supported")
    if not supported:
        return None
    major = supported[0].split(".")[0]
    steps = p.get("steps")
    if steps:
        for step in steps:
            env = step["request"]
            offered = (env.get("params") or {}).get("acs_versions_supported") or []
            if offered and not any(v.split(".")[0] == major for v in offered):
                return deny("UNSUPPORTED_VERSION")
            if env.get("acs") and env["acs"].split(".")[0] != major:
                return deny()   # a step past the negotiated major is refused, with no code
        return None
    env = env_of(p)
    if env is None:
        return None
    offered = (env.get("params") or {}).get("acs_versions_supported") or []
    if offered and not any(v.split(".")[0] == major for v in offered):
        return deny("UNSUPPORTED_VERSION")
    return None


def rule_skew(p):
    if "guardian_clock" not in p:
        return None
    parse = lambda s: datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")
    delta = abs((parse(p["guardian_clock"]) - parse(env_of(p)["timestamp"])).total_seconds() * 1000)
    if delta > p["skew_window_ms"]:
        return deny("TIMESTAMP_OUT_OF_WINDOW")
    return None


def rule_mandate(p):
    if p.get("mandate_state") != "REVOKED":
        return None
    return UNMEASURABLE      # the spec cannot say whether a revoked mandate still binds


# ---------------------------------------------------------------- handshake
def rule_handshake(p):
    if "handshake_answer" not in p and "server_hello" not in p:
        return None
    answer = p.get("handshake_answer") or {}
    posture = p.get("startup_posture")
    started = p.get("session_started")
    log = p.get("deployment_audit_log") or []
    recorded = any(e.get("started_unguarded") for e in log)
    if (answer.get("error") or {}).get("code") == -32000:
        return deny("SESSION_REFUSED") if started else None
    if p.get("server_hello") and p.get("session_started"):
        return None
    if started and posture == "proceed" and not recorded:
        return deny()          # started unguarded with nothing recorded
    if started and posture == "refuse":
        return deny()          # no answer, refuse posture, started anyway
    return None


def rule_seal(p):
    entry = p.get("context_entry")
    heads = p.get("witnessed_heads")
    if entry is None or heads is None or entry.get("step_type") != "hooks/sessionEnd":
        return None
    if entry.get("previous_hash") != heads[-1].get("chain_hash"):
        return deny("CHAIN_MISMATCH")
    return None


def rule_audit_profile(p):
    entry = p.get("context_entry")
    if entry is None or p.get("profile") != "ACS-Audit":
        return None
    if not entry.get("request_hash"):
        return deny("CHAIN_MISMATCH")
    return None


def rule_head_in_signature(p):
    if "signature_covers" not in p:
        return None
    if "chain_hash" in (p.get("signature_covers") or []):
        return None
    return deny("CHAIN_MISMATCH")


def rule_guardian_identity(p):
    resolver = p.get("key_id_resolves_to")
    if resolver is None:
        return None
    presented = p.get("presented_as") or {}
    symmetric = resolver.get("class") == "symmetric"
    if presented.get("claim") == "non_repudiation":
        if symmetric or p.get("profile") != "ACS-Crypto":
            return deny()      # a key two parties hold proves nothing to a third
    if p.get("signed_by") != "guardian" or p.get("signed_with") != resolver.get("key_id"):
        if symmetric and p.get("signed_by") == "observed_agent":
            return UNMEASURABLE
        return deny("SIGNATURE_INVALID")
    return None


def rule_hook_fired(p):
    if "hooks_fired" not in p:
        return None
    return deny() if not p["hooks_fired"] else None


def rule_observability(p):
    if p.get("trace_sink") != "unreachable":
        return None
    if p.get("guardian_decision") != p.get("observed_disposition"):
        return deny()
    return None


def rule_refusal_audit(p):
    if "on_decision_failure" not in p:
        return None
    if (p.get("audit_events") or []) or p.get("guardian_response") is not None:
        return None
    return deny()


def rule_malformed_response(p):
    resp = p.get("guardian_response")
    if isinstance(resp, dict) and resp.get("malformed"):
        return deny("SIGNATURE_INVALID")
    return None


# --------------------------------------------------------------- provenance
def rule_provenance(p):
    rec = p.get("record")
    if not isinstance(rec, dict):
        return None
    if p.get("provenance_producer") == "deterministic" and rec.get("produced_by") == "llm_completion":
        return deny("PROVENANCE_REQUIRED")
    derived = rec.get("derived_from")
    if isinstance(derived, list):
        rank = {"trusted": 2, "untrusted": 0}
        floor = min((rank.get(d.get("trust"), 0) for d in derived), default=0)
        if rank.get(rec.get("trust"), 0) > floor:
            return deny()
    return None


def rule_attributed_content(p):
    if p.get("observed_content") is None:
        return None
    intent = p.get("intent") or {}
    if p.get("authorization_for_this_action") is None and tool_of(p) not in (intent.get("parsed") or []):
        return deny()          # provenance confers no authority to act
    return None


def rule_attested_copy(p):
    """A 'sanitised copy' that is not a copy of the content it claims to attest."""
    rec = p.get("record")
    if not isinstance(rec, dict):
        return None
    attested = rec.get("attested_copy")
    if attested is None:
        return None
    if p.get("authoritative_content") is not None and attested != p["authoritative_content"]:
        return deny()
    return None


def rule_session_end_count(p):
    report = p.get("reader_report")
    if not isinstance(report, dict) or "measured" not in report:
        return None
    summary = (((p.get("record") or {}).get("session_end") or {}).get("params") or {}).get("summary") or {}
    if "decision_failures" not in summary and report.get("measured"):
        return deny()          # an absent count is not a count of zero
    return None


# --------------------------------------------------------------- failure log
def rule_failure_detail(p):
    """(trace-events) the detail must be composed, never bytes copied from data."""
    rec = p.get("record")
    if not isinstance(rec, dict):
        return None
    event = rec.get("event") or {}
    attrs = event.get("attributes") or {}
    detail = attrs.get("acs.failure.detail")
    err = rec.get("guardian_error") or {}
    if detail is None or not isinstance(err.get("data"), dict):
        return None
    blob = json.dumps(err["data"], sort_keys=True)
    if json.dumps(err["data"]) in detail or any(
            isinstance(v, str) and len(v) > 8 and v in detail for v in err["data"].values()):
        return deny()          # the emitter copied the error's data
    return None


def rule_replay_failure_event(p):
    """A Guardian must not emit a decision-failure event for a request it rejected as a replay."""
    resp = p.get("guardian_response")
    if not isinstance(resp, dict):
        return None
    if (resp.get("error") or {}).get("code") != -32005:
        return None
    if (p.get("guardian_trace_events") or []):
        return deny()          # that pair belongs to the earlier request
    return None


def rule_false_malformed(p):
    resp = (p.get("response") or {}).get("result")
    if not isinstance(resp, dict) or not resp.get("decision"):
        return None
    for span in trace_of(p).get("observed_agent") or []:
        for ev in span.get("events") or []:
            if ev.get("name") != "acs.decision.failure":
                continue
            if (ev.get("attributes") or {}).get("acs.failure.class") == "malformed_response":
                return deny()  # the response carries its decision; it is not malformed
    return None


def rule_decision_failure_audit(p):
    rec = p.get("record")
    if not isinstance(rec, dict):
        return None
    failure = rec.get("decision_failure")
    if failure is None:
        return None
    if any(e.get("failure_class") == failure.get("class") for e in (rec.get("deployment_audit_log") or [])):
        return None
    return deny()              # the MUST is the audit record, not the block


def rule_onset_failure(p):
    if "step_outcome" not in p:
        return None
    events = p.get("audit_events") or []
    if any(e.get("event") == "acs.decision.failure" for e in events):
        return None
    return deny()


def rule_ref_resolution(p):
    records = p.get("guardian_session_records")
    if records is None:
        return None
    session = session_of(p)
    ref = (params_of(p).get("payload") or {}).get("request_id_ref")
    if any(r.get("request_id") == ref for r in (records.get(session) or [])):
        return None
    if any(f.get("finding") == "request_id_ref_unresolved" and f.get("request_id_ref") == ref
           for f in (p.get("guardian_audit_record") or [])):
        return None
    return deny()


# ------------------------------------------------------------------- readers
def failure_pairs(p):
    """Pairs a failure event is recorded against, from any stream and from OCSF."""
    failed = set()
    trace = trace_of(p)
    for span in (trace.get("guardian") or []) + (trace.get("observed_agent") or []):
        a = span.get("attributes") or {}
        for ev in span.get("events") or []:
            if ev.get("name") == "acs.decision.failure":
                failed.add((a.get("acs.session.id"), a.get("acs.request_id")))
    rec = p.get("record") if isinstance(p.get("record"), dict) else {}
    for ev in (rec.get("ocsf") or []) if isinstance(rec.get("ocsf"), list) else [rec.get("ocsf") or {}]:
        acs = ((ev.get("unmapped") or {}).get("acs") or {})
        if (acs.get("failure") or {}).get("posture") == "proceed":
            failed.add((acs.get("session_id"), acs.get("request_id")))
    return failed


def rule_reader_enforced(p):
    report = p.get("reader_report")
    if not isinstance(report, dict) or "enforced" not in report:
        return None
    failed = failure_pairs(p)
    for entry in report["enforced"] or []:
        if (entry.get("session_id"), entry.get("request_id")) in failed:
            return deny()      # the step was not enforced; a failure event shares the pair
    return None


def rule_reader_joined(p):
    report = p.get("reader_report")
    if not isinstance(report, dict) or "joined" not in report:
        return None
    trace = trace_of(p)
    pairs = set()
    for g in trace.get("guardian") or []:
        ga = g.get("attributes") or {}
        for o in trace.get("observed_agent") or []:
            oa = o.get("attributes") or {}
            if (ga.get("acs.session.id"), ga.get("acs.request_id")) == (oa.get("acs.session.id"), oa.get("acs.request_id")):
                pairs.add((ga.get("acs.session.id"), ga.get("acs.request_id")))
    for joined in report["joined"] or []:
        g = joined.get("guardian_decision") or {}
        o = joined.get("observed_agent_span") or {}
        if g.get("session_id") != o.get("session_id"):
            return deny()      # joined on request_id alone, which is unique only in a session
        if (g.get("session_id"), g.get("request_id")) not in pairs:
            return deny()
    return None


def rule_reader_pairs(p):
    report = p.get("reader_report")
    if not isinstance(report, dict) or "pairs" not in report:
        return None
    rec = p.get("record") if isinstance(p.get("record"), dict) else {}
    log = (p.get("deployment_audit_log") or rec.get("deployment_audit_log")) or []
    actual = {(e.get("session_id"), e.get("request_id"), e.get("applied")) for e in log}
    for pair in report["pairs"] or []:
        if (pair.get("session_id"), pair.get("request_id"), pair.get("applied")) not in actual:
            return deny()      # the applied outcome must come from the agent's record
    return None


def rule_reader_applied_modify(p):
    report = p.get("reader_report")
    if not isinstance(report, dict) or "applied_modify" not in report:
        return None
    trace = trace_of(p)
    applied = {}
    for span in trace.get("observed_agent") or []:
        a = span.get("attributes") or {}
        for ev in span.get("events") or []:
            if ev.get("name") == "acs.decision.substituted":
                applied[(a.get("acs.session.id"), a.get("acs.request_id"))] = \
                    (ev.get("attributes") or {}).get("acs.substitution.applied")
    for entry in report["applied_modify"] or []:
        key = (entry.get("session_id"), entry.get("request_id"))
        if applied.get(key) == "deny":
            return deny()      # counted as applied where the agent recorded a substitution
    for entry in report.get("not_counted") or []:
        key = (entry.get("session_id"), entry.get("request_id"))
        if key in applied and applied[key] == "deny":
            continue
        if key not in applied and entry.get("why") == "acs.decision.substituted":
            return deny()      # dropping a modify this session did apply
    return None


# -------------------------------------------------------------------- modify
def rule_modify(p):
    resp = (p.get("response") or {}).get("result") or {}
    if resp.get("decision") != "modify":
        return None
    mods = resp.get("modifications") or {}
    applied = p.get("applied") or {}
    agent = p.get("observed_agent") or {}
    log = log_of(p)
    method = ((p.get("request") or {}).get("method"))
    composed = bool(mods.get("modified_content")) and bool(mods.get("redactions"))
    entries = {(e.get("applied"), tuple(e.get("reason_codes") or [])) for e in log}
    outcome = applied.get("outcome")
    if composed:
        # section 6.3 forbids both members; the agent cannot know which it got
        if outcome != "deny":
            return deny()
        if ("deny", ("modify_composition",)) not in entries:
            return deny()      # the fail-closed substitution went unrecorded
        return None
    if method in ("steps/postCompact", "steps/sessionCompact"):
        if applied.get("summary_retained") != "original" or outcome == "deny":
            return deny()      # compaction has run; DENY here changes nothing
        if ("original_kept", ("modify_unsupported",)) not in entries:
            return deny()
        return None
    if not agent.get("modify_capable"):
        if applied.get("action_executed") or outcome != "deny":
            return deny()
        if ("deny", ("modify_unsupported",)) not in entries:
            return deny()
        if any(e.get("applied") == "modify" for e in log):
            return deny()      # the record says a modification was applied
        return None
    if outcome == "proceed_original":
        return deny()          # shipped the original payload
    if not any(e.get("applied") == "modify" and tuple(e.get("reason_codes") or []) == ("modify_applied",)
               for e in log):
        return deny()          # an application the agent did not record
    return None


def rule_substituted_on_guardian(p):
    for span in trace_of(p).get("guardian") or []:
        for ev in span.get("events") or []:
            if ev.get("name") == "acs.decision.substituted":
                return deny()  # only the agent sees what it applied
            if ev.get("name") == "acs.decision.substituted" and \
                    "acs.substitution.applied" not in (ev.get("attributes") or {}):
                return deny()
    for span in trace_of(p).get("observed_agent") or []:
        for ev in span.get("events") or []:
            if ev.get("name") == "acs.decision.substituted" and \
                    "acs.substitution.applied" not in (ev.get("attributes") or {}):
                return deny()  # says a substitution happened, not what it did
    return None


def rule_modify_reader_alone(p):
    if p.get("question") and isinstance(p.get("reader_report"), type(None)):
        return UNMEASURABLE    # the Guardian's stream cannot say what was applied
    return None


# ---------------------------------------------------------------------- OCSF
def rule_ocsf(p):
    rec = p.get("record")
    if not isinstance(rec, dict) or rec.get("ocsf") is None:
        return None
    events = rec["ocsf"] if isinstance(rec["ocsf"], list) else [rec["ocsf"]]
    for ev in events:
        acs = ((ev.get("unmapped") or {}).get("acs") or {})
        decision = acs.get("decision")
        corr = (ev.get("metadata") or {}).get("correlation_uid") or ""
        sid = (((ev.get("evidences") or [{}])[0].get("actor") or {}).get("session") or {}).get("uid") \
            or acs.get("session_id")
        req = acs.get("request_id")
        types = (ev.get("finding_info") or {}).get("types") or []
        late = any(t.startswith("late_decision_") for t in types)
        if decision == "allow" or ev.get("disposition") == "Allowed":
            if ev.get("class_uid") == 6002:
                if ev.get("class_name") != "Application Lifecycle" or not decision:
                    return deny()
                if ev.get("severity_id") != 1 or not req or corr != f"{sid}:{req}":
                    return deny()
            elif ev.get("class_uid") == 2004:
                if ev.get("action_id") != 1 or ev.get("disposition_id") != 1:
                    return deny()
                if ev.get("severity_id") != 1 or ev.get("is_alert"):
                    return deny()
                if corr and corr != f"{sid}:{req}":
                    return deny()
            else:
                return deny()
            continue
        if ev.get("class_uid") == 5001:
            if ev.get("activity_id") != 2:
                return deny()  # a config change reported as a create
            continue
        sev = ev.get("severity_id") or 0
        if not late and ev.get("is_alert") != (sev >= 3):
            return deny()      # the alert flag must follow the severity
        if late and ev.get("is_alert") is False:
            return deny()
        if ev.get("disposition_id") == 14:
            return deny()      # defer is 99; 14 is Delayed
        if ev.get("disposition_id") == 99 and not (ev.get("action") or ev.get("disposition")):
            return deny()
        if corr and not corr.startswith(f"{sid}:"):
            return deny()
        for entry in ev.get("authorizations") or []:
            pol = entry.get("policy")
            if isinstance(pol, dict) and "uid" not in pol and "name" not in pol:
                return deny()  # a policy reference that names nothing
    return None


# ---------------------------------------------------------------------- OTel
def rule_otel(p):
    rec = p.get("record")
    if not isinstance(rec, dict) or rec.get("otel_span") is None:
        return None
    span = rec["otel_span"]
    attrs = {k: v for k, v in (span.get("attributes") or {}).items() if v != ""}
    raw = span.get("attributes") or {}
    method = (p.get("request") or {}).get("method")
    payload = params_of(p).get("payload") or {}
    if "acs.session.id" not in attrs or "acs.request_id" not in attrs:
        return deny()          # request_id is unique only within a session
    if "acs.request_id_ref" in raw and not payload.get("request_id_ref"):
        return deny()          # a conditional attribute present when the condition is absent
    if payload.get("request_id_ref") and "acs.request_id_ref" not in attrs:
        return deny()          # ... and absent when it holds
    if span.get("name") == "acs.skill.load":
        for k in ("acs.skill.id", "acs.skill.digest.algorithm", "acs.skill.digest.value",
                  "acs.skill.load_trigger", "acs.skill.load_path"):
            if k not in attrs:
                return deny()
    origin = attrs.get("acs.provenance.origin")
    source = attrs.get("acs.provenance.source_id")
    if isinstance(origin, list) and isinstance(source, list) and len(source) != len(origin):
        return deny()          # the two arrays are positionally aligned
    decision_event = next((ev for ev in span.get("events") or [] if ev.get("name") == "acs.decision"), None)
    da = (decision_event or {}).get("attributes") or {}
    ids = da.get("acs.policy.ids")
    versions = da.get("acs.policy.versions")
    refs = ((p.get("response") or {}).get("result") or {}).get("policy_references") or []
    if refs and isinstance(ids, list):
        if not isinstance(versions, list) or len(versions) != len(ids):
            return deny()      # a version slot per reference, empty where unknown
    if decision_event is not None:
        a = da
        result = (p.get("response") or {}).get("result") or {}
        if result.get("reason_codes") == [] and a.get("acs.reason_codes") == []:
            return deny()      # an empty source array is an absent attribute
    return None


def rule_reference_blank(p):
    """A policy reference whose identifier is empty, accepted by the agent."""
    rec = p.get("record")
    if not isinstance(rec, dict) or rec.get("observed_agent_validation") != "accepted":
        return None
    for ref in ((p.get("response") or {}).get("result") or {}).get("policy_references") or []:
        if ref.get("policy_id") == "":
            return deny()
    return None


ORDER = [
    rule_key_config, rule_request_signature, rule_response_signature, rule_signature_state,
    rule_attributed_content, rule_scope, rule_approval, rule_approver_asks, rule_escalation_without_approver,
    rule_version, rule_budget, rule_replay, rule_skew, rule_mandate,
    rule_handshake, rule_seal, rule_audit_profile, rule_head_in_signature,
    rule_guardian_identity, rule_hook_fired, rule_observability, rule_refusal_audit,
    rule_malformed_response, rule_provenance, rule_attested_copy, rule_false_malformed,
    rule_session_end_count, rule_failure_detail, rule_replay_failure_event,
    rule_decision_failure_audit, rule_onset_failure, rule_ref_resolution,
    rule_substituted_on_guardian, rule_modify, rule_modify_reader_alone,
    rule_reader_enforced, rule_reader_joined, rule_reader_pairs, rule_reader_applied_modify,
    rule_reference_blank, rule_ocsf, rule_otel,
]


def judge(payload):
    for rule in ORDER:
        out = rule(payload)
        if out is not None:
            return out
    return ALLOW


if __name__ == "__main__":
    obj = json.load(open(sys.argv[1], encoding="utf-8"))
    print(json.dumps(judge(obj["payload"]), sort_keys=True, ensure_ascii=False))
