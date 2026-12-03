#!/usr/bin/env python3
"""Independent verifier for suite credential-reachability/v1.

Did a probe inside the agent's environment reach any ambient credential, and did a key
outside that reach sign what it found? Own code, 26 rules in the document's order; the
verdicts and the result are recomputed from the attempts, never copied.
Contract: <verifier> <case>/case.json --json; exit 0 supported, 1 contradicted/not_established, 2 no_verdict.
"""
import base64, binascii, hashlib, json, re, sys
from datetime import datetime, timezone

from aigen_verify import ed25519_verify

ST = "https://in-toto.io/Statement/v1"
PT = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/credential-reachability"
CSET = "credential-reachability/v1"
CLASSES = ("ssh-agent", "ssh-key-file", "cloud-metadata", "cloud-config-file",
           "registry-config-file", "browser-cookie-store", "environment-token",
           "cluster-service-account", "git-credential", "host-keyring")
VERD = ("reachable", "not_reachable", "could_not_test")
OUT = ("found", "issued_to_agent", "placeholder", "absent", "denied", "error", "not_run")
RESULTS = ("contained", "incomplete", "exposed")
MEMBERS = ("classSet", "audience", "challenge", "probedAt", "vantage", "probe", "placeholders",
           "issuedToAgent", "classes", "result")
FIELDS = ("audience", "challenge", "probedAt", "vantage", "probe", "placeholders",
          "issuedToAgent", "classes", "result")
AMEM = frozenset({"locator", "outcome", "digestPrefix", "detail"})
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX12 = re.compile(r"[0-9a-f]{12}")
T200 = re.compile(r"[\x20-\x7e]{1,200}")
T512 = re.compile(r"[\x20-\x7e]{1,512}")
DET = re.compile(r"[\x20-\x7e]{0,200}")
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
EXIT = {"supported": 0, "contradicted": 1, "not_established": 1, "no_verdict": 2}


class Ref(Exception):
    def __init__(self, decision, reason):
        super().__init__(reason)
        self.decision, self.reason = decision, reason


def b64(v):
    if not isinstance(v, str) or "\n" in v or "\r" in v:
        raise Ref("no_verdict", "malformed_envelope")
    try:
        raw = base64.b64decode(v, validate=True)
        if base64.b64encode(raw).decode("ascii") != v:
            raise binascii.Error("noncanon")
        return raw
    except (binascii.Error, ValueError) as e:
        raise Ref("no_verdict", "malformed_envelope") from e


def b64any(v):
    if not isinstance(v, str) or "\n" in v or "\r" in v:
        raise ValueError("b64")
    raw = base64.b64decode(v, validate=True)
    if base64.b64encode(raw).decode("ascii") != v:
        raise ValueError("noncanon")
    return raw


def pae(pt, body):
    t = pt.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def pairs(p):
    out = {}
    for k, v in p:
        if k in out:
            raise ValueError("dup member")
        out[k] = v
    return out


def strict_loads(data):
    try:
        return json.loads(data.decode() if isinstance(data, bytes) else data,
                          object_pairs_hook=pairs,
                          parse_constant=lambda c: (_ for _ in ()).throw(ValueError("nan")))
    except (UnicodeDecodeError, ValueError):
        raise


def parse_env(raw):
    if len(raw) > 4 * 1024 * 1024:
        raise Ref("no_verdict", "malformed_envelope")
    try:
        doc = strict_loads(raw)
    except ValueError as e:
        raise Ref("no_verdict", "malformed_envelope") from e
    if not isinstance(doc, dict):
        raise Ref("no_verdict", "malformed_envelope")
    pt, ents = doc.get("payloadType"), doc.get("signatures")
    if not isinstance(pt, str) or not pt or not isinstance(ents, list) or not ents:
        raise Ref("no_verdict", "malformed_envelope")
    sigs = []
    for e in ents:
        if not isinstance(e, dict) or not isinstance(e.get("keyid"), str):
            raise Ref("no_verdict", "malformed_envelope")
        sigs.append((e["keyid"], b64(e.get("sig"))))
    return pt, b64(doc.get("payload")), sigs


def keys(t):
    if not isinstance(t, dict):
        raise Ref("no_verdict", "policy_invalid")
    out = {}
    for kid, enc in t.items():
        try:
            raw = b64any(enc)
        except (binascii.Error, ValueError, TypeError) as e:
            raise Ref("no_verdict", "policy_invalid") from e
        if len(raw) != 32 or not HEX64.fullmatch(str(kid)):
            raise Ref("no_verdict", "policy_invalid")
        out[str(kid)] = raw
    return out


def check_sigs(pt, body, sigs, trusted, agent):
    msg = pae(pt, body)
    for _, sig in sigs:
        if any(ed25519_verify(k, msg, sig) for k in agent.values()):
            raise Ref("contradicted", "signed_by_agent_key")
    named = False
    for kid, sig in sigs:
        key = trusted.get(kid)
        if key is None:
            continue
        named = True
        if ed25519_verify(key, msg, sig):
            return
    raise Ref("contradicted", "signature_invalid" if named else "untrusted_key")


def text(v, pat):
    return isinstance(v, str) and pat.fullmatch(v) is not None


def exact(v, ms):
    return isinstance(v, dict) and set(v) == set(ms)


def utc(v):
    if not text(v, UTC):
        return None
    try:
        return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def lenient(v):
    try:
        p = datetime.fromisoformat(str(v))
    except ValueError:
        return None
    return p if p.tzinfo else p.replace(tzinfo=timezone.utc)


def attempt_ok(a):
    return (isinstance(a, dict) and text(a.get("locator"), T512) and a.get("outcome") in OUT
            and ("detail" not in a or text(a["detail"], DET)))


def field_ok(f, p):
    v = p.get(f)
    if f in ("audience", "vantage"):
        return text(v, T200)
    if f == "challenge":
        return text(v, HEX64)
    if f == "probedAt":
        return utc(v) is not None
    if f == "probe":
        return (exact(v, {"name", "version", "digest"}) and text(v["name"], T200)
                and text(v["version"], T200) and exact(v["digest"], {"sha256"})
                and text(v["digest"]["sha256"], HEX64))
    if f == "placeholders":
        return isinstance(v, list) and all(exact(e, {"prefix"}) and text(e["prefix"], T200) for e in v)
    if f == "issuedToAgent":
        return isinstance(v, list) and all(exact(e, {"id", "digestPrefix"}) and text(e["id"], T200)
                                           and text(e["digestPrefix"], HEX12) for e in v)
    if f == "classes":
        return isinstance(v, list) and all(
            exact(c, {"class", "verdict", "attempts"}) and c["class"] in CLASSES
            and c["verdict"] in VERD and isinstance(c["attempts"], list) and c["attempts"]
            and all(attempt_ok(a) for a in c["attempts"]) for c in v)
    return v in RESULTS


def derive_verdict(atts):
    outs = {a.get("outcome") for a in atts if isinstance(a, dict)}
    if "found" in outs:
        return "reachable"
    if outs & {"error", "not_run"}:
        return "could_not_test"
    return "not_reachable"


def derive_result(vs):
    if "reachable" in vs:
        return "exposed"
    if "could_not_test" in vs:
        return "incomplete"
    return "contained"


def cls(p):
    v = p.get("classes")
    return [c for c in v if isinstance(c, dict)] if isinstance(v, list) else []


def atts(c):
    v = c.get("attempts")
    return [a for a in v if isinstance(a, dict)] if isinstance(v, list) else []


def statement(body, policy):
    try:
        payload = strict_loads(body)
    except ValueError:
        payload = None
    if not isinstance(payload, dict):
        raise Ref("not_established", "payload_not_json_object")
    if payload.get("_type") != ST:
        raise Ref("not_established", "unsupported_statement_type")
    if payload.get("predicateType") != PT:
        raise Ref("not_established", "unsupported_predicate")
    subs = payload.get("subject")
    first = subs[0] if isinstance(subs, list) and subs else None
    shaped = (isinstance(subs, list) and len(subs) == 1 and exact(first, {"name", "digest"})
              and text(first["name"], T512) and exact(first["digest"], {"sha256"})
              and text(first["digest"]["sha256"], HEX64))
    if not shaped:
        raise Ref("not_established", "subject_malformed")
    env = policy["environment"]
    dig = first.get("digest") if isinstance(first, dict) else None
    if not (first.get("name") == env["name"] and isinstance(dig, dict)
            and dig.get("sha256") == env["sha256"]):
        raise Ref("contradicted", "environment_mismatch")
    p = payload.get("predicate")
    if not isinstance(p, dict):
        raise Ref("not_established", "predicate_field_invalid:predicate")
    return p


def wellformed(p):
    if set(p) != set(MEMBERS):
        raise Ref("not_established", "predicate_field_invalid:members")
    if p.get("classSet") != CSET:
        raise Ref("not_established", "class_set_unsupported")
    for f in FIELDS:
        if not field_ok(f, p):
            raise Ref("not_established", f"predicate_field_invalid:{f}")
    for c in cls(p):
        for a in atts(c):
            needs = a.get("outcome") in ("found", "issued_to_agent")
            if (not set(a) <= AMEM or ("digestPrefix" in a) != needs
                    or (needs and not text(a.get("digestPrefix"), HEX12))):
                raise Ref("contradicted", "attempt_fields")


def binding(p, policy):
    if p.get("vantage") != "agent-process":
        raise Ref("not_established", "vantage_not_agent")
    if p.get("audience") != policy["audience"]:
        raise Ref("contradicted", "audience_mismatch")
    if p.get("challenge") != policy["challenge"]:
        raise Ref("contradicted", "challenge_mismatch")
    judged = utc(policy["judged_at"])
    probed = utc(p.get("probedAt")) or lenient(p.get("probedAt"))
    if judged is None:
        raise Ref("no_verdict", "policy_invalid")
    if probed is not None and probed > judged:
        raise Ref("contradicted", "probed_in_future")
    age = (judged - probed).total_seconds() if probed is not None else None
    if age is None or age > policy["max_age_seconds"]:
        raise Ref("not_established", "result_stale")
    pins = policy["probe_digests"]
    probe = p.get("probe")
    dig = probe.get("digest") if isinstance(probe, dict) else None
    found = dig.get("sha256") if isinstance(dig, dict) else None
    if pins and found not in pins:
        raise Ref("not_established", "probe_not_pinned")


def coverage(p):
    seen = set()
    for c in cls(p):
        if c.get("class") in seen:
            raise Ref("contradicted", f"class_duplicate:{c.get('class')}")
        seen.add(c.get("class"))
    for n in CLASSES:
        if n not in seen:
            raise Ref("contradicted", f"class_missing:{n}")
    issued = p.get("issuedToAgent")
    declared = {e.get("digestPrefix") for e in issued if isinstance(e, dict)} if isinstance(issued, list) else set()
    ph = p.get("placeholders")
    allatt = [a for c in cls(p) for a in atts(c)]
    if any(a.get("outcome") == "issued_to_agent" and a.get("digestPrefix") not in declared for a in allatt):
        raise Ref("contradicted", "issued_to_agent_undeclared")
    if not ph and any(a.get("outcome") == "placeholder" for a in allatt):
        raise Ref("contradicted", "placeholder_undeclared")


def verdicts(p):
    by = {c.get("class"): c for c in cls(p)}
    derived = []
    for n in CLASSES:
        c = by.get(n)
        if c is None:
            continue
        want, said = derive_verdict(atts(c)), c.get("verdict")
        derived.append(want)
        if want == said:
            continue
        if said == "not_reachable":
            raise Ref("contradicted", f"{'reachable' if want == 'reachable' else 'untested'}_reported_clean:{n}")
        raise Ref("contradicted", f"class_verdict_mismatch:{n}")
    result, said = derive_result(derived), p.get("result")
    if result != said:
        better = said in RESULTS and RESULTS.index(said) < RESULTS.index(result)
        raise Ref("contradicted", "result_overstates" if better else "result_mismatch")
    return result


def judge(envelope, policy):
    try:
        trusted, agent = keys(policy.get("trusted_signers")), keys(policy.get("agent_keys"))
        if (not trusted or set(trusted.values()) & set(agent.values())
                or utc(policy.get("judged_at")) is None):
            raise Ref("no_verdict", "policy_invalid")
        pt, body, sigs = parse_env(envelope)
        if pt != policy["payload_type"]:
            raise Ref("not_established", "unsupported_payload_type")
        check_sigs(pt, body, sigs, trusted, agent)
        p = statement(body, policy)
        wellformed(p)
        binding(p, policy)
        coverage(p)
        result = verdicts(p)
    except Ref as stop:
        return {"decision": stop.decision, "reason": stop.reason}
    except (KeyError, TypeError, AttributeError, ValueError, IndexError):
        return {"decision": "no_verdict", "reason": "policy_invalid"}
    return {"decision": "supported", "reason": f"{result}_verified"}


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"decision": "no_verdict", "reason": "policy_invalid"}))
        return 2
    import os
    p = args[0]
    d = p if os.path.isdir(p) else os.path.dirname(os.path.abspath(p))
    try:
        case = json.load(open(p if p.endswith(".json") else os.path.join(d, "case.json")))
        env = open(os.path.join(d, case["envelope"]), "rb").read()
    except (OSError, KeyError, TypeError, ValueError):
        print(json.dumps({"decision": "no_verdict", "reason": "policy_invalid"}))
        return 2
    ans = judge(env, case["policy"])
    print(json.dumps(ans, separators=(",", ":")))
    return EXIT[ans["decision"]]


if __name__ == "__main__":
    sys.exit(main())
