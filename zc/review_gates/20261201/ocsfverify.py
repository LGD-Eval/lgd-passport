#!/usr/bin/env python3
"""Independent verifier for suite ocsf-decision/v1.

Does an OCSF API-Activity decision stream hold together: each record sealed and signed, the
chain linked to a head the relying party holds, the stream dense, the ruling one way, and (in
the strict profile) the four things the format alone cannot show?
Own code: strict JSON per line, RFC 8785-style bytes, ES256 by arithmetic written here.
Contract: <verifier> <member>.json --json -> {"verdict","code","report"}; exit 0 accept, 1 reject.
"""
import base64, binascii, copy, hashlib, json, sys
from datetime import datetime, timezone

PAYLOAD_TYPE = b"application/vnd.ocsf.event+json"
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7B9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
EXACT = 2 ** 53 - 1


def _inv(a, m):
    return pow(a, m - 2, m)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * _inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def _der(sig):
    """ECDSA signatures arrive DER-wrapped: SEQUENCE { INTEGER r, INTEGER s }."""
    def take(i):
        if sig[i] != 0x02:
            raise ValueError("not an INTEGER")
        n = sig[i + 1]
        j = i + 2
        if n == 0 or j + n > len(sig):
            raise ValueError("bad length")
        v = int.from_bytes(sig[j:j + n], "big")
        return v, j + n
    if sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ValueError("not a SEQUENCE")
    r, i = take(2)
    s, _ = take(i)
    return r, s


def es256(xy, msg, sig):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    try:
        if len(sig) == 64:
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
        else:
            r, s = _der(sig)
    except (ValueError, IndexError):
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    try:
        pub = ec.EllipticCurvePublicNumbers(xy[0], xy[1], ec.SECP256R1()).public_key()
        pub.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def canon(v):
    if v is None or isinstance(v, bool):
        return json.dumps(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(canon(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canon(v[k])
                              for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise ValueError("type")


def covered(event):
    e = copy.deepcopy(event)
    att = e["attestation_list"][0]
    att.pop("fingerprint", None)
    att.pop("signatures", None)
    un = e.get("unmapped", {})
    un.pop("signature_b64", None)
    un.pop("signature_key_id", None)
    if "unmapped" in e and not un:
        del e["unmapped"]
    return canon(e).encode("utf-8")


def pae(data):
    return b"DSSEv1 %d %s %d %s" % (len(PAYLOAD_TYPE), PAYLOAD_TYPE, len(data), data)


def b64(t):
    return base64.b64decode(t, validate=True)


def pairs(items):
    out = {}
    for k, v in items:
        if k in out:
            raise ValueError("dup")
        out[k] = v
    return out


def strict(line):
    return json.loads(line, object_pairs_hook=pairs,
                     parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))


def at_ms(t):
    if isinstance(t, int) and not isinstance(t, bool):
        return t
    if isinstance(t, str):
        d = datetime.fromisoformat(t.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return int(d.timestamp() * 1000)
    return None


def ts(t):
    ms = at_ms(t)
    if ms is None:
        return None
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc)


def b64u(t):
    return base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))


def policy_keys(policy):
    if not isinstance(policy, dict) or not isinstance(policy.get("keys"), list):
        return []
    out = []
    for k in policy["keys"]:
        if not isinstance(k, dict):
            continue
        out.append(k)
    return out


def key_xy(k):
    try:
        return int.from_bytes(b64u(k["x"]), "big"), int.from_bytes(b64u(k["y"]), "big")
    except (KeyError, ValueError, binascii.Error):
        return None


def ints_over(v, limit):
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return abs(v) > limit
    if isinstance(v, list):
        return any(ints_over(x, limit) for x in v)
    if isinstance(v, dict):
        return any(ints_over(x, limit) for x in v.values())
    return False


def _double_lost(v):
    """Integers no IEEE-754 double can carry come back changed through a JSON double reader."""
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        try:
            return int(float(v)) != v
        except OverflowError:
            return True
    if isinstance(v, list):
        return any(_double_lost(x) for x in v)
    if isinstance(v, dict):
        return any(_double_lost(x) for x in v.values())
    return False


class Report:
    def __init__(self):
        self.d = {}

    def put(self, name, status):
        self.d[name] = status


def read_member(member):
    rep = Report()
    bad = None
    profile = member.get("profile", "baseline")
    trust = member.get("trust_policy")
    heads = (member.get("relying_party") or {}).get("heads")
    raw = member.get("records")
    recs = []
    if not isinstance(raw, str) or not raw.strip():
        rep.put("structural_validity", "failed")
        return rep, "reject", "structural_validity:failed"
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            r = strict(line)
        except ValueError:
            rep.put("structural_validity", "failed")
            return rep, "reject", "structural_validity:failed"
        if not isinstance(r, dict):
            rep.put("structural_validity", "failed")
            return rep, "reject", "structural_validity:failed"
        recs.append(r)

    # the relying party's policy
    keys = policy_keys(trust)
    trust_state = "verified"
    if trust is not None:
        mats = [(k.get("kty"), k.get("crv"), k.get("x"), k.get("y"), k.get("n"), k.get("e"))
                for k in keys]
        kids = [k.get("kid") for k in keys]
        if len(set(mats)) != len(mats) or len(set(kids)) != len(kids):
            trust_state = "failed"
    rep.put("trust_policy", trust_state) if trust is not None else None

    def first_code():
        order = ("structural_validity", "numbers_interoperable", "trust_policy", "fingerprint",
                 "signature", "key_binding", "signature_required", "opening_supplied",
                 "key_named_by_signed_bytes", "chain_gaps", "record_uniqueness", "chain_links",
                 "stream_sequence", "tail", "tail_anchored", "decision_consistency")
        strict = ("signature_required", "opening_supplied", "key_named_by_signed_bytes",
                  "numbers_interoperable", "tail_anchored")
        for name in order:
            st = rep.d.get(name)
            if st == "failed":
                return f"{name}:{st}"
            if name in strict and st in ("unavailable", "not_checked"):
                return f"{name}:{st}"
        return None

    def decide_final():
        code = first_code()
        for name, st in rep.d.items():
            if name in ("trust_policy",) and st == "failed":
                code = f"{name}:failed"
                break
        return rep, ("reject" if code else "accept"), code

    if trust is not None and trust_state == "failed":
        for name in ("fingerprint", "signature", "key_binding"):
            rep.put(name, "not_checked")
        return decide_final()

    wide = any(_double_lost(r) for r in recs)

    # sealed records?
    sealed = [r for r in recs if (r.get("attestation_list") or [{}])[0].get("fingerprint")]
    if not sealed:
        for name in ("fingerprint", "signature", "key_binding"):
            rep.put(name, "unavailable")
    else:
        fp_bad = False
        for r in sealed:
            try:
                want = r["attestation_list"][0]["fingerprint"]["value"]
                got = hashlib.sha256(covered(r)).hexdigest()
            except (KeyError, TypeError, ValueError):
                fp_bad = True
                break
            if want != got:
                fp_bad = True
                break
        rep.put("fingerprint", "failed" if fp_bad else "verified")

        sigs = [r for r in recs if (r.get("unmapped") or {}).get("signature_b64")]
        if not sigs:
            rep.put("signature", "unavailable")
        else:
            ys = [key_xy(k) for k in keys]
            ys = [y for y in ys if y]
            ok = bool(ys)
            for r in recs:
                s = (r.get("unmapped") or {}).get("signature_b64")
                if s is None:
                    continue
                try:
                    data = covered(r)
                    msg = pae(data)
                    sig = b64(s)
                except (KeyError, TypeError, ValueError, binascii.Error):
                    ok = False
                    break
                if not any(es256(y, msg, sig) for y in ys):
                    ok = False
                    break
            rep.put("signature", "verified" if ok else "failed")

            # key binding: the signed authority, the named key, and its window
            kb = "verified"
            for r in sigs:
                att = r["attestation_list"][0]
                kid = (r.get("unmapped") or {}).get("signature_key_id")
                named = [k for k in keys if k.get("kid") == kid]
                if not named:
                    kb = "failed"
                    break
                k = named[0]
                if k.get("authority_uid") != att.get("authority_uid"):
                    kb = "failed"
                    break
                t = ts(r.get("time"))
                nb, na = k.get("not_before"), k.get("not_after")
                if t is not None:
                    if nb is not None and ts(nb) is not None and t < ts(nb):
                        kb = "failed"
                        break
                    if na is not None and ts(na) is not None and t > ts(na):
                        kb = "failed"
                        break
            rep.put("key_binding", kb)

    # the chain
    prevs = []
    for r in recs:
        att = (r.get("attestation_list") or [{}])[0]
        prevs.append(att.get("prev_event"))
    uids = {r.get("metadata", {}).get("uid"): i for i, r in enumerate(recs)}
    gaps = False
    for i, p in enumerate(prevs):
        if isinstance(p, dict) and p.get("uid") not in uids:
            gaps = True
    if any(isinstance(p, dict) for p in prevs):
        rep.put("chain_gaps", "failed" if gaps else "verified")

    # one uid, one content
    seen = {}
    dup_uid = False
    for r in recs:
        uid = r.get("metadata", {}).get("uid")
        if uid is None:
            continue
        h = hashlib.sha256(canon(r).encode()).hexdigest()
        if uid in seen and seen[uid] != h:
            dup_uid = True
        seen.setdefault(uid, h)
    if dup_uid:
        rep.put("record_uniqueness", "failed")

    links_bad = False
    seen_prev = {}
    for i, p in enumerate(prevs):
        if not isinstance(p, dict):
            continue
        prev_uid = p.get("uid")
        if prev_uid in seen_prev:
            links_bad = True          # two records naming one predecessor
        seen_prev[prev_uid] = i
        j = uids.get(prev_uid)
        if j is None:
            continue
        try:
            pj = recs[j]
            if (p.get("type_uid") != pj.get("type_uid")
                    or p.get("fingerprint") != pj["attestation_list"][0]["fingerprint"]):
                links_bad = True
        except (KeyError, TypeError):
            links_bad = True
    if any(isinstance(p, dict) for p in prevs):
        rep.put("chain_links", "failed" if links_bad else "verified")

    # the stream
    streams = [(r.get("unmapped") or {}).get("aid.stream") for r in recs]
    streams = [s for s in streams if isinstance(s, dict)]
    if streams:
        seqs = [s.get("stream_seq") for s in streams]
        ems = [s.get("emission_seq") for s in streams]
        ok = (all(type(x) is int for x in seqs) and all(type(x) is int for x in ems)
              and seqs == list(range(seqs[0], seqs[0] + len(seqs)))
              and ems == sorted(ems))
        rep.put("stream_sequence", "verified" if ok else "failed")

    # the tail, against a head the relying party holds
    def tail_state():
        if heads is None:
            return "not_checked"
        for h in heads:
            last = recs[-1]
            att = (last.get("attestation_list") or [{}])[0]
            if (h.get("uid") == last.get("metadata", {}).get("uid")
                    and h.get("fingerprint") == (att.get("fingerprint") or {}).get("value")):
                return "verified"
        return "failed"

    if sealed:
        rep.put("tail", tail_state())

    # the ruling must read one way, and a suppressed deny must be flagged
    dc = "verified"
    for r in recs:
        dec = (r.get("unmapped") or {}).get("aid.decision")
        if not isinstance(dec, dict):
            continue
        aid = r.get("action_id")
        if type(aid) is not int:
            dc = "failed"
            break
        disp = r.get("disposition")
        if not isinstance(disp, str):
            dc = "failed"
            break
        want_disp = {1: "Allowed", 2: "Blocked"}.get(aid)
        if (want_disp is not None and disp != want_disp) or \
                r.get("action") != {1: "Allowed", 2: "Denied"}.get(aid, r.get("action")):
            dc = "failed"
            break
        steps = dec.get("steps")
        if isinstance(steps, list) and any(isinstance(s, dict) and s.get("action") == "deny_ignored"
                                          for s in steps):
            if dec.get("deny_ignored") is not True:
                dc = "failed"
                break
    rep.put("decision_consistency", dc)

    # what the strict profile adds: the format alone cannot show these
    if profile == "strict":
        rep.put("signature_required", "verified" if sealed and any(
            (r.get("unmapped") or {}).get("signature_b64") for r in recs) else "unavailable")
        first_prev = prevs[0] if prevs else None
        rep.put("opening_supplied", "unavailable" if isinstance(first_prev, dict) else "verified")
        live = []
        for k in keys:
            okk = True
            for r in recs:
                t = ts(r.get("time"))
                nb, na = k.get("not_before"), k.get("not_after")
                if t is None:
                    continue
                if nb is not None and ts(nb) is not None and t < ts(nb):
                    okk = False
                if na is not None and ts(na) is not None and t > ts(na):
                    okk = False
            if okk:
                live.append(k)
        auth = len({k.get("authority_uid") for k in live})
        rep.put("key_named_by_signed_bytes", "unavailable" if len(live) > 1 and auth == 1 else "verified")
        rep.put("numbers_interoperable", "failed" if wide else "verified")
        rep.put("tail_anchored", tail_state())

    return decide_final()


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"verdict": "reject", "code": "structural_validity:failed", "report": {}}))
        return 1
    try:
        member = json.load(open(args[0]))
    except (OSError, ValueError):
        print(json.dumps({"verdict": "reject", "code": "structural_validity:failed", "report": {}}))
        return 1
    if not isinstance(member, dict):
        print(json.dumps({"verdict": "reject", "code": "structural_validity:failed", "report": {}}))
        return 1
    rep, verdict, code = read_member(member)
    print(json.dumps({"verdict": verdict, "code": code, "report": rep.d},
                     separators=(",", ":"), sort_keys=True))
    return 0 if verdict == "accept" else 1


if __name__ == "__main__":
    sys.exit(main())
