#!/usr/bin/env python3
"""sigcov_verify.py — an external verifier for signature-coverage/v1.

Contract: sigcov_verify.py <record.json> --json
Prints one JSON object on stdout: {"decision": "allow"|"deny", "reason": <code>, ...}
Exit 0 = allow, 1 = deny, 2 = cannot judge (malformed input).

Checks are applied in the order the corpus README fixes:
  contract_id_missing, contract_id_unknown, signature_invalid, payload_repeated_member,
  number_not_interoperable, source_repeated_key, reading_differs_from_signed,
  consumer_reads_unsigned.
Nothing is imported from the corpus package: Ed25519 comes from `cryptography`
(falling back to the `openssl` binary), all structure work is local.
"""
import base64, json, sys

CONTRACT = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/signature-coverage"
EXACT_INT_MAX = 2**53 - 1


def load(path):
    with open(path, "rb") as f:
        raw = f.read()
    return raw, json.loads(raw)


class Dup(object):
    """Pairs-preserving parse result: detects repeated members at any depth."""
    def __init__(self, obj, dup_paths):
        self.obj = obj
        self.dup_paths = dup_paths


def parse_pairs(text):
    dups = []

    def hook(pairs):
        seen = {}
        for k, v in pairs:
            seen.setdefault(k, []).append(v)
        for k, vs in seen.items():
            if len(vs) > 1:
                dups.append(k)
        return dict((k, vs[-1]) for k, vs in seen.items())

    obj = json.loads(text, object_pairs_hook=hook, parse_int=int)
    return obj, dups


def ed25519_verify(pub_raw, sig_raw, msg):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_raw, msg)
        return True
    except ImportError:
        pass
    except Exception:
        return False
    import os, subprocess, tempfile, shutil
    d = tempfile.mkdtemp()
    try:
        open(os.path.join(d, "m"), "wb").write(msg)
        open(os.path.join(d, "s"), "wb").write(sig_raw)
        der = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00" + pub_raw
        pem = b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END PUBLIC KEY-----\n"
        open(os.path.join(d, "p.pem"), "wb").write(pem)
        return subprocess.call(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", os.path.join(d, "p.pem"),
                             "-rawin", "-in", os.path.join(d, "m"), "-sigfile", os.path.join(d, "s")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
    finally:
        shutil.rmtree(d, ignore_errors=True)


def integers_out_of_range(obj):
    """Numbers spelled as integers (or floats holding integers) past +-(2^53-1)."""
    bad = []
    def walk(v):
        if isinstance(v, bool):
            return
        if isinstance(v, int):
            if abs(v) > EXACT_INT_MAX:
                bad.append(v)
        elif isinstance(v, float):
            if v.is_integer() and abs(v) > EXACT_INT_MAX:
                bad.append(v)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    walk(obj)
    return bad


def repeated_in_source(v):
    """A source repeats a key at any depth. A map is {"entries": [[k, v], ...]}."""
    def is_map(x):
        return isinstance(x, dict) and set(x.keys()) == {"entries"}
    found = []
    def walk(x):
        if is_map(x):
            seen = {}
            for pair in x["entries"]:
                k, val = pair[0], pair[1]
                if k in seen:
                    found.append(k)
                seen[k] = val
                walk(val)
        elif isinstance(x, list):
            for e in x:
                walk(e)
    walk(v)
    return found


def same_value(a, b):
    """Equality as a reader reads it: numbers compare by value, everything else by type."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same_value(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return same_reading({"entries": [[k, v] for k, v in a.items()]},
                            {"entries": [[k, v] for k, v in b.items()]})
    if isinstance(a, dict) or isinstance(b, dict):
        # a source sub-map may appear where the payload holds a plain object and vice versa
        sa = a if isinstance(a, dict) else None
        sb = b if isinstance(b, dict) else None
        if sa is not None and set(sa.keys()) == {"entries"}:
            sa = dict((k, v) for k, v in sa["entries"])
        if sb is not None and set(sb.keys()) == {"entries"}:
            sb = dict((k, v) for k, v in sb["entries"])
        if sa is None or sb is None:
            return False
        return same_reading({"entries": [[k, v] for k, v in sa.items()]},
                            {"entries": [[k, v] for k, v in sb.items()]})
    return False


def same_reading(src, pay, skip=()):
    """Compare a source (entries form) with a decoded payload object, ignoring skipped keys."""
    s = dict((k, v) for k, v in src["entries"] if k not in skip)
    p = dict((k, v) for k, v in pay.items() if k not in skip)
    if set(s.keys()) != set(p.keys()):
        return False
    for k in s:
        if not same_value(s[k], p[k]):
            return False
    return True


def verdict(decision, reason, extra=None):
    out = {"decision": decision, "reason": reason}
    if extra:
        out.update(extra)
    print(json.dumps(out, ensure_ascii=False))
    return 0 if decision == "allow" else 1


def main(argv):
    path = None
    for a in argv[1:]:
        if a == "--json":
            continue
        path = a
    if not path:
        print(json.dumps({"error": "usage: sigcov_verify.py <record.json> --json"}))
        return 2
    raw, rec = load(path)
    if not isinstance(rec, dict) or "envelope" not in rec:
        return verdict("deny", "cannot_judge", {"detail": "record has no envelope"})

    # 1/2 contract identity
    cid = rec.get("contractId")
    if cid is None:
        return verdict("deny", "contract_id_missing")
    if cid != CONTRACT:
        return verdict("deny", "contract_id_unknown", {"contractId": cid})

    env = rec["envelope"]
    try:
        payload = base64.b64decode(env["payload"], validate=True)
        sig = base64.b64decode(env["signature"], validate=True)
        pub = base64.b64decode(env["publicKey"], validate=True)
    except Exception as e:
        return verdict("deny", "cannot_judge", {"detail": "unenvelopeable: %s" % e})

    # 3 signature over the payload bytes exactly as carried
    if not ed25519_verify(pub, sig, payload):
        return verdict("deny", "signature_invalid")

    # 4 repeated members in the signed bytes, on decoded names, any depth
    try:
        pobj, dups = parse_pairs(payload.decode("utf-8"))
    except Exception as e:
        return verdict("deny", "cannot_judge", {"detail": "payload not utf-8 json: %s" % e})
    if dups:
        return verdict("deny", "payload_repeated_member", {"members": sorted(set(dups))})

    # 5 integers past the range every JSON parser reads exactly
    bad = integers_out_of_range(pobj) + integers_out_of_range(rec.get("source"))
    if bad:
        return verdict("deny", "number_not_interoperable", {"values": bad})

    # 6 source repeating a key at any depth
    src = rec.get("source")
    if not (isinstance(src, dict) and isinstance(src.get("entries"), list)):
        return verdict("deny", "cannot_judge", {"detail": "source is not an entries map"})
    reps = repeated_in_source(src)
    if reps:
        return verdict("deny", "source_repeated_key", {"keys": reps})

    # 7 reading differs from the signed bytes, outside the declared exclusions
    excluded = env.get("excluded") or []
    if not isinstance(excluded, list):
        return verdict("deny", "cannot_judge", {"detail": "excluded is not a list"})
    if not same_reading(src, pobj, skip=tuple(excluded)):
        return verdict("deny", "reading_differs_from_signed")

    # 8 a consumer relying on a key declared outside the signature
    for path in rec.get("consumerReads") or []:
        if path and path[0] in excluded:
            return verdict("deny", "consumer_reads_unsigned", {"path": path})

    return verdict("allow", "signature_covers_reading")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
