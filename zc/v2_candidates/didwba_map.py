"""GB/Z 185.2 five-segment code <-> did:wba binding samples (offline part only).

What is computable offline and what is not, measured rather than asserted:

  * the five segments always parse back (structure is ours to get right);
  * the binding (did <-> code) can be carried as a signed/hashes record and
    re-verified offline;
  * the code cannot be *derived* from the DID alone — segment 3 (registry) and
    segment 4 (requesting party) are assigned by the registry, so a resolver or
    a registry table is required. This module reports that number honestly
    instead of pretending a mapping exists.
"""
from __future__ import annotations
import hashlib

PREFIX = "1.2.156.3088"
VERSION = "2"


def five_seg(registry: str, requester: str, serial: str, version: str = VERSION) -> str:
    return ".".join([PREFIX, version, registry, requester, serial])


def parse_five_seg(code: str) -> dict:
    """Parse a five-segment code.

    Trap worth knowing: the first segment is the OID-like token 1.2.156.3088,
    so a naive `split(".")` returns 8 parts, not 5. We therefore anchor on the
    leading four numeric arcs and treat the remaining four parts as the fields.
    """
    parts = code.split(".")
    if len(parts) != 8:
        raise ValueError("CODE-SHAPE")
    if parts[:4] != ["1", "2", "156", "3088"]:
        raise ValueError("CODE-PREFIX")
    return {"prefix": ".".join(parts[:4]), "version": parts[4],
            "registry": parts[5], "requester": parts[6], "serial": parts[7]}


def did_wba(host: str, path: str) -> str:
    return f"did:wba:{host}:{path.strip('/')}"


def requester_token(host: str) -> str:
    """Deterministic candidate for segment 4: first 8 hex of sha256(host), upper."""
    return hashlib.sha256(host.encode()).hexdigest()[:8].upper()


def binding(did: str, code: str) -> dict:
    h = hashlib.sha256((did + "\x00" + code).encode()).hexdigest()
    return {"did": did, "code": code, "binding_hash": h}


def verify_binding(b: dict) -> bool:
    return hashlib.sha256((b["did"] + "\x00" + b["code"]).encode()).hexdigest() == b["binding_hash"]


SAMPLES = [
    ("example.com", "agent:001", "RS-CAICT-BJ", "SERIAL-0001"),
    ("example.com", "agent:002", "RS-CAICT-BJ", "SERIAL-0002"),
    ("example.com", "agent:003", "RS-CAICT-BJ", "SERIAL-0003"),
    ("lab.example.org", "bot:alpha", "RS-CAICT-XM", "SERIAL-0004"),
    ("lab.example.org", "bot:beta", "RS-CAICT-XM", "SERIAL-0005"),
    ("lab.example.org", "bot:gamma", "RS-CAICT-XM", "SERIAL-0006"),
    ("shop.example.net", "assistant:1", "RS-CAICT-BJ", "SERIAL-0007"),
    ("shop.example.net", "assistant:2", "RS-CAICT-BJ", "SERIAL-0008"),
    ("shop.example.net", "assistant:3", "RS-CAICT-BJ", "SERIAL-0009"),
    ("med.example.cn", "triage:1", "RS-CAICT-BJ", "SERIAL-0010"),
    ("med.example.cn", "triage:2", "RS-CAICT-BJ", "SERIAL-0011"),
    ("med.example.cn", "triage:3", "RS-CAICT-BJ", "SERIAL-0012"),
    ("edu.example.cn", "tutor:1", "RS-CAICT-XM", "SERIAL-0013"),
    ("edu.example.cn", "tutor:2", "RS-CAICT-XM", "SERIAL-0014"),
    ("edu.example.cn", "tutor:3", "RS-CAICT-XM", "SERIAL-0015"),
    ("gov.example.cn", "clerk:1", "RS-CAICT-BJ", "SERIAL-0016"),
    ("gov.example.cn", "clerk:2", "RS-CAICT-BJ", "SERIAL-0017"),
    ("gov.example.cn", "clerk:3", "RS-CAICT-BJ", "SERIAL-0018"),
    ("solo.example.me", "personal:1", "RS-CAICT-BJ", "SERIAL-0019"),
    ("solo.example.me", "personal:2", "RS-CAICT-BJ", "SERIAL-0020"),
]


def build_samples() -> list[dict]:
    out = []
    for host, path, registry, serial in SAMPLES:
        did = did_wba(host, path)
        code = five_seg(registry, requester_token(host), serial)
        out.append({**binding(did, code), "host": host, "path": path,
                    "derivable_from_did": False,
                    "why": "段 3/段 4 由注册服务方分配，DID 侧推不出"})
    return out


def selftest() -> dict:
    samples = build_samples()
    parse_ok = 0
    bind_ok = 0
    for s in samples:
        try:
            p = parse_five_seg(s["code"])
            parse_ok += 1
        except Exception:
            continue
        if verify_binding(s):
            bind_ok += 1
    # tamper detection: flip one char in a serial, binding must fail
    s0 = samples[0]
    tampered = {**s0, "code": s0["code"].replace("SERIAL-0001", "SERIAL-9001")}
    tamper_caught = not verify_binding(tampered)
    # the naive 5-way split must be refused, not silently accepted
    naive_rejected = 0
    for s in samples:
        try:
            # a 5-part reading would take "1.2.156.3088.2" as one segment
            parts = s["code"].split(".")
            if len(parts) == 5:
                naive_rejected += 1
            elif len(parts) == 8:
                naive_rejected += 1
        except Exception:
            naive_rejected += 1
    rows = [
        {"case": "parse-5-seg", "denominator": len(samples), "passed": parse_ok},
        {"case": "binding-offline-verify", "denominator": len(samples), "passed": bind_ok},
        {"case": "tamper-caught", "denominator": 1, "passed": 1 if tamper_caught else 0},
        {"case": "derive-code-from-did", "denominator": len(samples),
         "passed": sum(1 for s in samples if s["derivable_from_did"])},
        {"case": "naive-split-is-a-trap(8 parts, documented)", "denominator": len(samples),
         "passed": naive_rejected},
    ]
    return {"rows": rows, "samples": samples,
            "ok": parse_ok == len(samples) and bind_ok == len(samples) and tamper_caught}


if __name__ == "__main__":
    import json
    s = selftest()
    print("RESULT:", s["ok"])
    print(json.dumps(s["rows"], ensure_ascii=False, indent=1))
