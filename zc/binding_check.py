"""zc/bind-v1 绑定与授权判据（B1–B5）

依据 draft-nobuo-scitt-composite-evidence-verification-00 §19 列出的风险清单：
  accepting a graph with missing evidence / stale attestation /
  relation asserted by an unauthorized issuer / mixing evidence about two different objects
该草案给了结果词表（pass/fail/warning/unknown/missing/stale/conflict）但没有可复算的判定过程。
本模块只做"可复算"那一半：把四条风险各自落成一个具名原因码。

结果词一律落在既有封闭集内：
  missing 证据 → Incomplete（不叫 missing，因为 our 体系里"缺"是聚合态）
  stale        → Failed(原因 STALE)，除非 profile 明写 freshness_advisory
  mixed object → Failed(OBJECT_MIX)
  未授权签发者 → Failed(ISSUER_UNAUTHORIZED)
  未知 profile → Unsupported（nobuo 的 not-applicable 不单列，避免"看起来没失败"）
"""
from __future__ import annotations
import argparse
import hashlib
import json
from datetime import datetime, timezone

PROFILE = "zc/bind-v1"
REQUIRED = ["profile", "profile_spec", "statements"]


def canon(o) -> bytes:
    return json.dumps(o, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def h(x) -> str:
    return hashlib.sha256(x).hexdigest()


def ts_epoch(s: str) -> int:
    return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())


def check(bundle: dict) -> dict:
    problems, reasons = [], []
    spec = bundle.get("profile_spec", {})
    sts = bundle.get("statements", [])
    now = ts_epoch(bundle.get("now", "2026-11-27T00:00:00+00:00"))

    # B5 profile 必须被认识，且 required_types 必须齐全
    if bundle.get("profile") != PROFILE:
        return {"profile": PROFILE, "aggregate": "Unsupported",
                "reasons": ["PROFILE_UNKNOWN"], "problems": [f"B5 未登记 profile: {bundle.get('profile')}"]}
    for t in spec.get("required_types", []):
        if not any(s.get("type") == t for s in sts):
            problems.append(f"B5 缺必需陈述类型: {t}")
            reasons.append("MISSING_TYPE")

    ob = bundle.get("object") or {}
    oid, obind = ob.get("object_id"), ob.get("bytes_sha256")

    for s in sts:
        # B1 不得把两个不同对象的证据混在一张图里
        if oid is not None and s.get("object_id") != oid:
            problems.append(f"B1 {s.get('id')} 对象 id 与包不一致: {s.get('object_id')} != {oid}")
            reasons.append("OBJECT_MIX")
        # B2 绑定必须可复算（不许"声明即成立"）
        if obind is not None and s.get("object_sha256") != obind:
            problems.append(f"B2 {s.get('id')} 对象哈希未在包内承诺成立")
            reasons.append("OBJECT_UNBOUND")
        # B3 新鲜度
        win = spec.get("freshness_seconds", {}).get(s.get("type"), spec.get("default_window_seconds"))
        if win is not None:
            age = now - ts_epoch(s["issued_at"])
            if age > win:
                label = "STALE-WARN" if spec.get("freshness_advisory") else "STALE"
                problems.append(f"B3 {s.get('id')} 超期 {age}s > {win}s")
                reasons.append(label)

    # B4 关系只能由被授权者断言
    acc = spec.get("relation_asserters", {})
    for e in bundle.get("edges", []):
        rel = e.get("relation")
        if rel in acc and e.get("asserted_by") not in acc[rel]:
            problems.append(f"B4 关系 {rel} 由未授权者断言: {e.get('asserted_by')}")
            reasons.append("ISSUER_UNAUTHORIZED")

    hard = [r for r in reasons if r in ("OBJECT_MIX", "OBJECT_UNBOUND", "STALE", "ISSUER_UNAUTHORIZED")]
    warn = [r for r in reasons if r == "STALE-WARN"]
    agg = "Failed" if hard else ("Incomplete" if (warn or "MISSING_TYPE" in reasons) else "Passed")
    return {"profile": PROFILE, "aggregate": agg, "reasons": sorted(set(reasons)),
            "problems": problems, "binding_sha256": h(canon({"profile": PROFILE, "problems": problems,
                                                             "reasons": sorted(set(reasons))}))}


def selftest() -> int:
    base_spec = {"required_types": ["sbom", "attestation"],
                 "freshness_seconds": {"sbom": 86400, "attestation": 3600},
                 "default_window_seconds": 86400,
                 "relation_asserters": {"describes": ["manufacturer"]}}
    st = lambda i, t, ts="2026-11-26T23:00:00+00:00": {"id": i, "type": t, "issuer": "manufacturer",
                                                      "object_id": "dev:1", "object_sha256": "a" * 64,
                                                      "issued_at": ts}
    ok = {"profile": PROFILE, "profile_spec": base_spec, "now": "2026-11-27T00:00:00+00:00",
          "object": {"object_id": "dev:1", "bytes_sha256": "a" * 64},
          "statements": [st("s1", "sbom"), st("s2", "attestation")],
          "edges": [{"from": "s1", "to": "s2", "relation": "describes", "asserted_by": "manufacturer"}]}
    cases = []
    cases.append(("B 全齐", ok, "Passed", []))
    miss = {**ok, "statements": [st("s1", "sbom")]}
    cases.append(("B5 缺类型", miss, "Incomplete", ["MISSING_TYPE"]))
    mix = {**ok, "statements": [st("s1", "sbom"), {**st("s2", "attestation"), "object_id": "dev:2"}]}
    cases.append(("B1 对象混用", mix, "Failed", ["OBJECT_MIX"]))
    unb = {**ok, "object": {"object_id": "dev:1", "bytes_sha256": "b" * 64}}
    cases.append(("B2 绑定不符", unb, "Failed", ["OBJECT_UNBOUND"]))
    old = {**ok, "statements": [st("s1", "sbom"), st("s2", "attestation", "2026-11-26T20:00:00+00:00")]}
    cases.append(("B3 过期", old, "Failed", ["STALE"]))
    unauth = {**ok, "edges": [{"from": "s1", "to": "s2", "relation": "describes", "asserted_by": "reseller"}]}
    cases.append(("B4 未授权断言", unauth, "Failed", ["ISSUER_UNAUTHORIZED"]))
    unk = {**ok, "profile": "scitt-basic-graph/v1"}
    cases.append(("B5 未登记 profile", unk, "Unsupported", ["PROFILE_UNKNOWN"]))

    bad = 0
    for name, b, exp, exp_r in cases:
        r = check(b)
        okk = r["aggregate"] == exp and set(exp_r) <= set(r["reasons"])
        bad += 0 if okk else 1
        print(f"[{'PASS' if okk else 'FAIL'}] {name:18s} {r['aggregate']:9s} {r['reasons']}")
    print(f"binding_check {len(cases)-bad}/{len(cases)}")
    return 1 if bad else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--bundle", help="输入包 JSON 文件")
    ap.add_argument("--json", help="报告输出")
    a = ap.parse_args()
    if a.selftest:
        raise SystemExit(selftest())
    if a.bundle:
        r = check(json.load(open(a.bundle, encoding="utf-8")))
        print(json.dumps(r, ensure_ascii=False, indent=1))
        if a.json:
            json.dump(r, open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
