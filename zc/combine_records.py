"""combine_records.py —— 组合算子（把逐检查状态合成一个组合结果）

来历：2026-11-26 第五遍判读发现 `draft-nobuo-scitt-composite-evidence-verification-00`
已有组合验证模型（命名 profile + 四类结果 + 结构化报告）。我方 R2 此前**只约束
"由谁定算子"，没有算子本身**。本件补的就是缺失的那一半。

语义（profile `zc/5x9/1`，写死，可复算）：
  1. fail-closed：出现任一 Failed → 组合结果 Failed（绝不因多数 Passed 而升格）
  2. no upgrade：出现 Unestablished / NotEvaluated / Unsupported 而没有 Failed → 组合结果 Incomplete
  3. conflict：同一 id 出现两个不同状态 → Conflicted（组合结果不得为 Passed）
  4. all Passed 且无缺项 → Passed
  5. 空检查集 → Error（空不算通过）

输出组合块，字段与 state_reason_check.py 的 R2 对齐：
  policy_sha256 / operator_source="policy" / combination_sha256 / aggregate / reasons

用法：
  python combine_records.py --record r.json [--out r_combined.json]
  python combine_records.py --selftest
退出码：0 = 组合完成；3 = 组合结果为 Error/Conflicted；1 = 参数错误。
"""
import argparse, hashlib, json, pathlib, sys, tempfile

PROFILE = "zc/5x9/1"
POLICY_TEXT = ("profile zc/5x9/1: fail-closed on any Failed; no upgrade of Unestablished/"
               "NotEvaluated/Unsupported; conflict on duplicate ids with differing states; "
               "empty check set is an error; combination operator is resolved by policy, "
               "never by the requester")
POLICY_SHA = hashlib.sha256(POLICY_TEXT.encode()).hexdigest()
ORDER = {"Passed": 0, "Failed": 1, "Unsupported": 2, "Unestablished": 3, "NotEvaluated": 4}


def _canon(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def combine(rec):
    checks = rec.get("checks") or []
    per = []
    seen = {}
    conflicts = []
    for i, c in enumerate(checks):
        cid = c.get("id") or f"#{i}"
        st = c.get("state")
        per.append({"id": cid, "state": st, "reason": c.get("reason")})
        if cid in seen and seen[cid] != st:
            conflicts.append({"id": cid, "states": sorted({seen[cid], st}, key=lambda s: ORDER.get(s, 9))})
        seen[cid] = st

    counts = {}
    for p in per:
        counts[p["state"]] = counts.get(p["state"], 0) + 1

    missing = [p for p in per if p["state"] in ("Unestablished", "NotEvaluated", "Unsupported")]

    if not checks:
        agg, note = "Error", "空检查集：空不算通过"
    elif conflicts:
        agg, note = "Conflicted", "同一 id 出现不同状态，组合结果不得为通过"
    elif counts.get("Failed"):
        agg, note = "Failed", "fail-closed：存在 Failed，不因多数 Passed 升格"
    elif missing:
        agg, note = "Incomplete", "存在未确立/未评/不支持项：不升格为通过"
    else:
        agg, note = "Passed", "全部 Passed 且无缺项"

    body = {"profile": PROFILE, "per_check": per, "counts": counts, "aggregate": agg,
            "aggregate_note": note, "conflicts": conflicts,
            "missing_ids": [p["id"] for p in missing]}
    comb = {"policy_sha256": POLICY_SHA, "operator_source": "policy", "profile": PROFILE,
            "aggregate": agg, "combination_sha256": hashlib.sha256(_canon(body).encode()).hexdigest(),
            "report": body}
    return comb


def selftest():
    def R(*checks):
        return {"checks": [dict(c) for c in checks]}
    P = lambda i: {"id": i, "state": "Passed", "outcome_recorded": True}
    F = lambda i: {"id": i, "state": "Failed", "outcome_recorded": True}
    U = lambda i, r="evidence_absent": {"id": i, "state": "Unestablished", "reason": r}

    cases = [
        ("全 Passed → Passed", R(P("a"), P("b")), "Passed"),
        ("一个 Failed → Failed（不升格）", R(P("a"), P("b"), F("c")), "Failed"),
        ("Passed + Unestablished → Incomplete", R(P("a"), U("b")), "Incomplete"),
        ("Unsupported → Incomplete", R(P("a"), {"id": "b", "state": "Unsupported", "reason": "evidence_unsupported"}), "Incomplete"),
        ("同 id 异状态 → Conflicted", R(P("a"), {"id": "a", "state": "Failed", "outcome_recorded": True}), "Conflicted"),
        ("空集 → Error", R(), "Error"),
    ]
    ok = 0
    for name, rec, want in cases:
        got = combine(rec)["aggregate"]
        good = got == want
        print(("[PASS] " if good else "[FAIL] ") + f"{name} -> {got}（应为 {want}）")
        ok += good
    # 确定性：同输入两次同哈希
    a = combine(R(P("a"), F("b")))["combination_sha256"]
    b = combine(R(P("a"), F("b")))["combination_sha256"]
    det = a == b
    print(("[PASS] " if det else "[FAIL] ") + "同输入两次 → 同组合哈希")
    ok += det
    print(f"selftest {ok}/{len(cases) + 1}")
    return 0 if ok == len(cases) + 1 else 3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--record"); ap.add_argument("--out"); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.record:
        ap.print_help(); return 1
    rec = json.loads(pathlib.Path(a.record).read_text(encoding="utf-8"))
    comb = combine(rec)
    out = dict(rec); out["combination"] = comb
    print(json.dumps({"aggregate": comb["aggregate"], "policy_sha256": comb["policy_sha256"][:16] + "…",
                      "combination_sha256": comb["combination_sha256"], "note": comb["report"]["aggregate_note"],
                      "missing_ids": comb["report"]["missing_ids"], "conflicts": comb["report"]["conflicts"]},
                     ensure_ascii=False, indent=1))
    if a.out:
        pathlib.Path(a.out).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
        print("written", a.out)
    return 3 if comb["aggregate"] in ("Error", "Conflicted") else 0


if __name__ == "__main__":
    sys.exit(main())
