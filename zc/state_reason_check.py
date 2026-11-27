"""state_reason_check.py —— 判定记录的三条硬规矩（内部判器，不对公开稿生效）

来历：2026-11-26 逐份判读 A/B 档九份草案后，把我方三处真实缺口做成机器判据：
  R1 非应答归因   —— `Unestablished` 不得裸用，必须带枚举原因（借 hillier §5.11 的分类学）
  R2 组合防挑选   —— 组合算子由政策决定、请求者不可选，且政策哈希进记录（hillier §5.13）
  R3 改型留证     —— 任何改型必须记录 attested 值、改后值、依据（hillier §5.12）

用法：
  python state_reason_check.py --record <判定记录.json> [--json out.json]
  python state_reason_check.py --selftest

退出码：0 = 全过；3 = 有红；1 = 参数错误。
"""
import argparse, json, pathlib, sys, tempfile

# R1 允许的枚举原因（映射 hillier 七类到我方语境）
REASONS = {
    "evidence_absent",        # 证据本体缺失（没有任何东西可判）
    "evidence_unreachable",   # 证据存在但取不到（网络/权限）
    "evidence_unsupported",   # 形态不支持（类型/单位/版本不被该判定器接受）
    "not_evaluated",          # 明确未评（没跑，或依赖前置未满足）
    "version_mismatch",       # 版本不符（对象与声明版本不同）
    "binding_mismatch",       # 绑定不符（证据对应的是另一个问题）
    "stale",                  # 超期（新鲜度落在声明窗口外）
}
STATES = {"Passed", "Failed", "Unsupported", "Unestablished", "NotEvaluated"}


def check_record(rec):
    """返回 problems 列表；空 = 通过。"""
    p = []

    checks = rec.get("checks")
    if not isinstance(checks, list) or not checks:
        return ["R0 没有 checks 列表（空判定不算通过）"]

    for i, c in enumerate(checks):
        cid = c.get("id") or f"#{i}"
        st = c.get("state")
        if st not in STATES:
            p.append(f"R1 {cid} 状态值非法: {st!r}")
            continue
        if st == "Unestablished":
            r = c.get("reason")
            if not r:
                p.append(f"R1 {cid} Unestablished 裸用，未带原因")
            elif r not in REASONS:
                p.append(f"R1 {cid} 原因不在枚举内: {r!r}")
        # R3 改型留证
        if c.get("retyped_from") or c.get("retyped_to"):
            missing = [k for k in ("attested_value", "retyped_value", "retype_ground")
                       if not c.get(k)]
            if missing:
                p.append(f"R3 {cid} 改型缺留证字段: {','.join(missing)}")
        # R4 没记录结果就当没发生（thaha 的默认悲观读法）
        if st in ("Passed", "Failed") and not c.get("outcome_recorded"):
            p.append(f"R4 {cid} 记为 {st} 但 outcome_recorded 未置真（没记录结果不许当已有结果）")
        # R5 拒绝必须留回执（durga 的 auditable security rejection receipt）
        if c.get("refused"):
            rr = c.get("rejection_receipt") or {}
            miss = [k for k in ("rule_id", "rejected_bytes_sha256", "error_code") if not rr.get(k)]
            if miss:
                p.append(f"R5 {cid} 拒绝未留回执或缺字段: {','.join(miss)}")

    # R4 关闭时未决项必须落成终值
    if rec.get("closed") is True:
        open_items = [c.get("id") or f"#{i}" for i, c in enumerate(checks)
                      if not c.get("outcome_recorded")]
        if open_items:
            p.append(f"R4 记录已 closed，但仍有未决项: {','.join(open_items[:4])}"
                     f"{' 等' if len(open_items) > 4 else ''}（关闭时须记为 blocked/refused）")

    # R5 结论为 REFUSE 时，记录里必须至少有一张拒绝回执
    if str(rec.get("verdict") or "").upper() == "REFUSE":
        if not any(c.get("rejection_receipt") for c in checks if isinstance(c, dict)):
            p.append("R5 结论为 REFUSE，但记录里没有任何 rejection_receipt")

    # R2 组合防挑选
    comb = rec.get("combination") or {}
    if not comb.get("policy_sha256"):
        p.append("R2 组合未记录 policy_sha256")
    if (comb.get("operator_source") or "").strip().lower() not in {"policy", "deployment_policy"}:
        p.append(f"R2 组合算子来源不可由请求者决定: {comb.get('operator_source')!r}")
    if not comb.get("combination_sha256"):
        p.append("R2 组合结果未落组合哈希")

    # R6 脱敏留回执（emirdag 的 redaction receipt；判据复用 redaction_receipt.py）
    if rec.get("redactions") or rec.get("redacted_fields"):
        try:
            import redaction_receipt as _rr
            for e in _rr.check(rec)["errors"]:
                p.append(f"R6 {e.get('rule')} {e.get('msg')}")
        except Exception as ex:  # 判器缺失本身就不能算过
            p.append(f"R6 脱敏回执判器不可用: {type(ex).__name__}: {ex}")
    return p


def selftest():
    t = pathlib.Path(tempfile.mkdtemp())
    good = {
        "checks": [
            {"id": "c1", "state": "Passed", "outcome_recorded": True},
            {"id": "c2", "state": "Unestablished", "reason": "evidence_absent", "outcome_recorded": True},
            {"id": "c3", "state": "Unsupported", "reason": "evidence_unsupported", "outcome_recorded": True},
            {"id": "c4", "state": "Unestablished", "reason": "not_evaluated"},
            {"id": "c5", "state": "Failed", "outcome_recorded": True,
             "retyped_from": "match", "retyped_to": "no-match",
             "attested_value": "match", "retyped_value": "no-match",
             "retype_ground": "bounded-depth narrowing"},
        ],
        "combination": {"policy_sha256": "a" * 64, "combination_sha256": "b" * 64,
                        "operator_source": "policy"},
    }
    cases = []
    def variant(name, mutate, want):
        r = json.loads(json.dumps(good)); mutate(r); cases.append((name, r, want))

    cases.append(("全合规 → GO", json.loads(json.dumps(good)), []))
    variant("裸 Unestablished → 红", lambda r: r["checks"][1].pop("reason"), ["裸用"])
    variant("原因不在枚举 → 红", lambda r: r["checks"][1].update(reason="i_dont_know"), ["不在枚举"])
    variant("非法状态值 → 红", lambda r: r["checks"][0].update(state="Unknown"), ["非法"])
    variant("算子可由请求者选 → 红", lambda r: r["combination"].update(operator_source="requester"), ["不可由请求者"])
    variant("无 policy_sha256 → 红", lambda r: r["combination"].pop("policy_sha256"), ["policy_sha256"])
    variant("改型不留证 → 红", lambda r: r["checks"][4].pop("retype_ground"), ["缺留证"])
    variant("空 checks → 红", lambda r: r.update(checks=[]), ["空判定"])
    # R4 两条
    variant("未记录结果却记 Passed → 红", lambda r: r["checks"][0].pop("outcome_recorded"), ["没记录结果"])
    variant("已 closed 但留未决项 → 红", lambda r: r.update(closed=True), ["未决项"])
    variant("closed 且全部已记录 → GO",
            lambda r: (r.update(closed=True), r["checks"][3].update(outcome_recorded=True)), [])
    # R5 四条
    GOOD_RR = {"rule_id": "R-PARSE-1", "rejected_bytes_sha256": "c" * 64, "error_code": "DIGEST_MISMATCH"}
    variant("拒绝且有完整回执 → GO",
            lambda r: r["checks"].append({"id": "c6", "state": "Failed", "outcome_recorded": True,
                                          "refused": True, "rejection_receipt": dict(GOOD_RR)}), [])
    variant("拒绝无回执 → 红",
            lambda r: r["checks"].append({"id": "c7", "state": "Failed", "outcome_recorded": True,
                                          "refused": True}), ["未留回执"])
    variant("回执缺 error_code → 红",
            lambda r: r["checks"].append({"id": "c8", "state": "Failed", "outcome_recorded": True,
                                          "refused": True,
                                          "rejection_receipt": {"rule_id": "x", "rejected_bytes_sha256": "c" * 64}}),
            ["缺字段"])
    variant("结论 REFUSE 却无任何回执 → 红",
            lambda r: r.update(verdict="REFUSE"), ["没有任何 rejection_receipt"])
    # R6 三条
    variant("声明脱敏却无回执 → 红",
            lambda r: r.update(redacted_fields=["docs/x.md"]), ["R6 RR6"])
    variant("脱敏回执空转（前后同哈希）→ 红",
            lambda r: r.update(redactions=[{"path": "docs/x.md", "rule_id": "PII-EMAIL",
                                           "pre_sha256": "a" * 64, "post_sha256": "a" * 64}]), ["R6 RR3"])
    variant("脱敏回执合规 → GO",
            lambda r: r.update(redactions=[{"path": "docs/x.md", "rule_id": "PII-EMAIL",
                                           "pre_sha256": "a" * 64, "post_sha256": "b" * 64,
                                           "note": "邮箱替换"}]), [])

    ok = 0
    for name, rec, want in cases:
        probs = check_record(rec)
        good_case = all(any(w in x for x in probs) for w in want) if want else not probs
        print(("[PASS] " if good_case else "[FAIL] ") + name + " -> " + (", ".join(probs) or "GO"))
        ok += good_case
    print(f"selftest {ok}/{len(cases)}")
    return 0 if ok == len(cases) else 3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--record"); ap.add_argument("--json"); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.record:
        ap.print_help(); return 1
    rec = json.loads(pathlib.Path(a.record).read_text(encoding="utf-8"))
    probs = check_record(rec)
    out = {"record": a.record, "problems": probs, "verdict": "OK" if not probs else "REFUSE"}
    print(json.dumps(out, ensure_ascii=False, indent=1))
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0 if not probs else 3


if __name__ == "__main__":
    sys.exit(main())
