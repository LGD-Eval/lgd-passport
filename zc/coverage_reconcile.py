#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""coverage_reconcile.py — 覆盖对账（候选模块 v0.1，**不进 66 条主集**）

由来：`draft-dogru-scitt-disclosure-evidence-08`（2026-11，51 页，§4 Coverage
Reconciliation）。它把我们缺的一层写清楚了：**收据集只覆盖"产生了收据的访问"**，
哈希链能发现"记录被删/被换序"，但对"从来没被创建过的记录"一声不响；完整性要另一
个主体（数据源）的账来对。

本模块只实现"对账"这一层，**不实现** Transformation Evidence（字段级转换声明）。

三条从原文抄下来的硬规矩（每条都有用例）：
  R1 五类结果：matched / observed-without-receipt / receipted-without-observation /
     excluded / indeterminate；`indeterminate` 是结果，**不是较弱的通过**（§4.3）。
  R2 排除必须先在 profile 里写明规则，且结果必须报"被排除多少条、按哪条规则"
     （§4.5）；按不在 profile 里的规则排除 → 拒绝出结果（fail-closed）。
  R3 未声明 multiplicity bound 时，受影响条目一律 indeterminate，**不得记 matched**
     （§4.3）；不得把 indeterminate 折算成覆盖率百分比（§4.6）。

用法：
    python coverage_reconcile.py --cases coverage_cases.json --selftest
    python coverage_reconcile.py --in 对账输入.json --json
"""
import argparse
import json
import sys

OUTCOMES = ("matched", "observed-without-receipt",
            "receipted-without-observation", "excluded", "indeterminate")


class ReconcileError(Exception):
    pass


def _require(cond, code, msg):
    if not cond:
        raise ReconcileError(f"{code}: {msg}")


def reconcile(payload: dict) -> dict:
    """payload = {profile, window, activity:[...], receipts:[...], window_unreliable}"""
    profile = payload.get("profile")
    window = payload.get("window") or {}
    activity = payload.get("activity") or []
    receipts = payload.get("receipts") or []
    unreliable = bool(payload.get("window_unreliable"))

    _require(window.get("start") is not None and window.get("end") is not None,
             "WINDOW_UNDECLARED", "窗口必须两端都声明")
    _require(window["start"] < window["end"], "WINDOW_INVERTED", "窗口起止颠倒")

    act = {}
    for a in activity:
        act[a["object"]] = act.get(a["object"], 0) + int(a.get("statements", 0))

    # 排除：只能按 profile 里写明的规则，且必须记账
    prof = profile or {}
    excl_rules = {r["rule"]: r for r in (prof.get("exclusions") or [])}
    excluded_items, excluded_rule_used = [], {}
    for obj, rule in (payload.get("exclusions_applied") or {}).items():
        _require(rule in excl_rules, "EXCLUDE_RULE_NOT_IN_PROFILE",
                 f"{obj} 按未声明的规则 {rule} 被排除")
        excluded_items.append(obj)
        excluded_rule_used[obj] = rule

    bound = prof.get("multiplicity_bound") if prof else None
    skew = prof.get("skew_seconds") if prof else None

    in_win, out_win = {}, {}
    for r in receipts:
        off_in = r.get("offset_in_window_s")
        inside = (off_in is not None and off_in <= 0) or (r.get("in_window") is True and off_in is None)
        inside = bool(r.get("in_window")) if "in_window" in r else bool(inside)
        for obj in r.get("objects") or []:
            if inside:
                in_win.setdefault(obj, []).append(r)
            else:
                out_win.setdefault(obj, []).append(r)
                off_abs = abs(float(r.get("offset_s", 0.0)))
                out_win[obj] = out_win[obj]  # 保留全部，取最大偏移时再算
                r["_abs_off"] = off_abs

    objects = sorted(set(act) | set(in_win) | set(out_win) | set(excluded_items))
    items, counts = [], {k: 0 for k in OUTCOMES}

    def add(obj, outcome, reason=None):
        it = {"object": obj, "outcome": outcome}
        if reason:
            it["reason"] = reason
        items.append(it)
        counts[outcome] += 1

    for obj in objects:
        if obj in excluded_items:
            add(obj, "excluded", f"profile 规则 {excluded_rule_used[obj]}")
            continue
        n = act.get(obj, 0)
        rin = in_win.get(obj, [])
        rout = out_win.get(obj, [])

        if not prof:
            add(obj, "indeterminate", "no-profile：无 profile 即无 skew 与排除规则")
            continue

        if n == 0 and not rin and not rout:
            add(obj, "receipted-without-observation", "数据源无活动，也无收据")
            continue

        if n > 0 and bound is None:
            add(obj, "indeterminate", "multiplicity bound 未声明")
            continue

        budget = None if bound is None else int(bound) * len(rin)

        if n > 0 and rin:
            if budget is not None and n <= budget:
                add(obj, "matched")
            else:
                add(obj, "observed-without-receipt",
                    f"活动 {n} 超过已声明上界 {budget}")
            continue

        if n > 0 and not rin:
            if rout:
                off = max(float(r.get("offset_s", 0.0)) for r in rout)
                off = abs(off)
                if skew is not None and off <= float(skew):
                    add(obj, "indeterminate",
                        f"仅有的具名收据落在窗口外 {off}s，未超 skew {skew}s")
                else:
                    add(obj, "observed-without-receipt",
                        f"窗口内无具名收据（最近一枚在窗口外 {off}s）")
            else:
                add(obj, "observed-without-receipt", "无任何收据具名该对象")
            continue

        if n == 0 and rin:
            add(obj, "receipted-without-observation", "有收据具名，数据源计数为 0")
            continue

        if n == 0 and rout:
            add(obj, "indeterminate", "无窗口内活动，仅窗口外收据")
            continue

        add(obj, "indeterminate", "未覆盖的组合")

    open_kinds = ("observed-without-receipt", "receipted-without-observation", "indeterminate")
    if unreliable:
        outcome = "invalid-window"
    elif any(counts[k] for k in open_kinds):
        outcome = "exceptions"
    else:
        outcome = "no-exceptions"

    return {
        "profile": prof.get("id") if prof else None,
        "bounds": {
            "multiplicity": "operator-declared" if bound is not None else "undeclared",
            "skew": "operator-declared" if skew is not None else "undeclared",
        },
        "outcome": outcome,
        "counts": counts,
        "items": [i for i in items if i["outcome"] != "matched"],
        "note": "no-exceptions 只说：在声明的对应关系下没有未结条目；不主张覆盖了数据源活动。",
    }


def coverage_ratio(*_a, **_k):
    raise ReconcileError("RATIO_FORBIDDEN: indeterminate 不得折成覆盖率（§4.6）")


CASES = [
    {"id": "C1-clean", "expect": "no-exceptions",
     "payload": {"profile": {"id": "p1", "multiplicity_bound": 1, "skew_seconds": 0},
                 "window": {"start": "2026-11-26T00:00:00Z", "end": "2026-11-26T01:00:00Z"},
                 "activity": [{"object": "orders", "statements": 1}],
                 "receipts": [{"receipt_id": "R1", "in_window": True, "objects": ["orders"]}]}},
    {"id": "C2-source-no-receipt", "expect": "exceptions",
     "payload": {"profile": {"id": "p1", "multiplicity_bound": 1, "skew_seconds": 0},
                 "window": {"start": "2026-11-26T00:00:00Z", "end": "2026-11-26T01:00:00Z"},
                 "activity": [{"object": "orders", "statements": 2}, {"object": "customers", "statements": 0}],
                 "receipts": [{"receipt_id": "R1", "in_window": True, "objects": ["orders"]}]}},
    {"id": "C3-receipt-no-observation", "expect": "exceptions",
     "payload": {"profile": {"id": "p1", "multiplicity_bound": 1, "skew_seconds": 0},
                 "window": {"start": "2026-11-26T00:00:00Z", "end": "2026-11-26T01:00:00Z"},
                 "activity": [],
                 "receipts": [{"receipt_id": "R1", "in_window": True, "objects": ["orders"]}]}},
    {"id": "C4-bound-undeclared-must-not-match", "expect": "exceptions",
     "payload": {"profile": {"id": "p1", "skew_seconds": 0},
                 "window": {"start": "2026-11-26T00:00:00Z", "end": "2026-11-26T01:00:00Z"},
                 "activity": [{"object": "orders", "statements": 1}],
                 "receipts": [{"receipt_id": "R1", "in_window": True, "objects": ["orders"]}]}},
    {"id": "C5-no-profile-all-indeterminate", "expect": "exceptions",
     "payload": {"profile": None,
                 "window": {"start": "2026-11-26T00:00:00Z", "end": "2026-11-26T01:00:00Z"},
                 "activity": [{"object": "orders", "statements": 1}],
                 "receipts": [{"receipt_id": "R1", "in_window": True, "objects": ["orders"]}]}},
    {"id": "C6-receipt-just-outside-within-skew", "expect": "exceptions",
     "payload": {"profile": {"id": "p1", "multiplicity_bound": 2, "skew_seconds": 3},
                 "window": {"start": "2026-11-26T00:00:00Z", "end": "2026-11-26T01:00:00Z"},
                 "activity": [{"object": "orders", "statements": 1}],
                 "receipts": [{"receipt_id": "R9", "in_window": False, "offset_s": 3, "objects": ["orders"]}]}},
    {"id": "C7-receipt-far-outside-beyond-skew", "expect": "exceptions",
     "payload": {"profile": {"id": "p1", "multiplicity_bound": 2, "skew_seconds": 3},
                 "window": {"start": "2026-11-26T00:00:00Z", "end": "2026-11-26T01:00:00Z"},
                 "activity": [{"object": "orders", "statements": 1}],
                 "receipts": [{"receipt_id": "R9", "in_window": False, "offset_s": 82800, "objects": ["orders"]}]}},
    {"id": "C8-exclusion-by-declared-rule", "expect": "no-exceptions",
     "payload": {"profile": {"id": "p1", "multiplicity_bound": 1, "skew_seconds": 0,
                             "exclusions": [{"rule": "counter-reset-at-bound"}]},
                 "window": {"start": "2026-11-26T00:00:00Z", "end": "2026-11-26T01:00:00Z"},
                 "activity": [{"object": "orders", "statements": 1}],
                 "receipts": [{"receipt_id": "R1", "in_window": True, "objects": ["orders"]}],
                 "exclusions_applied": {"customers": "counter-reset-at-bound"}}},
    {"id": "C9-unreliable-window", "expect": "invalid-window",
     "payload": {"profile": {"id": "p1", "multiplicity_bound": 1, "skew_seconds": 0},
                 "window": {"start": "2026-11-26T00:00:00Z", "end": "2026-11-26T01:00:00Z"},
                 "activity": [], "receipts": [], "window_unreliable": True}},
    {"id": "C10-exclusion-rule-not-in-profile", "expect_error": "EXCLUDE_RULE_NOT_IN_PROFILE",
     "payload": {"profile": {"id": "p1", "multiplicity_bound": 1, "skew_seconds": 0},
                 "window": {"start": "2026-11-26T00:00:00Z", "end": "2026-11-26T01:00:00Z"},
                 "activity": [], "receipts": [],
                 "exclusions_applied": {"orders": "because-i-say-so"}}},
]


def selftest() -> int:
    failures = []
    for c in CASES:
        try:
            r = reconcile(c["payload"])
        except ReconcileError as e:
            if c.get("expect_error") and str(e).startswith(c["expect_error"]):
                print(f"  OK  {c['id']:<38} 拒绝：{e}")
                continue
            failures.append(f"{c['id']}: 意外拒绝 {e}")
            print(f"  NG  {c['id']:<38} 意外拒绝 {e}")
            continue
        if "expect_error" in c:
            failures.append(f"{c['id']}: 应拒绝却出了结果")
            print(f"  NG  {c['id']:<38} 应拒绝却出了结果 {r['outcome']}")
            continue
        if r["outcome"] != c["expect"]:
            failures.append(f"{c['id']}: 期望 {c['expect']} 得 {r['outcome']}")
            print(f"  NG  {c['id']:<38} {r['outcome']} != {c['expect']}")
        else:
            print(f"  OK  {c['id']:<38} {r['outcome']}  counts={r['counts']}")
    # 附加断言：未声明 bound 的 C4 不得出现 matched
    try:
        r4 = reconcile(CASES[3]["payload"])
        assert r4["counts"]["matched"] == 0, "C4 matched 必须为 0"
        print("  OK  C4 断言：bound 未声明时 matched=0")
    except AssertionError as e:
        failures.append(f"C4 断言失败 {e}")
        print(f"  NG  C4 断言失败 {e}")
    try:
        coverage_ratio(3, 4)
        failures.append("RATIO_FORBIDDEN 未生效")
    except ReconcileError as e:
        print(f"  OK  RATIO_FORBIDDEN 生效：{e}")
    print(f"\n结论：{len(CASES)} 例，失败 {len(failures)}")
    for f in failures:
        print("  -", f)
    return 0 if not failures else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    if not a.inp:
        ap.error("需要 --in 或 --selftest")
    out = reconcile(json.load(open(a.inp, encoding="utf-8")))
    print(json.dumps(out, ensure_ascii=False, indent=2))
    sys.exit(0 if out["outcome"] in ("no-exceptions", "exceptions") else 1)


if __name__ == "__main__":
    main()
