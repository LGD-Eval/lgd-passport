#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""verify_registry.py — 独立复算 registry 的每一分，改一格即红。

用途：任何人拿到 registry_20261201.json（或它在 raw 上的稳定 URL），不必信我们任何叙述，
跑这一条命令就能自己重算：逐件 score = 通过的门的个数、tier 按分数分档、missing 与
missing_self/missing_outside 对齐、gate_pass 是逐门列求和、totals 与实际一致、排序正确、
version 与 changelog 同号、可选的读数/判器 sha256 对得上。

用法：
  python verify_registry.py --registry registry_20261201.json \
      [--reading REQ12_READING_20261201.json] [--judge standards_check_v5.py]
  python verify_registry.py --selftest        # 1 条正样本 + 6 条投毒样本，期望 7/7

退出码：0 = PASS（复算全一致）；1 = FAIL（列出每一处不一致）。
"""
import argparse, copy, json, sys, hashlib

GATES = ["G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9", "G10", "G11", "G12"]
OUTSIDE = {"G5", "G10", "G11"}
TIER = {12: "A", 11: "B"}


def tier_of(score):
    if score == 12:
        return "A"
    if score == 11:
        return "B"
    if score in (9, 10):
        return "C"
    return "D"


def sha16(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def check(reg, reading_path=None, judge_path=None):
    v = []
    # 0. 版本与 changelog 同号
    ver = reg.get("version")
    if not ver:
        v.append("缺 version")
    cl = reg.get("changelog") or []
    if not cl:
        v.append("缺 changelog")
    elif str(cl[-1].get("version")) != str(ver):
        v.append("changelog 末条版本 %s != version %s" % (cl[-1].get("version"), ver))

    items = reg.get("items") or []
    totals = reg.get("totals") or {}
    gate_pass = reg.get("gate_pass") or {}

    # 1. 逐件复算
    for it in items:
        g = it.get("gates") or {}
        if set(g.keys()) != set(GATES):
            v.append("%s 门集合不全：%s" % (it.get("id"), sorted(set(GATES) - set(g.keys()))))
            continue
        derived = sum(1 for x in GATES if g[x])
        if it.get("score") != derived:
            v.append("%s score 写 %s，复算 %s" % (it.get("id"), it.get("score"), derived))
        if it.get("scale") != 12:
            v.append("%s scale 应为 12，实为 %s" % (it.get("id"), it.get("scale")))
        t = tier_of(derived)
        if it.get("tier") != t:
            v.append("%s tier 写 %s，复算 %s（分母 12）" % (it.get("id"), it.get("tier"), t))
        if bool(it.get("all_green")) != (derived == 12):
            v.append("%s all_green 与 score 不一致" % it.get("id"))
        miss = [x for x in GATES if not g[x]]
        if sorted(it.get("missing") or []) != sorted(miss):
            v.append("%s missing 与 gates 不一致" % it.get("id"))
        if sorted(it.get("missing_outside") or []) != sorted([x for x in miss if x in OUTSIDE]):
            v.append("%s missing_outside 归类不一致" % it.get("id"))
        if sorted(it.get("missing_self") or []) != sorted([x for x in miss if x not in OUTSIDE]):
            v.append("%s missing_self 归类不一致" % it.get("id"))

    # 2. 汇总复算
    if len(items) != totals.get("sent"):
        v.append("totals.sent 写 %s，实际 %s 件" % (totals.get("sent"), len(items)))
    green = sum(1 for i in items if i.get("all_green"))
    if totals.get("all_green") != green:
        v.append("totals.all_green 写 %s，复算 %s" % (totals.get("all_green"), green))
    tc = {t: sum(1 for i in items if i.get("tier") == t) for t in "ABCD"}
    if totals.get("tier_count") != tc:
        v.append("totals.tier_count 写 %s，复算 %s" % (totals.get("tier_count"), tc))
    gp = {x: sum(1 for i in items if (i.get("gates") or {}).get(x)) for x in GATES}
    if gate_pass != gp:
        diff = {k: (gate_pass.get(k), gp[k]) for k in GATES if gate_pass.get(k) != gp[k]}
        v.append("gate_pass 与逐件求和不符：%s" % diff)

    # 3. 排序（分数降序、id 升序）
    key = [(-i.get("score", 0), i.get("id", "")) for i in items]
    if key != sorted(key):
        v.append("items 未按 (-score, id) 排序")

    # 4. verdict 与事实一致
    res = (reg.get("verdict") or {}).get("result")
    if green == 0 and res != "REFUSE":
        v.append("全绿 0 件但 verdict=%s（应为 REFUSE）" % res)
    if green > 0 and res == "REFUSE":
        v.append("有全绿件但 verdict=REFUSE，判定与事实不符")

    # 5. 可选哈希
    if reading_path:
        want = ((reg.get("reading") or {}).get("sha256") or "")
        got = sha16(reading_path)
        if want != got:
            v.append("reading sha256 不符：registry %s… / 本地 %s…" % (want[:16], got[:16]))
    if judge_path:
        want = ((reg.get("judge") or {}).get("sha256") or "")
        got = sha16(judge_path)
        if want != got:
            v.append("judge sha256 不符：registry %s… / 本地 %s…" % (want[:16], got[:16]))
    return v


def selftest():
    base = {
        "schema": {"version": "lgd-registry/1"},
        "version": "1.0.0",
        "changelog": [{"version": "1.0.0", "date": "2026-12-01", "change": "x"}],
        "verdict": {"result": "REFUSE"},
        "items": [],
        "totals": {},
        "gate_pass": {},
    }
    for n, gs in (("A-1", GATES), ("B-1", GATES[:11])):
        acts = [x in gs for x in GATES]
        sc = sum(acts)
        base["items"].append({
            "id": n, "score": sc, "scale": 12, "tier": tier_of(sc), "all_green": sc == 12,
            "gates": {x: acts[i] for i, x in enumerate(GATES)},
            "missing": [x for x in GATES if not acts[GATES.index(x)]],
            "missing_outside": [x for x in GATES if not acts[GATES.index(x)] and x in OUTSIDE],
            "missing_self": [x for x in GATES if not acts[GATES.index(x)] and x not in OUTSIDE],
        })
    base["totals"] = {"sent": 2, "all_green": 1, "tier_count": {"A": 1, "B": 1, "C": 0, "D": 0}}
    base["gate_pass"] = {x: sum(1 for i in base["items"] if i["gates"][x]) for x in GATES}
    base["verdict"]["result"] = "REFUSE" if base["totals"]["all_green"] == 0 else "CLEAR"
    cases = [("正样本：全一致", base, True)]
    for name, mut in [
        ("投毒1：翻一个门不翻分", lambda r: r["items"][1]["gates"].__setitem__("G12", True)),
        ("投毒2：分数 +1", lambda r: r["items"][1].__setitem__("score", r["items"][1]["score"] + 1)),
        ("投毒3：tier 抬档", lambda r: r["items"][1].__setitem__("tier", "A")),
        ("投毒4：gate_pass 虚报", lambda r: r["gate_pass"].__setitem__("G12", 2)),
        ("投毒5：totals 虚报全绿", lambda r: r["totals"].__setitem__("all_green", 2)),
        ("投毒6：version 与 changelog 不同号", lambda r: r.__setitem__("version", "9.9.9")),
    ]:
        t = copy.deepcopy(base)
        mut(t)
        cases.append((name, t, False))
    ok = 0
    for name, reg, should_pass in cases:
        v = check(reg)
        passed = not v
        good = passed == should_pass
        ok += 1 if good else 0
        print(("  OK   " if good else "  BAD  ") + name + ("" if not v else " → " + v[0]))
    print("自测结论：%d/%d 通过" % (ok, len(cases)))
    return 0 if ok == len(cases) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry")
    ap.add_argument("--reading")
    ap.add_argument("--judge")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.registry:
        print("需要 --registry 或 --selftest")
        return 1
    reg = json.loads(open(a.registry, encoding="utf-8").read())
    v = check(reg, a.reading, a.judge)
    items = reg.get("items") or []
    print("registry: version=%s items=%d all_green=%s verdict=%s"
          % (reg.get("version"), len(items), (reg.get("totals") or {}).get("all_green"),
             (reg.get("verdict") or {}).get("result")))
    if v:
        print("复算不一致 %d 处：" % len(v))
        for x in v:
            print(" - " + x)
        return 1
    print("复算一致：逐件 score / tier / missing / gate_pass / totals / 排序 / 版本 全部吻合")
    return 0


if __name__ == "__main__":
    sys.exit(main())
