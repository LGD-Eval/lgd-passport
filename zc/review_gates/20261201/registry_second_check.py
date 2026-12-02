#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""registry_second_check.py —— 名册聚合层的第二实现（独立于 verify_registry.py）

为什么要单独写一份：现有判器与名册生成是同一套代码，聚合口径对不对，
用同一套代码再算一遍等于没算。这里只按公开规则从 items 重新推：
分数、全绿、缺失分类、等级序、逐门计数、总计、自证格、判词、判器指纹。

严格限定范围：只重建**聚合层**。逐件的 12 门布尔来自台账录入与各门证据，
无法从本仓产物重建，因此不参与比对，也不声称"第二实现验了 12 门"。

用法：
  python registry_second_check.py --dir .            # 九条
  python registry_second_check.py --selftest         # 六条投毒
退出码 0 全过，1 有红。
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile

REG = "registry_20261201.json"
TIERS = "ABCD"


def load(d):
    with open(os.path.join(d, REG), "rb") as f:
        raw = f.read()
    return json.loads(raw.decode("utf-8")), raw


def derive(reg):
    it = reg["items"]
    gates = sorted(it[0]["gates"].keys(), key=lambda g: int(g[1:]))
    per = {}
    for x in it:
        t = sum(1 for g in gates if x["gates"][g])
        per[x["id"]] = {
            "score": t,
            "all_green": all(x["gates"][g] for g in gates),
            "missing": sorted([g for g in gates if not x["gates"][g]],
                              key=lambda g: int(g[1:])),
            "missing_self": sorted([g for g in gates if not x["gates"][g] and x["reach"][g] != "out"],
                                   key=lambda g: int(g[1:])),
            "missing_outside": sorted([g for g in gates if not x["gates"][g] and x["reach"][g] == "out"],
                                      key=lambda g: int(g[1:])),
        }
    gp = {g: sum(1 for x in it if x["gates"][g]) for g in gates}
    cells = [(x, g) for x in it for g in gates if x["reach"][g] not in ("na", "out")]
    outs = [(x, g) for x in it for g in gates if x["reach"][g] == "out"]
    return {
        "gates": gates,
        "per": per,
        "gate_pass": gp,
        "totals": {
            "rows": len(it),
            "sent": len(it),
            "all_green": sum(1 for x in it if all(x["gates"][g] for g in gates)),
            "tier_count": {t: sum(1 for x in it if x["tier"] == t) for t in TIERS},
        },
        "self_provable": {
            "cells": len(cells),
            "cells_green": sum(1 for x, g in cells if x["gates"][g]),
            "cells_outside": len(outs),
        },
        "verdict": "REFUSE" if any(not all(x["gates"][g] for g in gates) for x in it) else "PASS",
    }


def check(d):
    reg, raw = load(d)
    de = derive(reg)
    res = []

    def add(i, ok, note):
        res.append({"id": i, "ok": bool(ok), "note": note})

    diff = [x["id"] for x in reg["items"]
            if x["score"] != de["per"][x["id"]]["score"] or x["scale"] != len(de["gates"])]
    add("S1_score_is_gate_sum", not diff, "不一致 %s" % diff if diff else "24 件分数=布尔和，scale=12")

    flips = [x["id"] for x in reg["items"]
             if x["all_green"] != de["per"][x["id"]]["all_green"]]
    add("S2_all_green_matches_gates", not flips, "不一致 %s" % flips if flips else "全绿位与布尔一致")

    bad = [x["id"] for x in reg["items"]
           if x["missing"] != de["per"][x["id"]]["missing"]
           or x["missing_self"] != de["per"][x["id"]]["missing_self"]
           or x["missing_outside"] != de["per"][x["id"]]["missing_outside"]]
    add("S3_missing_split_by_reach", not bad, "不一致 %s" % bad if bad else "缺失三分与 reach 一致")

    lo = {}
    ok_order = True
    for t in TIERS:
        ss = [x["score"] for x in reg["items"] if x["tier"] == t]
        lo[t] = (min(ss), max(ss)) if ss else None
    got = [t for t in TIERS if lo[t]]
    for a, b in zip(got, got[1:]):
        if lo[a][0] < lo[b][1]:
            ok_order = False
    add("S4_tier_ordered_by_score", ok_order,
        "序 %s" % {t: lo[t] for t in got})

    add("S5_gate_pass_counts", reg["gate_pass"] == de["gate_pass"],
        "逐门计数%s" % ("一致" if reg["gate_pass"] == de["gate_pass"] else "不一致"))

    t_bad = [k for k in ("sent", "all_green") if reg["totals"][k] != de["totals"][k]]
    if reg["totals"]["tier_count"] != de["totals"]["tier_count"]:
        t_bad.append("tier_count")
    # rows 记的是整本台账（含未外发的 draft/dropped/blocked），items 只有已外发件，
    # 因此 rows 无法从 items 重建；这里只查不变式 rows >= sent，并把差额写进 note。
    rows_note = "rows=%s sent=%s（差 %s = 未外发行，不可从 items 重建）" % (
        reg["totals"]["rows"], de["totals"]["sent"], reg["totals"]["rows"] - de["totals"]["sent"])
    if reg["totals"]["rows"] < de["totals"]["sent"]:
        t_bad.append("rows<sent")
    add("S6_totals", not t_bad, ("不一致 %s；" % t_bad if t_bad else "") + rows_note)

    add("S7_self_provable_cells", reg["self_provable"] == de["self_provable"],
        "自证格 %s" % ("一致" if reg["self_provable"] == de["self_provable"] else
                      "登记 %s / 重算 %s" % (reg["self_provable"], de["self_provable"])))

    v = reg["verdict"]
    want_exit = 0 if de["verdict"] == "PASS" else 3
    add("S8_verdict_rule", v["result"] == de["verdict"] and v["exit_code"] == want_exit,
        "判词 %s / exit %s（重算 %s/%s）" % (v["result"], v["exit_code"], de["verdict"], want_exit))

    fp = []
    for key in ("judge", "reading"):
        f = reg[key]["file"]
        p = os.path.join(d, f)
        if not os.path.exists(p):
            fp.append("%s 缺文件" % f)
        elif hashlib.sha256(open(p, "rb").read()).hexdigest() != reg[key]["sha256"]:
            fp.append("%s 指纹不符" % f)
    add("S9_judge_and_reading_pinned", not fp, "；".join(fp) if fp else "判器与判读文件指纹一致")

    return res, ("AGG_OK" if all(r["ok"] for r in res) else "RED")


def selftest():
    d = os.path.dirname(os.path.abspath(__file__))
    need = [REG, "standards_check_v5.py", "REQ12_READING_20261201.json"]
    if not all(os.path.exists(os.path.join(d, n)) for n in need):
        print("SKIP selftest：缺 %s" % [n for n in need if not os.path.exists(os.path.join(d, n))])
        return 1
    _, base = check(d)
    print("baseline ->", base)
    tmp = tempfile.mkdtemp()
    good = total = 0
    try:
        for label, mut in [
            ("改一件分数", lambda r: r["items"][0].__setitem__("score", r["items"][0]["score"] + 1)),
            ("翻一个门", lambda r: r["items"][3]["gates"].__setitem__("G6", not r["items"][3]["gates"]["G6"])),
            ("改逐门计数", lambda r: r["gate_pass"].__setitem__("G1", r["gate_pass"]["G1"] + 1)),
            ("改已外发计数", lambda r: r["totals"].__setitem__("sent", r["totals"]["sent"] + 1)),
            ("改自证格", lambda r: r["self_provable"].__setitem__("cells", r["self_provable"]["cells"] + 1)),
            ("判词写成 PASS", lambda r: r["verdict"].__setitem__("result", "PASS")),
        ]:
            t = tempfile.mkdtemp(dir=tmp)
            for n in need:
                shutil.copy(os.path.join(d, n), os.path.join(t, n))
            reg = json.load(open(os.path.join(t, REG), encoding="utf-8"))
            mut(reg)
            json.dump(reg, open(os.path.join(t, REG), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
            _, st = check(t)
            total += 1
            ok = (st == "AGG_OK") == (label == "baseline")
            good += 1 if ok else 0
            print("%-14s -> %s" % (label, "PASS" if ok else "WRONG"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("SELFTEST %d/%d" % (good, total))
    return 0 if good == total else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    res, st = check(a.dir)
    for r in res:
        print("%-28s %-4s %s" % (r["id"], "OK" if r["ok"] else "RED", r["note"]))
    print("STATUS", st)
    return 0 if st == "AGG_OK" else 1


if __name__ == "__main__":
    sys.exit(main())
