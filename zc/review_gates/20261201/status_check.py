# -*- coding: utf-8 -*-
"""status_check.py —— 状态页上的每个数，回算一遍

状态页是给人看的第一屏。它最容易出的问题是「生成一次就再也不更新」，或者手改一个
数字让它顺眼。这里不让它有机会：从同一批源 JSON 重新算，逐项去页面里找那个数，
找不到或不一致就 FAIL。

自测：python status_check.py --selftest（三条投毒：改门数、改分级、删结论）
用法：python status_check.py --dir .
"""
import json, os, re, sys, shutil, tempfile, argparse


def rebuild(d):
    reg = json.load(open(os.path.join(d, "registry_20261201.json"), encoding="utf-8"))
    gl = json.load(open(os.path.join(d, "PUBLIC_GREEN_LIST_v2.json"), encoding="utf-8"))
    gap = json.load(open(os.path.join(d, "GAP_ACTIONS_20261202.json"), encoding="utf-8"))
    links = json.load(open(os.path.join(d, "COMPETITOR_LINKS_20261202.json"), encoding="utf-8"))
    # 认 STATUS_INPUT.json 的快照（页生成时取自哪个回执），而不是「此刻最新的一次」：
    # 否则 page 与 run_all 互相判对方，越跑越红。
    inp = json.load(open(os.path.join(d, "STATUS_INPUT.json"), encoding="utf-8"))
    rec = {"run_all": inp["run"]["run_all"], "run_all_net": inp["run"]["run_all_net"]}
    # 只比数字，不比时间戳哈希：回执每跑一次都会变时间，比哈希等于「跑两次就红」。
    # 页写的是「我生成时取自哪个回执、那几个数」，回执改了口径就该重生成页。
    for k, v in rec.items():
        fp = os.path.join(d, v["file"])
        if not os.path.exists(fp):
            raise SystemExit("MISSING " + v["file"])
        got = json.load(open(fp, encoding="utf-8"))
        if (got.get("passed"), got.get("total"), got.get("result")) != (v["passed"], v["total"], v["result"]):
            raise SystemExit("STALE 回执读数已变（%s 现为 %s/%s %s），页需重生成" % (
                v["file"], got.get("passed"), got.get("total"), got.get("result")))
    hit = sum(1 for x in links if x.get("status") == 200 and x.get("content_matched"))
    avp = os.path.join(d, "ANCHOR_VERIFY_20261202.json")
    av = json.load(open(avp, encoding="utf-8")) if os.path.exists(avp) else None
    anchor_ok = bool(av) and (av.get("summary") or {}).get("status") == "ANCHORED"
    anchor_block = (av.get("summary") or {}).get("bitcoin_block") if anchor_ok else None
    v = reg["verdict"]["result"] if isinstance(reg["verdict"], dict) else reg["verdict"]
    return {
        "verdict": v,
        "ledger": (gl["totals"]["rows"], gl["totals"]["sent"], gl["totals"]["green"]),
        "gates": {k: int(x) for k, x in reg["gate_pass"].items()},
        "tiers": {k: int(x) for k, x in gl["tier_count"].items()},
        "gaps": gap["totals"]["total_gaps"],
        "cells": (reg["self_provable"]["cells"], reg["self_provable"]["cells_green"],
                  reg["self_provable"]["cells_outside"]),
        "items": len(reg["items"]),
        "links": (len(links), hit),
        "run_all": (rec["run_all"]["passed"], rec["run_all"]["total"], rec["run_all"]["result"]),
        "run_all_net": (rec["run_all_net"]["passed"], rec["run_all_net"]["total"], rec["run_all_net"]["result"]),
        "anchor": (1 if anchor_ok else 0, anchor_block),
    }


def check(d):
    md = open(os.path.join(d, "STATUS_20261202.md"), encoding="utf-8").read()
    html = open(os.path.join(d, "STATUS_20261202.html"), encoding="utf-8").read()
    r = rebuild(d)
    checks = []

    def has(label, md_needle, html_needle=None):
        """两页都必须有：只改一页也算漂移。"""
        html_needle = html_needle or md_needle
        ok = (md_needle in md) and (html_needle in html)
        checks.append({"check": label, "needle": md_needle, "ok": ok,
                       "detail": "" if ok else ("md缺" if md_needle not in md else "") + ("html缺" if html_needle not in html else "")})

    has("结论", "**%s**" % r["verdict"], "<strong>%s</strong>" % r["verdict"])
    has("全绿件数", "全绿 %d 件" % r["ledger"][2])
    t = r["tiers"]
    has("分级四档", "A %d / B %d / C %d / D %d" % (t.get("A", 0), t.get("B", 0), t.get("C", 0), t.get("D", 0)))
    has("缺口格", "缺口 %d 格" % r["gaps"])
    has("可自证三数", "可自证 %d 格已绿 %d，须外人 %d" % r["cells"])
    has("名册件数", "名册 %d 件" % r["items"])
    has("名册件数(公开)", "公开名册 %d 件" % r["items"])
    n, b = r["anchor"]
    has("时间锚", ("时间锚 %d（比特币区块 %s）" % (n, b)) if n else "时间锚 0")
    has("复算离线", "%d/%d %s" % r["run_all"])
    has("复算带网", "%d/%d %s" % r["run_all_net"])

    # 逐门：页面表格里每一行都要有，且数字相等
    bad_gate = []
    for k, v in sorted(r["gates"].items(), key=lambda x: int(x[0][1:])):
        pat_md = re.search(r"\b%s \d+" % k, md)
        got = int(pat_md.group(0).split(" ")[1]) if pat_md else None
        if got != v:
            bad_gate.append("%s 页=%s 源=%d" % (k, got, v))
    checks.append({"check": "逐门数字逐个相等", "needle": "%d 门" % len(r["gates"]), "ok": not bad_gate, "detail": "; ".join(bad_gate)})

    ok = all(c["ok"] for c in checks)
    return {"checks": checks, "ok": ok}


def selftest():
    here = os.path.dirname(os.path.abspath(__file__))
    need = ["STATUS_20261202.md", "STATUS_20261202.html", "registry_20261201.json",
            "PUBLIC_GREEN_LIST_v2.json", "GAP_ACTIONS_20261202.json",
            "COMPETITOR_LINKS_20261202.json", "RUN_ALL_latest.json",
            "RUN_ALL_latest_NET.json", "STATUS_INPUT.json"]
    tmp = tempfile.mkdtemp()
    good = total = 0
    try:
        for n in need:
            src = os.path.join(here, n)
            if not os.path.exists(src):
                print("SKIP: need %s beside this script" % n)
                return 1
            shutil.copy(src, os.path.join(tmp, n))

        def run(label, expect_ok):
            ok = check(tmp)["ok"] == expect_ok
            print("%-26s -> %s" % (label, "PASS" if ok else "WRONG"))
            return ok

        total += 1; good += 1 if run("baseline", True) else 0

        p = os.path.join(tmp, "STATUS_20261202.md")
        s = open(p, encoding="utf-8").read().replace("G11 0", "G11 5")
        open(p, "w", encoding="utf-8").write(s)
        total += 1; good += 1 if run("改一门数字", False) else 0

        open(p, "w", encoding="utf-8").write(open(os.path.join(here, "STATUS_20261202.md"), encoding="utf-8").read())
        s = open(p, encoding="utf-8").read().replace("**REFUSE**", "**PASS**")
        open(p, "w", encoding="utf-8").write(s)
        total += 1; good += 1 if run("把结论改成 PASS", False) else 0

        open(p, "w", encoding="utf-8").write(open(os.path.join(here, "STATUS_20261202.md"), encoding="utf-8").read())
        s = open(p, encoding="utf-8").read().replace("缺口 189", "缺口 0")
        open(p, "w", encoding="utf-8").write(s)
        total += 1; good += 1 if run("删掉缺口数", False) else 0

        h = os.path.join(tmp, "STATUS_20261202.html")
        open(p, "w", encoding="utf-8").write(open(os.path.join(here, "STATUS_20261202.md"), encoding="utf-8").read())
        s2 = open(h, encoding="utf-8").read().replace("缺口 189 格", "缺口 0 格")
        open(h, "w", encoding="utf-8").write(s2)
        total += 1; good += 1 if run("只改html一页", False) else 0

        print("SELFTEST %d/%d" % (good, total))
        return 0 if good == total else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    r = check(a.dir)
    for c in r["checks"]:
        print("%-16s %s %s" % (c["check"], "OK  " if c["ok"] else "FAIL", c.get("detail", "")))
    print("RESULT %s" % ("PASS" if r["ok"] else "FAIL"))
    sys.exit(0 if r["ok"] else 1)


if __name__ == "__main__":
    main()
