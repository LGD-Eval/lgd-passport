# -*- coding: utf-8 -*-
"""readme_check.py —— 防止 README 与数据漂移（只读，不联网）

README 是最容易被写成"比实际更好看"的地方。这个检查把 README 里出现的数字
逐个对回数据文件，并扫描禁用措辞。

检查项：
  R1 两个 README 都在，且互相链接
  R2 逐门通过数（README 表里的 9 个数）与 registry.gate_pass 一致
  R3 分级 A/B/C/D 与 registry.totals.tier_count 一致
  R4 竞品 88 / 77 与 COMPETITOR_LINKS_20261202.json 实算一致
  R5 可自证格 83 / 204 与 registry.self_provable 一致；须外人 72 一致
  R6 结论词 REFUSE 出现，且不含禁用措辞（唯一/首创/无人做到/已闭环/全部通过）

自测：python readme_check.py --selftest（4 条投毒）
用法：python readme_check.py --dir . [--out README_CHECK.json]
"""
import json, re, os, sys, argparse

BANNED = ["唯一", "首创", "无人做到", "已闭环", "全部通过", "断崖式领先"]


def load(d, n):
    with open(os.path.join(d, n), encoding="utf-8") as f:
        return f.read()


def check(d):
    en = load(d, "README.md")
    zh = load(d, "README.zh-CN.md")
    reg = json.loads(load(d, "registry_20261201.json"))
    cl = json.loads(load(d, "COMPETITOR_LINKS_20261202.json"))
    res = []

    res.append({"id": "R1_both_and_crosslink",
                "ok": ("README.zh-CN.md" in en) and ("README.md" in zh),
                "detail": "英文链中文=%s，中文链英文=%s" % ("README.zh-CN.md" in en, "README.md" in zh)})

    gp = reg["gate_pass"]
    order = ["G1", "G2", "G3", "G4", "G6", "G7", "G8", "G9", "G12"]
    want = " / ".join(str(gp[g]) for g in order)
    found_en = want in en
    found_zh = want in zh
    res.append({"id": "R2_gate_numbers", "ok": found_en and found_zh,
                "detail": "期望「%s」：英文 %s / 中文 %s" % (want, found_en, found_zh)})

    tc = reg["totals"]["tier_count"]

    def tier_ok(txt, style):
        vals = [tc[k] for k in "ABCD"]
        if style == "compact":
            return "%d / %d / %d / %d" % tuple(vals) in txt
        return all(("%s %d" % (k, tc[k])) in txt for k in "ABCD")

    ok3 = (tier_ok(en, "labeled") or tier_ok(en, "compact")) and \
          (tier_ok(zh, "compact") or tier_ok(zh, "labeled"))
    res.append({"id": "R3_tiers", "ok": ok3,
                "detail": "A/B/C/D = %s；英文 %s / 中文 %s" % (
                    [tc[k] for k in "ABCD"], tier_ok(en, "labeled") or tier_ok(en, "compact"),
                    tier_ok(zh, "compact") or tier_ok(zh, "labeled"))})

    links = len(cl)
    # 命中数会随小时/机器漂移，所以不锁死一个数：接受任一当日复核文件里的读数，
    # 但必须在同一段里写出日期，否则「某天命中 N 条」这种说法就等于没日期。
    cands = {sum(1 for x in cl if x["status"] == 200 and x["content_matched"])}
    for f in ("LINK_RECHECK_20261202.json", "LINK_RECHECK_RUN.json"):
        fp = os.path.join(d, f)
        if os.path.isfile(fp):
            d2 = json.loads(open(fp, encoding="utf-8").read())
            c = d2.get("counts") or {}
            if isinstance(c, dict):
                hit = c.get("still_ok", 0) + c.get("now_hit", 0)
                if hit:
                    cands.add(hit)

    def r4(txt):
        for n in cands:
            if "%d of %d" % (n, links) in txt or "%d / %d" % (n, links) in txt:
                return "2026-12-02" in txt and "CST" in txt
        return False

    res.append({"id": "R4_competitors", "ok": r4(en) and r4(zh),
                "detail": "可接受读数 %s，共 %d 条；英文含日期时刻=%s，中文含日期时刻=%s" % (
                    sorted(cands), links, r4(en), r4(zh))})

    sp = reg["self_provable"]
    pair = "%d of %d" % (sp["cells_green"], sp["cells"])
    zh_pair = "%d/%d" % (sp["cells_green"], sp["cells"])
    ok5 = (pair in en) and (zh_pair in zh) and (str(sp["cells_outside"]) in en) and (str(sp["cells_outside"]) in zh)
    res.append({"id": "R5_self_provable", "ok": ok5,
                "detail": "英文 %s，中文 %s，须外人 %d 两版都在：%s" % (
                    pair, zh_pair, sp["cells_outside"],
                    (str(sp["cells_outside"]) in en and str(sp["cells_outside"]) in zh))})

    def body(txt):
        for mark in ("## Tone discipline", "## 语气纪律"):
            if mark in txt:
                txt = txt.split(mark)[0]
        return txt

    ref = "REFUSE" in en and "REFUSE" in zh
    bad = [w for w in BANNED if w in body(en) or w in body(zh)]
    res.append({"id": "R6_tone", "ok": ref and not bad,
                "detail": "REFUSE 两版都在=%s；禁用措辞=%s" % (ref, bad or "无")})

    passed = sum(1 for r in res if r["ok"])
    v = {"checks": len(res), "passed": passed,
         "result": "PASS" if passed == len(res) else "FAIL"}
    return res, v


POISON = [
    ("改门数", lambda d: _w(d, "README.md", load(d, "README.md").replace("3 / 5 / 4 / 5", "7 / 5 / 4 / 5"))),
    ("加禁用词", lambda d: _w(d, "README.zh-CN.md", "本方案为业内唯一实现。\n\n" + load(d, "README.zh-CN.md"))),
    ("删 REFUSE", lambda d: _w(d, "README.zh-CN.md", load(d, "README.zh-CN.md").replace("REFUSE", "CLEAR"))),
    ("断互链", lambda d: _w(d, "README.md", load(d, "README.md").replace("README.zh-CN.md", "readme-zh"))),
]


def _w(d, n, t):
    with open(os.path.join(d, n), "w", encoding="utf-8") as f:
        f.write(t)


def selftest():
    import shutil, tempfile
    base = os.path.dirname(os.path.abspath(__file__))
    cands = [base, os.path.join(base, "zc", "review_gates", "20261201")]
    src = next((c for c in cands if os.path.isfile(os.path.join(c, "README.md"))), None)
    if src is None:
        print("selftest: 找不到 README")
        return 1
    names = ["README.md", "README.zh-CN.md", "registry_20261201.json", "COMPETITOR_LINKS_20261202.json"]
    tmp = tempfile.mkdtemp()
    good = total = 0
    for n in names:
        shutil.copy(os.path.join(src, n), tmp)
    _, v = check(tmp)
    total += 1
    good += 1 if v["result"] == "PASS" else 0
    print("baseline:", v["result"], "%d/%d" % (v["passed"], v["checks"]))
    for label, mut in POISON:
        for n in names:
            shutil.copy(os.path.join(src, n), tmp)
        mut(tmp)
        _, v2 = check(tmp)
        total += 1
        got = v2["result"] == "FAIL"
        good += 1 if got else 0
        print("poison[%s] -> %s" % (label, "caught" if got else "MISSED"))
    print("SELFTEST %d/%d" % (good, total))
    return 0 if good == total else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--dir")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    res, v = check(a.dir)
    for x in res:
        print("%-22s %s  %s" % (x["id"], "OK  " if x["ok"] else "FAIL", x["detail"]))
    print("RESULT %s %d/%d" % (v["result"], v["passed"], v["checks"]))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump({"verdict": v, "checks": res}, f, ensure_ascii=False, indent=2)
    sys.exit(0 if v["result"] == "PASS" else 1)


if __name__ == "__main__":
    main()
