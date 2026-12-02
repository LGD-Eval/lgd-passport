# -*- coding: utf-8 -*-
"""board_check.py —— 公开看板页的离线性与数字一致性检查（只读，不联网）

对 zc/review_gates/20261201/看板_全量_20261202.html 做四类检查：
  A 无外部资源（无 http(s) 引用、无 <script、无 @import、无 url(）
  B 可访问性（每张 SVG 有 aria-label；每个 rect/每张图有 title）
  C 数字应与同目录 registry_20261201.json / COMPETITOR_LINKS_20261202.json 一致
  D 结论显式：REFUSE、全绿 0、见证人 0、时间锚 0 都必须写在页面上

自测：python board_check.py --selftest（含 4 条投毒）
用法：python board_check.py --dir zc/review_gates/20261201 --out board_check.json
"""
import json, re, sys, os, argparse

BOARD = "看板_全量_20261202.html"
REG = "registry_20261201.json"
CL = "COMPETITOR_LINKS_20261202.json"


def load(d, name):
    with open(os.path.join(d, name), encoding="utf-8") as f:
        return f.read()


def check(d):
    html = load(d, BOARD)
    reg = json.loads(load(d, REG))
    cl = json.loads(load(d, CL))
    res = []

    # A 外部资源
    ext = re.findall(r"https?://", html)
    scr = re.findall(r"<script", html, re.I)
    imp = re.findall(r"@import", html, re.I)
    urf = re.findall(r"url\(", html, re.I)
    src = re.findall(r"\bsrc\s*=", html, re.I)
    res.append({"id": "A1_no_http_reference", "ok": len(ext) == 0, "detail": "http(s) 出现 %d 次" % len(ext)})
    res.append({"id": "A2_no_script", "ok": len(scr) == 0, "detail": "<script> %d 处" % len(scr)})
    res.append({"id": "A3_no_import_or_url", "ok": len(imp) == 0 and len(urf) == 0,
                "detail": "@import %d / url() %d" % (len(imp), len(urf))})
    res.append({"id": "A4_no_src_attr", "ok": len(src) == 0, "detail": "src= %d 处" % len(src)})

    # B 可访问性
    svgs = re.findall(r"<svg[^>]*>", html)
    no_aria = [s for s in svgs if "aria-label" not in s]
    res.append({"id": "B1_svg_aria_label", "ok": len(svgs) == 3 and not no_aria,
                "detail": "svg %d 张，缺 aria-label %d 张" % (len(svgs), len(no_aria))})
    rects = len(re.findall(r"<rect", html))
    paired = len(re.findall(r"<rect[^>]*>\s*<title>", html))
    res.append({"id": "B2_every_rect_titled", "ok": rects > 0 and paired == rects,
                "detail": "rect %d，紧邻 title 的 %d" % (rects, paired)})

    # C 数字一致
    gp = reg["gate_pass"]
    tot = reg["totals"]
    sp = reg["self_provable"]
    hits = sum(1 for x in cl if x["status"] == 200 and x["content_matched"])
    links = len(cl)
    rounds = max((x.get("round") or 1) for x in cl)
    stale = []
    for g, v in gp.items():
        if ("%s：24 件里 %d 件通过" % (g, v)) not in html:
            stale.append(g)
    res.append({"id": "C1_gate_numbers", "ok": not stale, "detail": "对不上的门：%s" % (stale or "无")})
    res.append({"id": "C2_tier", "ok": ("0 / 1 / 2 / 21" in html) and tot["sent"] == 24,
                "detail": "分级 0/1/2/21，sent=%d" % tot["sent"]})
    res.append({"id": "C3_self_provable", "ok": ("%d / %d" % (sp["cells_green"], sp["cells"])) in html,
                "detail": "%d / %d" % (sp["cells_green"], sp["cells"])})
    ok_c3b = ("%d" % sp["cells_outside"]) in html
    res.append({"id": "C4_outside_cells", "ok": ok_c3b, "detail": "须外人 %d 格出现在页面" % sp["cells_outside"]})
    res.append({"id": "C5_competitors", "ok": ("%d / %d" % (hits, links)) in html,
                "detail": "竞品 %d / %d（%d 轮）" % (hits, links, rounds)})

    # D 结论显式
    for cid, needle, label in [("D1_refuse", "REFUSE", "REFUSE"),
                               ("D2_zero_green", "12 门全绿 0 件", "全绿 0 件"),
                               ("D3_no_witness", "外部见证人仍为 0", "见证人 0"),
                               ("D4_no_anchor", "时间锚仍为 0", "时间锚 0")]:
        res.append({"id": cid, "ok": needle in html, "detail": "页面写明「%s」：%s" % (label, needle in html)})

    passed = sum(1 for r in res if r["ok"])
    verdict = {"board": BOARD, "checks": len(res), "passed": passed,
               "result": "PASS" if passed == len(res) else "FAIL",
               "note": "这是公开页的离线自检，不构成第三方验收"}
    return res, verdict


POISON = [
    ("外链", lambda d: _put(d, BOARD, load(d, BOARD) + '<img src="https://x.example/a.png">')),
    ("无 title", lambda d: _put(d, BOARD, re.sub(r"(<rect[^>]*>)\s*<title>.*?</title>", r"\1", load(d, BOARD), count=1))),
    ("改数字", lambda d: _put(d, BOARD, load(d, BOARD).replace("G11：24 件里 0 件通过", "G11：24 件里 3 件通过"))),
    ("删结论", lambda d: _put(d, BOARD, load(d, BOARD).replace("REFUSE", "PASS"))),
]


def _put(d, name, txt):
    with open(os.path.join(d, name), "w", encoding="utf-8") as f:
        f.write(txt)


def selftest():
    import shutil, tempfile
    base = os.path.dirname(os.path.abspath(__file__))
    cands = [base,
             os.path.join(base, "zc", "review_gates", "20261201"),
             os.path.join(base, "_v14", "zc", "review_gates", "20261201")]
    src_dir = next((c for c in cands if os.path.isfile(os.path.join(c, BOARD))), None)
    if src_dir is None:
        print("selftest: 找不到同目录的公开页")
        return 1
    good = 0
    total = 0
    tmp = tempfile.mkdtemp()
    for name in (BOARD, REG, CL):
        shutil.copy(os.path.join(src_dir, name), tmp)
    r, v = check(tmp)
    total += 1
    good += 1 if v["result"] == "PASS" else 0
    print("baseline:", v["result"], "%d/%d" % (v["passed"], v["checks"]))
    for label, mut in POISON:
        for name in (BOARD, REG, CL):
            shutil.copy(os.path.join(src_dir, name), tmp)
        mut(tmp)
        r2, v2 = check(tmp)
        total += 1
        caught = v2["result"] == "FAIL"
        good += 1 if caught else 0
        bad = [x["id"] for x in r2 if not x["ok"]]
        print("poison[%s] -> %s %s" % (label, "caught" if caught else "MISSED", bad))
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
        print("%-26s %s  %s" % (x["id"], "OK " if x["ok"] else "FAIL", x["detail"]))
    print("RESULT %s %d/%d" % (v["result"], v["passed"], v["checks"]))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump({"verdict": v, "checks": res}, f, ensure_ascii=False, indent=2)
    sys.exit(0 if v["result"] == "PASS" else 1)


if __name__ == "__main__":
    main()

