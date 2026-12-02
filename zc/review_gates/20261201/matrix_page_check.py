# -*- coding: utf-8 -*-
"""matrix_page_check.py —— 能力矩阵页的判据（只读，不联网）

图最容易骗人的地方：柱子好看、颜色好看、数字不见了。所以三条：
  P1 零外链：无 http(s) 资源、无 <script>、无 @import、无 url(、无 <img src
  P2 结构可读：SVG 有 role="img" + aria-label；每根 <rect> 后紧跟 <title>；柱数 == 行数
  P3 数字与 JSON 一致：aligned/partial/gap 计数出现在页面上；11 个 id 与判词原文逐一出现；
     结论 REFUSE 与「全绿 0 / G11 0/24 / 见证人 0 / 时间锚 0」必须写在页面上

自测：python matrix_page_check.py --selftest（4 条投毒）
用法：python matrix_page_check.py --dir .
"""
import json, os, re, sys, argparse


def load(d, n):
    return open(os.path.join(d, n), encoding="utf-8").read()


def check(d):
    page = load(d, "能力矩阵_20261202.html")
    m = json.loads(load(d, "CAPABILITY_MATRIX_20261202.json"))
    res = []

    ext = []
    if re.search(r'(src|href)\s*=\s*["\']https?:', page):
        ext.append("http(s) src/href")
    if re.search(r"url\(", page):
        ext.append("url()")
    if "@import" in page:
        ext.append("@import")
    if "<script" in page.lower():
        ext.append("<script")
    if re.search(r"<img\b", page, re.I):
        ext.append("<img")
    res.append({"id": "P1_no_external", "ok": not ext, "detail": "外链/脚本：" + (", ".join(ext) or "无")})

    aria = 'role="img"' in page and "aria-label" in page
    rects = len(re.findall(r"<rect[^>]*>\s*<title>", page))
    n_rows = len(m["rows"])
    res.append({"id": "P2_structure", "ok": aria and rects == n_rows,
                "detail": "aria=%s；rect 紧邻 title 的 %d 根 / 行数 %d" % (aria, rects, n_rows)})

    c = m["counts"]
    nums = ("aligned %d" % c["aligned"]) in page and ("partial %d" % c["partial"]) in page and \
           ("gap %d" % c["gap"]) in page
    ids = all(r["id"] in page for r in m["rows"])
    verd = all(r["verdict"] in page for r in m["rows"])
    ref = ("REFUSE" in page) and ("all-green 0" in page) and ("G11 0/24" in page) and \
          ("witnesses 0" in page) and ("anchors %d" % m.get("anchor", {}).get("count", 0) in page)
    res.append({"id": "P3_numbers_and_verdict", "ok": nums and ids and verd and ref,
                "detail": "计数=%s；11 个 id=%s；判词原文=%s；结论与零值=%s" % (nums, ids, verd, ref)})

    passed = sum(1 for r in res if r["ok"])
    v = {"checks": len(res), "passed": passed,
         "result": "PASS" if passed == len(res) else "FAIL"}
    return res, v


def selftest():
    import tempfile, shutil
    here = os.path.dirname(os.path.abspath(__file__))
    cands = [here, os.path.join(here, "zc", "review_gates", "20261201")]
    src = next((c for c in cands if os.path.isfile(os.path.join(c, "能力矩阵_20261202.html"))), None)
    if src is None:
        print("selftest: 找不到页面")
        return 1
    names = ["能力矩阵_20261202.html", "CAPABILITY_MATRIX_20261202.json"]
    tmp = tempfile.mkdtemp()

    def reset():
        for n in names:
            shutil.copy(os.path.join(src, n), tmp)

    good = total = 0
    reset()
    _, v = check(tmp)
    total += 1
    good += 1 if v["result"] == "PASS" else 0
    print("baseline:", v["result"], "%d/%d" % (v["passed"], v["checks"]))

    poisons = [
        ("塞外链", lambda p: p.replace("</main>", '<img src="https://example.com/x.png"></main>')),
        ("删一根柱的 title", lambda p: re.sub(r"(<rect[^>]*>)\s*<title>[^<]*</title>", r"\1", p, count=1)),
        ("改计数", lambda p: p.replace("aligned 5", "aligned 9")),
        ("删零值声明", lambda p: p.replace("all-green 0", "all-green zero")),
    ]
    for label, mut in poisons:
        reset()
        p = open(os.path.join(tmp, names[0]), encoding="utf-8").read()
        open(os.path.join(tmp, names[0]), "w", encoding="utf-8").write(mut(p))
        _, v = check(tmp)
        total += 1
        got = v["result"] == "FAIL"
        good += 1 if got else 0
        print("poison[%s] -> %s" % (label, "caught" if got else "MISSED"))
    print("SELFTEST %d/%d" % (good, total))
    return 0 if good == total else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--dir")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    res, v = check(a.dir)
    for x in res:
        print("%-24s %s  %s" % (x["id"], "OK  " if x["ok"] else "FAIL", x["detail"]))
    print("RESULT %s %d/%d" % (v["result"], v["passed"], v["checks"]))
    sys.exit(0 if v["result"] == "PASS" else 1)


if __name__ == "__main__":
    main()
