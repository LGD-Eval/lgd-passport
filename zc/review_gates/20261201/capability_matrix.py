# -*- coding: utf-8 -*-
"""capability_matrix.py —— 竞品能力矩阵的判据 + 渲染器（只读，不联网）

矩阵的危险在于「自说自话」：把没做的事写成 aligned、引一条打不开的链接当依据、
或者把 gap 藏起来。这个脚本三条线同时掐：
  M1 每条引用的 URL 必须真的在 COMPETITOR_LINKS_20261202.json 里，且当天是命中
  M2 每条 ours.artifacts 点到的文件必须在目录里真实存在
  M3 判词只许 aligned / partial / gap；counts 必须与实算相等；verdict 与 mandatory 一致
渲染：把矩阵打成 markdown 表（不写结论以外的话）。

自测：python capability_matrix.py --selftest（4 条投毒）
用法：python capability_matrix.py --dir . --md CAPABILITY_MATRIX_20261202.md
"""
import json, os, sys, argparse

VOCAB = ("aligned", "partial", "gap")


def load(d, n):
    with open(os.path.join(d, n), encoding="utf-8") as f:
        return f.read()


def check(d):
    m = json.loads(load(d, "CAPABILITY_MATRIX_20261202.json"))
    links = json.loads(load(d, "COMPETITOR_LINKS_20261202.json"))
    hit = {x["url"] for x in links if x["status"] == 200 and x["content_matched"]}
    res = []

    bad_ref = []
    for r in m["rows"]:
        for ref in r["reference"]:
            if ref["url"] not in hit:
                bad_ref.append("%s:%s" % (r["id"], ref["url"]))
    res.append({"id": "M1_refs_measured", "ok": not bad_ref,
                "detail": "引用条数 %d，其中不在当日命中集内的 %d" % (
                    sum(len(r["reference"]) for r in m["rows"]), len(bad_ref)) + (
                    "：" + "; ".join(bad_ref) if bad_ref else "")})

    missing = []
    for r in m["rows"]:
        for a in r["ours"]["artifacts"]:
            if not os.path.exists(os.path.join(d, a)):
                missing.append("%s:%s" % (r["id"], a))
    res.append({"id": "M2_artifacts_exist", "ok": not missing,
                "detail": "缺失产物 %d" % len(missing) + ("：" + "; ".join(missing) if missing else "")})

    bad_vocab = [r["id"] for r in m["rows"] if r["verdict"] not in VOCAB]
    real = {v: sum(1 for r in m["rows"] if r["verdict"] == v) for v in VOCAB}
    real["rows"] = len(m["rows"])
    cnt_ok = m.get("counts") == real
    mand = [r["verdict"] for r in m["rows"] if r["id"] in m["mandatory"]]
    v_ok = ("REFUSE" if any(v != "aligned" for v in mand) else "PASS") == m["verdict"]
    res.append({"id": "M3_verdict_consistent", "ok": (not bad_vocab) and cnt_ok and v_ok,
                "detail": "越界判词=%s；counts 相符=%s（实算 %s）；verdict 相符=%s" % (
                    bad_vocab or "无", cnt_ok, real, v_ok)})

    # M4：md 与 json 不许各说各话。json 改了、md 忘了重生成，是最常见的一种漂移。
    mdp = os.path.join(d, "CAPABILITY_MATRIX_20261202.md")
    bad_md = []
    if not os.path.exists(mdp):
        bad_md.append("缺 md")
    else:
        md = open(mdp, encoding="utf-8").read()
        for r in m["rows"]:
            want = r["ours"]["measured"].replace("|", "/")
            # 取前 28 个字符比对：数字和关键短语都在前段，整行比对会被 <br> 之类打散
            probe = want[:28]
            if probe not in md.replace("|", "/"):
                bad_md.append(r["id"])
    res.append({"id": "M4_md_matches_json", "ok": not bad_md,
                "detail": "md 与 json 不一致 %d 处" % len(bad_md) + ("：" + "; ".join(bad_md) if bad_md else "")})

    passed = sum(1 for r in res if r["ok"])
    v = {"checks": len(res), "passed": passed,
         "result": "PASS" if passed == len(res) else "FAIL"}
    return m, res, v


def render(m):
    out = ["# 竞品能力矩阵（%d 项）" % len(m["rows"]), "",
           "生成时间 %s｜出处 `%s`｜结论 **%s**" % (m["generated_at"], m["subject"], m["verdict"]), "",
           "| # | 能力 | 我们的产物与读数 | 竞品依据（当日实测可达） | 判词 |",
           "|---|---|---|---|---|"]
    for r in m["rows"]:
        refs = "<br>".join("[%s](%s)" % (x["name"], x["url"]) for x in r["reference"]) or "—"
        out.append("| %s | %s | %s | %s | %s |" % (
            r["id"], r["capability"], r["ours"]["measured"].replace("|", "/"), refs, r["verdict"]))
    out += ["", "## 判词口径", "",
            "- `aligned`：有产物、有可复算读数、机制形态与竞品同类",
            "- `partial`：产物在，但缺关键一环（如无外部监视方）",
            "- `gap`：没有产物，或产物存在但证据等级不成立", "",
            "## 结论", "", m["verdict_reason"], "",
            "全绿件数 0、G11 0/24、见证人 0、时间锚 0 —— 矩阵不改变验收结论。"]
    return "\n".join(out) + "\n"


POISON = [
    ("引用未命中链接", lambda m: m["rows"][0]["reference"].append({"name": "sigsum-design", "url": "https://www.sigsum.org/sigsum-design/"})),
    ("引用不存在的产物", lambda m: m["rows"][1]["ours"]["artifacts"].append("不存在的文件.json")),
    ("改判词为 aligned 藏 gap", lambda m: [r.update({"verdict": "aligned"}) for r in m["rows"] if r["id"] == "C9"]),
    ("counts 造假", lambda m: m.update({"counts": {"aligned": 9, "partial": 2, "gap": 0, "rows": 11}})),
]


def selftest():
    import shutil, tempfile
    base = os.path.dirname(os.path.abspath(__file__))
    cands = [base, os.path.join(base, "zc", "review_gates", "20261201")]
    src = next((c for c in cands if os.path.isfile(os.path.join(c, "CAPABILITY_MATRIX_20261202.json"))), None)
    if src is None:
        print("selftest: 找不到矩阵")
        return 1
    names = ["CAPABILITY_MATRIX_20261202.json", "COMPETITOR_LINKS_20261202.json"]
    # 产物存在性检查需要真实文件名，故直接拷整目录（仅 json/py/md，很小）
    tmp = tempfile.mkdtemp()
    for n in os.listdir(src):
        if n.endswith((".json", ".py", ".md", ".txt", ".html", ".jsonl")):
            shutil.copy(os.path.join(src, n), os.path.join(tmp, n))
    for n in names:
        if not os.path.exists(os.path.join(tmp, n)):
            shutil.copy(os.path.join(src, n), tmp)
    good = total = 0
    _, _, v = check(tmp)
    total += 1
    good += 1 if v["result"] == "PASS" else 0
    print("baseline:", v["result"], "%d/%d" % (v["passed"], v["checks"]))
    for label, mut in POISON:
        for n in names:
            shutil.copy(os.path.join(src, n), os.path.join(tmp, n))
        m = json.loads(load(tmp, "CAPABILITY_MATRIX_20261202.json"))
        mut(m)
        with open(os.path.join(tmp, "CAPABILITY_MATRIX_20261202.json"), "w", encoding="utf-8") as f:
            json.dump(m, f, ensure_ascii=False)
        _, _, v = check(tmp)
        total += 1
        got = v["result"] == "FAIL"
        good += 1 if got else 0
        print("poison[%s] -> %s" % (label, "caught" if got else "MISSED"))
    # M4 专项：只把 md 里 C6 的读数改回旧值，json 不动 —— 必须判红
    mdp = os.path.join(tmp, "CAPABILITY_MATRIX_20261202.md")
    shutil.copy(os.path.join(src, "CAPABILITY_MATRIX_20261202.md"), mdp)
    body = open(mdp, encoding="utf-8").read().replace("run_all 离线 16/16", "run_all 离线 14/14")
    open(mdp, "w", encoding="utf-8").write(body)
    _, _, v = check(tmp)
    total += 1
    got = v["result"] == "FAIL"
    good += 1 if got else 0
    print("poison[md 未重生成] -> %s" % ("caught" if got else "MISSED"))

    print("SELFTEST %d/%d" % (good, total))
    return 0 if good == total else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--dir")
    ap.add_argument("--md")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    # 先重生成 md 再判：否则「改了 json、这次才带 --md」的第一跑必然 M4 红，误导读者
    if a.md:
        m0 = json.loads(load(a.dir, "CAPABILITY_MATRIX_20261202.json"))
        with open(os.path.join(a.dir, a.md), "w", encoding="utf-8") as f:
            f.write(render(m0))
    m, res, v = check(a.dir)
    for x in res:
        print("%-22s %s  %s" % (x["id"], "OK  " if x["ok"] else "FAIL", x["detail"]))
    print("RESULT %s %d/%d" % (v["result"], v["passed"], v["checks"]))
    if a.md:
        with open(os.path.join(a.dir, a.md), "w", encoding="utf-8") as f:
            f.write(render(m))
    sys.exit(0 if v["result"] == "PASS" else 1)


if __name__ == "__main__":
    main()
