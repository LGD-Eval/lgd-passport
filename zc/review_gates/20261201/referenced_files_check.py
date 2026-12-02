# -*- coding: utf-8 -*-
"""referenced_files_check.py —— 文档里点名的每个文件，是否真的在目录里

为什么：README 与矩阵是给人看的入口。它点名的 `mlog_proofs_…json` 如果真名是
`mlog_proofs_…json` 但文件不存在、或名字写错一个字符，读者第一眼就会撞墙，而我
自己的自测不会报错——因为我从没检查过「文档说的文件在不在」。

做法：把 README.md / README.zh-CN.md / CAPABILITY_MATRIX_*.md 里所有反引号包住的
形如 *.py / *.json / *.md / *.html / *.yml 的 token 抽出来，逐个查存在性。
名字里带 `...`、`*`、`<`、`{`、`d`（代次占位）等明显是模式的，跳过并登记为「模式」。

自测：python referenced_files_check.py --selftest（三条投毒）
用法：python referenced_files_check.py --dir .
"""
import os, re, sys, argparse, tempfile, shutil

DOCS = ("README.md", "README.zh-CN.md", "CAPABILITY_MATRIX_20261202.md")
PAT = re.compile(r"`([A-Za-z0-9_\-\.]+?\.(?:py|json|md|html|yml))`")
PATTERNISH = ("...", "*", "<", "{", "…")


def tokens_in(path):
    text = open(path, encoding="utf-8").read()
    return PAT.findall(text)


def check(d):
    docs = [n for n in DOCS if os.path.exists(os.path.join(d, n))]
    missing, patternish, checked = [], [], 0
    for doc in docs:
        for t in sorted(set(tokens_in(os.path.join(d, doc)))):
            if any(p in t for p in PATTERNISH):
                patternish.append("%s:%s" % (doc, t))
                continue
            checked += 1
            if not os.path.exists(os.path.join(d, t)):
                missing.append("%s:%s" % (doc, t))
    return {"ok": not missing and bool(docs), "docs": docs, "checked": checked,
            "missing": missing, "patternish": patternish}


def selftest():
    good = total = 0
    here = os.path.dirname(os.path.abspath(__file__))
    tmp = tempfile.mkdtemp()
    try:
        for n in DOCS:
            if os.path.exists(os.path.join(here, n)):
                shutil.copy(os.path.join(here, n), os.path.join(tmp, n))
        # 为了独立可跑，把被引用的文件也复制进来（否则基线必然缺）
        for n in DOCS:
            for t in set(tokens_in(os.path.join(here, n))):
                src = os.path.join(here, t)
                if os.path.exists(src) and not os.path.exists(os.path.join(tmp, t)):
                    shutil.copy(src, os.path.join(tmp, t))

        def run(label, expect_ok):
            r = check(tmp)
            ok = r["ok"] == expect_ok
            print("%-24s -> %s（缺 %d）" % (label, "PASS" if ok else "WRONG", len(r["missing"])))
            return ok

        total += 1; good += 1 if run("baseline", True) else 0

        p = os.path.join(tmp, "README.md")
        s = open(p, encoding="utf-8").read() + "\n\n见 `no_such_file_20261202.py`。\n"
        open(p, "w", encoding="utf-8").write(s)
        total += 1; good += 1 if run("文档点名不存在的文件", False) else 0

        open(p, "w", encoding="utf-8").write(open(os.path.join(here, "README.md"), encoding="utf-8").read())
        total += 1; good += 1 if run("恢复后应回到 PASS", True) else 0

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
    print("文档 %d 份；反引号文件名 %d 个；模式跳过 %d 个" % (len(r["docs"]), r["checked"], len(r["patternish"])))
    for m in r["missing"]:
        print("  缺：" + m)
    print("RESULT %s" % ("PASS" if r["ok"] else "FAIL"))
    sys.exit(0 if r["ok"] else 1)


if __name__ == "__main__":
    main()
