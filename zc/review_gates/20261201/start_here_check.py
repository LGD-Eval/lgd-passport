# -*- coding: utf-8 -*-
"""start_here_check.py —— 唯一入口不许有死胡同

START_HERE.md 是给陌生人看的第一页。它最容易坏的方式不是写错一句话，而是
指向一个已经改名/删掉的文件，或者给出一条根本跑不起来的命令 —— 陌生人照着做，
第一步就撞墙，然后关掉。

判据：
  S1 里面点名的每个文件都真实存在（反引号包住的 *.py/*.json/*.md)
  S2 里面出现的每条 `python xxx.py` 的脚本都存在，且 `--help` 能退 0
  S3 结论口径还在：出现 REFUSE 与「不是证据」的说法，且不出现「唯一/首创/全部通过」
  S4 三条路径（A/B/C）都还在，没有被悄悄删掉
自测：--selftest（改名一个文件、改坏一条命令、删掉一条路径、加一句吹牛）

用法：python start_here_check.py --dir .
"""
import os, re, subprocess, sys, shutil, tempfile, argparse

BAD_WORDS = ("首创", "无人做到", "断崖式", "全部通过", "world-first", "unprecedented")


def check(d):
    p = os.path.join(d, "START_HERE.md")
    res = []
    if not os.path.exists(p):
        return [{"id": "S0_exists", "ok": False, "detail": "缺 START_HERE.md"}]
    md = open(p, encoding="utf-8").read()

    # S1：反引号里的文件名
    names = re.findall(r"`([A-Za-z0-9_\u4e00-\u9fff.-]+\.(?:py|json|md|txt|html|yml))`", md)
    missing = [n for n in sorted(set(names)) if not os.path.exists(os.path.join(d, n))]
    res.append({"id": "S1_named_files_exist", "ok": not missing,
                "detail": "点名 %d 个，缺失 %d" % (len(set(names)), len(missing)) + ("：" + "; ".join(missing) if missing else "")})

    # S2：命令里的脚本 + --help
    scripts = sorted(set(re.findall(r"python ([A-Za-z0-9_\u4e00-\u9fff.-]+\.py)", md)))
    bad = []
    for s in scripts:
        fp = os.path.join(d, s)
        if not os.path.exists(fp):
            bad.append("%s 不存在" % s); continue
        try:
            r = subprocess.run([sys.executable, s, "--help"], cwd=d, capture_output=True, text=True,
                               encoding="utf-8", errors="ignore", timeout=60)
            if r.returncode != 0:
                bad.append("%s --help 退 %d" % (s, r.returncode))
        except subprocess.TimeoutExpired:
            bad.append("%s --help 超时" % s)
    res.append({"id": "S2_commands_runnable", "ok": not bad,
                "detail": "命令 %d 条、脚本 %d 个，坏 %d" % (len(re.findall(r"^python ", md, re.M)), len(scripts), len(bad))
                          + ("：" + "; ".join(bad) if bad else "")})

    # S3：口径
    has_refuse = "REFUSE" in md
    has_disclaim = ("不是证据" in md) and ("not evidence" in md.lower() or "nothing here is evidence" in md.lower())
    words = [w for w in BAD_WORDS if w.lower() in md.lower()]
    res.append({"id": "S3_tone", "ok": has_refuse and has_disclaim and not words,
                "detail": "REFUSE=%s 非证据声明=%s 越界词=%s" % (has_refuse, has_disclaim, words or "无")})

    # S4：三条路径
    tracks = all(t in md for t in ("Track A", "Track B", "Track C", "Track D")) and \
             all(t in md for t in ("A 路径", "B 路径", "C 路径", "D 路径"))
    res.append({"id": "S4_four_tracks", "ok": tracks, "detail": "A/B/C/D 四条路径：%s" % ("在" if tracks else "缺")})
    return res


def selftest():
    here = os.path.dirname(os.path.abspath(__file__))
    need = ["START_HERE.md", "outsider_verify.py", "witness.py", "outsider_intake.py",
            "WITNESS_HOWTO_20261202.md", "OUTSIDER_PACK_README_20261202.md",
            "OUTSIDER_VERIFY_RECEIPT.example.json", "OUTSIDER_PACK_who.template.json",
            "STATUS_20261202.md", "build_status.py", "status_check.py", "standards_check_v5.py",
            "registry_20261201.json", "PUBLIC_GREEN_LIST_v2.json", "GAP_ACTIONS_20261202.json",
            "COMPETITOR_LINKS_20261202.json", "RUN_ALL_latest.json", "RUN_ALL_latest_NET.json",
            "INVITE_20261202.md", "SHORT_INVITE_20261202.md"]
    tmp = tempfile.mkdtemp()
    good = total = 0
    try:
        for n in need:
            if not os.path.exists(os.path.join(here, n)):
                print("SKIP selftest: 缺 %s" % n); return 1
            shutil.copy(os.path.join(here, n), os.path.join(tmp, n))
        p = os.path.join(tmp, "START_HERE.md")
        base = open(p, encoding="utf-8").read()

        def run(label, text, expect_pass):
            open(p, "w", encoding="utf-8").write(text)
            ok = all(c["ok"] for c in check(tmp)) == expect_pass
            print("%-22s -> %s" % (label, "PASS" if ok else "WRONG"))
            return ok

        total += 1; good += 1 if run("baseline", base, True) else 0
        total += 1; good += 1 if run("指向改名后的文件", base.replace("WITNESS_HOWTO_20261202.md", "WITNESS_HOWTO_V9.md"), False) else 0
        total += 1; good += 1 if run("命令里换一个不存在的脚本", base.replace("python witness.py keygen", "python witness_all.py keygen"), False) else 0
        total += 1; good += 1 if run("删掉 C 路径", base.replace("## Track C", "## Track Z").replace("## C 路径", "## Z 路径"), False) else 0
        total += 1; good += 1 if run("删掉 D 路径", base.replace("## Track D", "## Track Y").replace("## D 路径", "## Y 路径"), False) else 0
        total += 1; good += 1 if run("加一句「全部通过」", base + "\n\n本文所列检查全部通过。\n", False) else 0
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
    res = check(a.dir)
    for c in res:
        print("%-24s %s  %s" % (c["id"], "OK  " if c["ok"] else "FAIL", c["detail"]))
    ok = all(c["ok"] for c in res)
    print("RESULT %s" % ("PASS" if ok else "FAIL"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
