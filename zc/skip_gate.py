#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""skip_gate —— 证明 selftest 的 skip 档"不能拿来换绿"。

做法：把包整体复制到临时目录，改成不同坏法，逐一断言 selftest 的返回码与文本：
  S0 控制组（不改）            -> rc 0
  S1 给一条用例加 skip_reason   -> rc != 0（预算 0，多一条就红）
  S2 S1 的红因文本              -> 必须写明 skip 数/预算，而不是笼统"有不符合预期项"
  S3 把预算改 1 再加一条 skip   -> rc 0（证明 skip 真走预算判定，不是写死必红）

输出 "SKIP-GATE OK n/n"，任一不符即 rc 1。
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SRC = os.path.join(REPO, "src", "lgd_passport")
PY = sys.executable

MARK = 'code="IDENTIFIER_MALFORMED"'
SKIP_FRAG = ', skip_reason="故意标记：这条不跑"'
BUDGET = "MAX_SKIP = 0"


def copy_pkg(dst):
    d = os.path.join(dst, "lgd_passport")
    shutil.copytree(SRC, d)
    return d


def patch(pkgdir, old, new, count=1):
    p = os.path.join(pkgdir, "__init__.py")
    b = open(p, "rb").read()
    t = b.decode("utf-8")
    if t.count(old) < count:
        raise SystemExit("patch 目标不存在：%r" % old[:60])
    t = t.replace(old, new, count)
    open(p, "wb").write(t.encode("utf-8"))


def run(pkgdir):
    code = ("import sys;sys.path.insert(0,%r);import lgd_passport as m;"
            "sys.exit(m.main(['selftest']))" % os.path.dirname(pkgdir))
    r = subprocess.run([PY, "-c", code], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=180)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def main():
    results = []
    tmp = tempfile.mkdtemp(prefix="skipgate-")
    try:
        # S0 控制组
        d0 = copy_pkg(os.path.join(tmp, "s0"))
        rc, out = run(d0)
        results.append(("S0 控制组 rc==0", rc == 0, "rc=%d" % rc))
        results.append(("S0 基线 RESULT 33/33", "RESULT: 33/33" in out, "含 RESULT" if "RESULT: 33/33" in out else out[-200:]))

        # S1 一条 skip，预算 0
        d1 = copy_pkg(os.path.join(tmp, "s1"))
        patch(d1, MARK, MARK + SKIP_FRAG)
        rc1, out1 = run(d1)
        results.append(("S1 一条 skip 即红", rc1 != 0, "rc=%d" % rc1))
        results.append(("S2 红因写明 skip/预算", "skip 1" in out1 and "预算 0" in out1,
                        [l for l in out1.splitlines() if l.startswith("RESULT")] or "无 RESULT 行"))
        results.append(("S2b 红因不是笼统说法", "超预算即判红" in out1, "含超预算字样" if "超预算即判红" in out1 else "缺"))

        # S3 预算放 1，同一条 skip -> 应绿（证明真走预算）
        d3 = copy_pkg(os.path.join(tmp, "s3"))
        patch(d3, BUDGET, "MAX_SKIP = 1")
        patch(d3, MARK, MARK + SKIP_FRAG)
        rc3, out3 = run(d3)
        results.append(("S3 预算内放行 rc==0", rc3 == 0, "rc=%d" % rc3))
        results.append(("S3b 放行仍计 skip", "skip 1" in out3 and "在预算内" in out3, "含在预算内" if "在预算内" in out3 else out3[-160:]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    ok = 0
    for name, good, note in results:
        mark = "OK  " if good else "FAIL"
        print("%s %-26s %s" % (mark, name, note if isinstance(note, str) else "、".join(note)))
        ok += 1 if good else 0
    verdict = "SKIP-GATE %s %d/%d" % ("OK" if ok == len(results) else "FAIL", ok, len(results))
    print("\n" + verdict)
    out_json = os.path.join(HERE, "out", "SKIP_GATE.json")
    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    open(out_json, "w", encoding="utf-8").write(json.dumps(
        {"verdict": verdict, "items": [{"name": n, "ok": g, "note": str(t)} for n, g, t in results]},
        ensure_ascii=False, indent=2))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
