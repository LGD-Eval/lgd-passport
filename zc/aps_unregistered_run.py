#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""aps_unregistered_run —— 跑对方套件里"未进 manifest"但自带 verify.ts 的家族，读数单列。

背景：`npm run verify` 只跑 manifest 登记的 13 家族 / 96 向量。fixtures/ 目录实际 61 家族，
其中 50 家未登记；这 50 家里 46 家自带 verify.ts，能从包里直接跑。
本轮把可跑的全跑一遍，读数与 13 家族**分开记**，不许混算成"对方 61 家族全过"。

判据：
  U1 每家 rc == 0 且输出里出现可判的通过证据才算过：`N/M passed`、`N/M matched`、
     `PASSED ...` 或 `ALL VECTORS PASS` 四类任一（对方 46 家输出格式各不相同，只认一种会误判）
  U2 汇总：通过家数 / 跑到的家数 / 向量合计；有计数的家才计向量，只打结论没计数的家单列、不并入向量合计
  U3 任何一家 rc != 0 或解析不到通过证据 → 记为 FAIL 并留输出尾部（不许静默跳过）
  U4 负控（可选 --neg <family>）：把该家 vectors 里一处 expected 翻转，必须变红且输出里能看到失败证据

用法：
  python zc/aps_unregistered_run.py --suite <路径> --all [--json out]
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PASS_RE = re.compile(r"(\d+)/(\d+)\s+(?:passed|matched)")
MARK_RE = re.compile(r"^\s*PASSED|ALL\s+VECTORS\s+PASS", re.MULTILINE | re.IGNORECASE)  # 只打结论不给计数的家族
NPX = shutil.which("npx") or shutil.which("npx.cmd") or "npx"
NODE = shutil.which("node") or "node"
TSX_CLI = "node_modules/tsx/dist/cli.mjs"


def invoke(suite: Path, script: Path, timeout=240, cwd=None):
    """统一入口：优先 node + tsx cli 且显式抬栈。

    2026-11-29 实测：本机 node v22.23.2 上 tsx 4.23.15 默认栈会在部分家族里
    "Stack overflow."（rc=0xC0000409 / 0xC0000142），同一脚本加 --stack-size=4000 即恢复。
    这是跑器问题，不是对方用例问题，所以修的是我方跑法、不改对方包。
    cwd 默认套件根；负控用临时工作目录时，tsx cli 仍取套件根的那份（临时目录里没有 node_modules）。
    """
    cli = suite / TSX_CLI
    if cli.exists():
        cmd = [NODE, "--stack-size=4000", str(cli), str(script)]
    else:
        cmd = [NPX, "tsx", str(script)]
    return subprocess.run(cmd, cwd=str(cwd or suite), shell=False, capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=timeout)


def families_with_verify(fx: Path):
    man = json.loads((fx / "manifest.json").read_text(encoding="utf-8"))
    reg = {f["category"] for f in man["fixtures"]}
    out = []
    for d in sorted(p.name for p in fx.iterdir() if p.is_dir()):
        if d in reg:
            continue
        if any(n.startswith("verify") and n.endswith((".ts", ".mjs", ".js")) for n in os.listdir(fx / d)):
            out.append(d)
    return out


def file_case_count(fam_dir: Path):
    """静态数：从该家族自己的 json 里读最大用例列表长度。只作规模参考，不是脚本自报、
    也不得并入"向量合计"。"""
    keys = ("vectors", "cases", "scenarios", "presentations", "rows", "items")
    best = None
    for p in sorted(fam_dir.rglob("*.json")):
        try:
            j = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        cands = []
        if isinstance(j, list):
            cands.append(len(j))
        elif isinstance(j, dict):
            cands += [len(v) for k, v in j.items()
                      if isinstance(v, list) and k.lower() in keys]
        for c in cands:
            best = c if best is None else max(best, c)
    return best


def find_count(out: str):
    """取 `N/M` 计数。优先标准尾部 "N/M passed|matched"；否则在含 matched/passed/vectors/
    presentations/cases 的行里取最后一个 N/M（对方很多家族把计数写在句子里，如
    "matched all 10/10 vectors"、"PASSED: 21/21 vectors"）。返回 (m, line)。"""
    m_std = None
    for m in PASS_RE.finditer(out):
        m_std = m
    if m_std:
        return m_std, None
    hit = None
    for line in out.splitlines():
        if not re.search(r"matched|passed|vectors?|presentations?|cases?", line, re.I):
            continue
        found = list(re.finditer(r"(\d+)/(\d+)", line))
        if found and int(found[-1].group(2)) > 0:
            hit = (found[-1], line.strip())
    return (hit[0], hit[1]) if hit else (None, None)


def run_one(suite: Path, fam: str, timeout=240):
    script = suite / "fixtures" / fam / "verify.ts"
    t0 = time.time()
    r = invoke(suite, script, timeout)
    out = (r.stdout or "") + (r.stderr or "")
    m, m_line = find_count(out)
    passed = int(m.group(1)) if m else None
    total = int(m.group(2)) if m else None
    marked = bool(MARK_RE.search(out))
    tail = [ln for ln in out.strip().splitlines() if ln.strip()][-2:]
    ok = r.returncode == 0 and (bool(m) or marked)
    return {"family": fam, "rc": r.returncode, "passed": passed, "total": total,
            "counted": bool(m), "count_line": m_line, "marked": marked, "file_cases": file_case_count(script.parent),
            "secs": round(time.time() - t0, 1), "tail": tail, "ok": ok}


def flip_one(suite: Path, fam: str):
    """负控：把该家族复制到套件根下的临时目录，翻一处 expected，跑必须红。

    临时目录必须留在套件根内部：verify.ts 里有 `import "agent-passport-system"`，
    node 是向上找 node_modules 的，放在系统临时目录（或那儿建 symlink）在 AITB 的
    子进程环境里会起不来（2026-11-29 实测 rc=2147483651，负控假红）。只复制该家族，
    不复制 node_modules。
    """
    tmp = suite / ("_neg_tmp_%d" % os.getpid())
    if tmp.exists():
        shutil.rmtree(tmp, ignore_errors=True)
    try:
        dst = tmp
        (dst / "fixtures").mkdir(parents=True)
        shutil.copytree(suite / "fixtures" / fam, dst / "fixtures" / fam)
        for pkg in ("package.json",):
            if (suite / pkg).exists():
                shutil.copy2(suite / pkg, dst / pkg)
        changed = None
        for p in sorted((dst / "fixtures" / fam).rglob("*.json")):
            try:
                j = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                continue
            txt = json.dumps(j, ensure_ascii=False)
            if '"expected"' in txt or '"state"' in txt:
                s = p.read_text(encoding="utf-8")
                if '"state": "valid"' in s:
                    p.write_text(s.replace('"state": "valid"', '"state": "invalid"', 1), encoding="utf-8")
                    changed = p.name
                    break
                if '"valid"' in s:
                    p.write_text(s.replace('"valid"', '"invalid"', 1), encoding="utf-8")
                    changed = p.name
                    break
        if not changed:
            return {"family": fam, "ok": False, "note": "没找到可翻的期望字段"}
        script = dst / "fixtures" / fam / "verify.ts"
        r = invoke(suite, script, cwd=dst)
        out = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()
        saw_red = bool(re.search(r"\bFAIL|MISMATCH|mismatch|not matched|Expected", " ".join(out)))
        return {"family": fam, "ok": r.returncode != 0 and saw_red,
                "rc": r.returncode, "flipped": changed, "saw_red": saw_red, "tail": out[-6:]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", required=True)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--neg", default="")
    ap.add_argument("--json", default="")
    args = ap.parse_args()

    suite = Path(args.suite)
    fx = suite / "fixtures"
    fams = families_with_verify(fx)
    if args.only:
        fams = [f for f in fams if f in {x.strip() for x in args.only.split(",")}]
    if not fams:
        print("没有可跑家族")
        return 2

    out_path = Path(args.json) if args.json else (Path(__file__).resolve().parent / "out" / "APS_UNREG_RUN.json")
    rows = []
    for i, fam in enumerate(fams, 1):
        try:
            r = run_one(suite, fam)
        except subprocess.TimeoutExpired:
            r = {"family": fam, "rc": -9, "passed": None, "total": None, "secs": None,
                 "tail": ["TIMEOUT"], "ok": False}
        rows.append(r)
        print("[%02d/%02d] %-46s rc=%-3s %s/%s %s" % (
            i, len(fams), fam, r["rc"], r.get("passed"), r.get("total"), "OK" if r["ok"] else "FAIL"))
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps({"rows": rows}, ensure_ascii=False, indent=2), encoding="utf-8")

    ok_f = sum(1 for r in rows if r["ok"])
    counted = [r for r in rows if r["ok"] and r["counted"]]
    nocount = [r for r in rows if r["ok"] and not r["counted"]]
    failed = [r for r in rows if not r["ok"]]
    vec = sum((r.get("total") or 0) for r in counted)
    static = sum((r.get("file_cases") or 0) for r in nocount)
    neg = flip_one(suite, args.neg) if args.neg else None
    verdict = ("APS-UNREG %s %d/%d 家族（脚本自报计数 %d 家 / %d 向量；rc0 已过但脚本不报条数 %d 家，"
               "静态读文件可数 %d 条仅作规模参考、不并入向量合计；失败 %d 家）"
               "——未登记家族读数，与 manifest 13 家族分开计，不许相加" % (
                   "OK" if not failed else "PARTIAL", ok_f, len(rows), len(counted), vec, len(nocount),
                   static, len(failed)))
    print("\n" + verdict)
    if neg:
        print("负控 %s: %s（翻转 %s，rc=%s）" % (neg["family"], "OK 已变红" if neg["ok"] else "FAIL 仍绿",
                                          neg.get("flipped"), neg.get("rc")))
    neg_ok = bool(neg and neg["ok"])
    print("FINAL APS-UNREG %s %d/%d 家族 ｜ 负控 %s" % (
        "OK" if (not failed and neg_ok) else "PARTIAL", ok_f, len(rows), "已变红" if neg_ok else "未过"))
    out_path.write_text(json.dumps({"verdict": verdict,
                                    "positive": {"passed_families": ok_f, "ran": len(rows),
                                                 "counted_families": len(counted), "vectors": vec,
                                                 "nocount_static_cases": static,
                                                 "nocount_families": [r["family"] for r in nocount],
                                                 "failed_families": [r["family"] for r in failed]},
                                    "rows": rows, "negative": neg}, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if not failed and (neg is None or neg["ok"]) else 1


if __name__ == "__main__":
    sys.exit(main())
