#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""outsider_kit.py —— 给无关系第三方的最小包：他只需填 4 个空、跑 1 条命令、签一次字。

为什么要有这个：G5/G10/G11 三门 68 格卡在「没有无关系的人亲手做过」。
卡点不在标准，而在「请人做一次」的成本——要解释一堆文件名、要他自己装环境、
要他知道哪里该填。这个包把成本压到：解压、跑 `python run_me.py`、填 `who.json`、
在 `expert_<id>.json` 里签上名字和日期。

包里给的东西：
  verify_log.py            单文件、只用标准库的日志核验器（与 outsider_verify.py 同源）
  mlog_*.jsonl/json        第四代（15 条）日志与全部证明/前缀根/一致性证明
  run_me.py                跑一遍核验并写出 result.json（含他自己的机器信息）
  请先读我.md              三条命令与交付说明
  who.json                 身份与关系声明（4 个空要他填）
  expert_<id>.json         专家签字件模板（artifacts 的 sha256 已预先绑好，他只需签字）

本包**不预填任何结论**：verdict 留空、independent 留 false、runner 留空。
空着没填的包必须被判红——自测里就有这条。

用法：
  python outsider_kit.py --id OUT-20261124-16 --out outsider_kit_16
  python outsider_kit.py --selftest
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, tempfile

NEED = ("调研", "红队", "外人实跑", "外部AI", "可视化", "引用直达")
SET = ("mlog_20261202d.jsonl", "mlog_head_20261202d.json", "mlog_proofs_20261202d.json",
       "mlog_prefix_heads_20261202d.json", "mlog_consistency_20261202d.json")


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


README = """# 请先读我（给无关系第三方）

这个包请你独立跑一遍、独立签一次字。**我们不要求你同意任何结论**，只要求：
你自己跑、如实写你是谁、如实写你和我是什么关系。跑出问题就照有问题写，那也是有效证据。

## 先做一步（否则后面的回执作废）

打开 `who.json`，**只填 `runner` 这一项**（你的名字或账号），其余空跑完再补。

原因写在 `run_me.py` 里：它启动时读 `who.json.runner` 传给核验器，决定回执上的 `run_by`。
如果 `runner` 空着就跑，回执会被标成「匿名干跑」，收件判器会退回——不是怀疑你，是这份回执无法归因。
填好后如果已经跑过，重跑一次 `run_me.py` 即可。

## 三条命令（Python 3；实测 3.12 Linux / 3.13 Windows，不需要联网、不需要装任何东西）

```
cd <你解压出来的目录>
python run_me.py
python verify_log.py --dir files --gen d --run-by "<你的名字或账号>"
```

第一条会重算日志、证明、前缀根、一致性证明，把结果写进 `result.json`（含你的机器与 Python 版本）。
第二条再核一遍并打印逐项结果。两条都不联网。第二条不加 `--dir files` 也会自动切到 `files/` 并打印一行提示，不会因此判红。

## 然后填两个文件（六个空 + 六步说明）

1. `who.json`：`runner`（你的名字或账号）、`relationship`（和我是什么关系，如实写；
   没关系就写 `none`）、`relationship_source`（能证明这层关系的公开链接，以 http 开头）、
   `run_date`、`host`、`evidence_class`（写 `third-party-run`）。`files` 里每个文件的 sha256
   已经填好，你跑完后如果文件没动就不用改。
2. `expert_{ID}.json`：`reviewer` 写你的名字、`independent` 改 `true`、`signed_at` 写日期、
   `verdict` 写你的判断（`pass` / `fail` / `partial` + 一句理由）。`artifacts` 的哈希已绑好，
   **不要改**——改了就等于这些产物被你动过，验真器会判红。

## 交回

把整个目录打包发回。我方会用 `outsider_intake.py` 预检、`expert_sign_check.py` 验签、
判器判 G5/G10/G11。任一文件被改动、任一字段空着，都会被判红——这不是不信任你，是判据如此。

## 你可以拒绝的部分

`sequence` 六步（调研/红队/外人实跑/外部AI/可视化/引用直达）是签字件要求的栏目。
你只做你实际做过的那几步，没做的**照实留空**并在 `verdict` 里写明「未做」。
我们不替你补。
"""


def build(item_id, out_dir, src_dir="."):
    os.makedirs(out_dir, exist_ok=True)
    # 1) 核验器：优先用包外那份单文件实现
    src = os.path.join(src_dir, "outsider_verify.py")
    if os.path.isfile(src):
        shutil.copy2(src, os.path.join(out_dir, "verify_log.py"))
    # 2) 数据
    fdir = os.path.join(out_dir, "files")
    os.makedirs(fdir, exist_ok=True)
    arts = {}
    for n in SET:
        p = os.path.join(src_dir, n)
        if not os.path.isfile(p):
            raise SystemExit("缺数据文件 %s" % n)
        shutil.copy2(p, os.path.join(fdir, n))
        arts["files/" + n] = sha256(p)
    # 3) run_me.py：只调包内 verify_log.py，写 result.json
    with open(os.path.join(out_dir, "run_me.py"), "w", encoding="utf-8") as f:
        f.write('''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跑一遍并把结果写成 result.json。不联网。"""
import json, os, platform, subprocess, sys, time
here = os.path.dirname(os.path.abspath(__file__))
t = time.time()
run_by = ""
try:
    run_by = (json.load(open(os.path.join(here, "who.json"), encoding="utf-8")).get("runner") or "").strip()
except Exception:
    pass
if not run_by:
    print("== 注意：who.json 里 runner 还是空的 ==")
    print("   本次回执会被标成「匿名干跑」，收件判器会退回。")
    print("   请先在 who.json 填 runner（你的名字或账号），再重跑一次本命令。")
    print("")
cmd = [sys.executable, os.path.join(here, "verify_log.py"), "--dir", os.path.join(here, "files"), "--gen", "d"]
if run_by:
    cmd += ["--run-by", run_by]
p = subprocess.run(cmd,
                   capture_output=True, text=True, encoding="utf-8", errors="ignore")
res = {"exit": p.returncode, "seconds": round(time.time() - t, 3),
       "machine": platform.platform(), "python": sys.version.split()[0],
       "stdout_tail": p.stdout.strip().splitlines()[-6:], "stderr_tail": p.stderr.strip().splitlines()[-3:],
       "verdict": "PASS" if p.returncode == 0 else ("ANONYMOUS-NOT-EVIDENCE" if p.returncode == 2 else "FAIL"),
       "run_by": run_by}
json.dump(res, open(os.path.join(here, "result.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print(json.dumps(res, ensure_ascii=False, indent=2))
sys.exit(p.returncode)
''')
    # 4) who.json 模板（四个空必须由他填）
    who = {"runner": "", "relationship": "", "relationship_source": "", "run_date": "", "host": "",
           "evidence_class": "",
           "files": [{"name": n, "sha256": arts["files/" + n]} for n in SET],
           "_说明": "runner/relationship/relationship_source/run_date/host/evidence_class 六个空必须自己填；"
                   "relationship 没关系就写 none；evidence_class 写 third-party-run；files 的哈希不要改"}
    with open(os.path.join(out_dir, "who.json"), "w", encoding="utf-8") as f:
        json.dump(who, f, ensure_ascii=False, indent=2)
    # 5) 专家签字件模板：哈希已绑，签字栏留空
    sign = {"item": item_id, "reviewer": "", "independent": False,
            "sequence": list(NEED), "steps_note": {s: "" for s in NEED},
            "signed_at": "", "verdict": "", "artifacts": arts,
            "_说明": "independent 改 true；steps_note 里写每一步你实际做了什么、没做的写「未做」；verdict 写 pass/fail/partial + 理由"}
    with open(os.path.join(out_dir, "expert_%s.json" % item_id), "w", encoding="utf-8") as f:
        json.dump(sign, f, ensure_ascii=False, indent=2)
    # 6) 说明
    with open(os.path.join(out_dir, "请先读我.md"), "w", encoding="utf-8") as f:
        f.write(README.replace("{ID}", item_id))
    return {"dir": out_dir, "item": item_id, "files": sorted(os.listdir(out_dir)), "artifacts": arts}


def selftest():
    ok = tot = 0

    def chk(c, n):
        nonlocal ok, tot
        tot += 1; ok += 1 if c else 0
        print(("  OK   " if c else "  BAD  ") + n)

    td = tempfile.mkdtemp(prefix="kit_")
    kd = os.path.join(td, "kit")
    info = build("OUT-TEST-01", kd, ".")
    chk(all(os.path.isfile(os.path.join(kd, x)) for x in
            ("verify_log.py", "run_me.py", "who.json", "expert_OUT-TEST-01.json", "请先读我.md")),
        "K1 包内七类文件齐")
    # K2 包里核验器真能跑（子进程）
    p = subprocess.run([sys.executable, os.path.join(kd, "verify_log.py"), "--dir", os.path.join(kd, "files"), "--gen", "d", "--run-by", "selftest-runner"],
                       cwd=kd, capture_output=True, text=True, encoding="utf-8", errors="ignore")
    chk(p.returncode == 0, "K2 包内 verify_log 在包数据上验过（exit=%d）" % p.returncode)
    # K3 未填的签字件必须被判红
    r = subprocess.run([sys.executable, "expert_sign_check.py", "--sign",
                        os.path.join(kd, "expert_OUT-TEST-01.json"), "--dir", kd],
                       capture_output=True, text=True, encoding="utf-8", errors="ignore")
    chk(r.returncode != 0, "K3 未签字模板被 expert_sign_check 判红（exit=%d）" % r.returncode)
    # K4 填好之后应通过
    s = json.load(open(os.path.join(kd, "expert_OUT-TEST-01.json"), encoding="utf-8"))
    s.update({"reviewer": "测试签字人", "independent": True, "signed_at": "2026-12-02",
              "verdict": "pass（自测用，不是真实评审）"})
    s["steps_note"] = {k: "自测" for k in s["sequence"]}
    json.dump(s, open(os.path.join(kd, "filled.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    r = subprocess.run([sys.executable, "expert_sign_check.py", "--sign",
                        os.path.join(kd, "filled.json"), "--dir", kd],
                       capture_output=True, text=True, encoding="utf-8", errors="ignore")
    chk(r.returncode == 0, "K4 填齐后签字件通过（exit=%d）" % r.returncode)
    # K5 who.json 空 runner 必须被收件预检判红
    q = subprocess.run([sys.executable, "outsider_intake.py", "--pack", kd, "--id", "OUT-TEST-01"],
                       capture_output=True, text=True, encoding="utf-8", errors="ignore")
    chk(q.returncode != 0 or "I1" in q.stdout + q.stderr, "K5 who.json 空 runner 被收件预检判红")
    # K6 包里不许有结论
    raw = open(os.path.join(kd, "result.json"), "r", encoding="utf-8").read() if os.path.isfile(os.path.join(kd, "result.json")) else ""
    chk(raw == "", "K6 打包时不带任何既有结论（无 result.json）")
    print("SELFTEST %d/%d" % (ok, tot))
    shutil.rmtree(td, ignore_errors=True)
    return 0 if ok == tot else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", help="台账件号，如 OUT-20261124-16")
    ap.add_argument("--out")
    ap.add_argument("--dir", default=".")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    if not a.id:
        ap.error("需要 --id 或 --selftest")
    out = a.out or ("outsider_kit_" + a.id.replace("OUT-", "").replace("-", "")[-2:])
    info = build(a.id, out, a.dir)
    print(json.dumps({"item": info["item"], "dir": info["dir"],
                      "files": info["files"], "artifacts_sha256_16": {k: v[:16] for k, v in info["artifacts"].items()}},
                     ensure_ascii=False, indent=1))
    print("KIT OK ->", out)


if __name__ == "__main__":
    main()
