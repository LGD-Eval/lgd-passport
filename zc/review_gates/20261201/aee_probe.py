#!/usr/bin/env python3
"""aee_probe.py — 跑公共的外部一致性子（agent-evidence-vectors），只记录事实，不冒充通过。

为什么单独做一个探针而不是直接写"我们能过 288 条"：
  那个套件判的是 AEE 自己的语义（statement 层、tier、reason code 集合、钥匙策略不变性），
  我们的回执是评审门格式，不是同一个对象。用他们的参考轨跑通，只能证明"这台机器能跑这套语料"，
  不能证明"我们的验器符合这个规范"。脚本的输出里 `our_verifier` 永远是 not_run，
  除非有人真的实现了适配器并用 --verifier 接上去。

用法：
  python3 aee_probe.py --out AEE_PROBE_20261202.json
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="AEE_PROBE_20261202.json")
    ap.add_argument("--verifier", default=None, help="给外部验器命令时才会真的接上去；不给就只跑参考轨")
    args = ap.parse_args()

    exe = shutil.which("agent-evidence-vectors")
    rec = {
        "tool": "aee_probe.py",
        "suite": "probityai/agent-evidence-vectors",
        "what_this_run_measures": "whether this host can execute the public corpus, and what the reference rail scores",
        "what_this_run_does_not_measure": "our own conformance to the AEE contract",
        "installed": bool(exe),
        "our_verifier": "not_run" if not args.verifier else args.verifier,
        "claim": "none",
        "run_by": "same operator",
    }
    if not exe:
        rec["error"] = "agent-evidence-vectors not installed (pip install agent-evidence-vectors)"
        json.dump(rec, open(args.out, "w"), indent=2, ensure_ascii=False)
        print(json.dumps(rec, ensure_ascii=False))
        return 2

    work = tempfile.mkdtemp(prefix="aee-")
    cmd = [exe] + (["--verifier", args.verifier] if args.verifier else [])
    p = subprocess.run(cmd, cwd=work, capture_output=True, text=True, timeout=900)
    rec["exit_code"] = p.returncode
    rec["stdout_tail"] = [l for l in p.stdout.strip().splitlines() if l.strip()][-3:]

    rep_path = os.path.join(work, "conformance-report.json")
    if os.path.exists(rep_path):
        rep = json.load(open(rep_path))
        rec["report"] = {
            "corpus": rep.get("corpus"),
            "rail": rep.get("rail"),
            "totals": rep.get("totals"),
            "comparisonSurface": rep.get("comparisonSurface"),
        }
        if not args.verifier:
            rec["reading"] = ("reference rail only: pass counts here are the suite's own reference verifier, "
                              "not ours; they show the corpus is executable on this host and give a corpus digest "
                              "anyone can compare against")
    else:
        rec["error"] = "no conformance-report.json produced"

    json.dump(rec, open(args.out, "w"), indent=2, ensure_ascii=False)
    print(json.dumps({k: rec.get(k) for k in ("installed", "our_verifier", "claim", "exit_code")}, ensure_ascii=False))
    print(json.dumps(rec.get("report", {}).get("totals", {}), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
