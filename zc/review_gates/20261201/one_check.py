#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""one_check.py —— 一条命令的自检入口（给外人用，stdlib only）

外人拿到本仓以后，不应该先读 12 个脚本再决定跑哪个。这里把四件事串起来，
只打印一条判词 + 一张四行表：

  1) 名册聚合层能否被独立重算（registry_second_check）
  2) 时间锚是否仍成立（anchor_verify，需联网取区块头）
  3) 门禁回执形状是否自洽（interop_bridge）
  4) 页面/说明与判器是否一致（matrix_page_check + readme_check）

任何一项红，判词就是 REFUSE；全过才是 SELF_CHECK_OK。注意判词名字：
**这不是"项目通过"，是"本机自检通过"**，对外不得改写成"第三方验证"。

用法：
  python one_check.py            # 四件全跑（联网）
  python one_check.py --offline  # 跳过 anchor_verify
"""
import argparse
import os
import subprocess
import sys

STEPS = [
    ("registry", ["registry_second_check.py", "--dir", "."]),
    ("anchor", ["anchor_verify.py", "--dir", "."]),
    ("interop", ["interop_bridge.py", "--check", "--dir", "."]),
    ("matrix", ["matrix_page_check.py", "--dir", "."]),
    ("readme", ["readme_check.py", "--dir", "."]),
]


def run(script, args, d):
    p = os.path.join(d, script)
    if not os.path.exists(p):
        return ("SKIP", "缺 %s" % script), ""
    try:
        r = subprocess.run([sys.executable, p] + args, cwd=d, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return ("TIMEOUT", ""), ""
    out = (r.stdout or "") + (r.stderr or "")
    tail = [l for l in out.strip().splitlines() if l.strip()]
    return ("OK" if r.returncode == 0 else "RED", tail[-1] if tail else ""), out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".")
    ap.add_argument("--offline", action="store_true")
    a = ap.parse_args()
    rows, verdict = [], True
    for name, cmd in STEPS:
        if a.offline and name == "anchor":
            rows.append((name, "SKIP", "offline 模式不取区块头"))
            continue
        (st, last), _ = run(cmd[0], cmd[1:], a.dir)
        rows.append((name, st, last))
        if st in ("RED", "TIMEOUT"):
            verdict = False
    for n, s, note in rows:
        print("%-9s %-4s %s" % (n, s, note[:110]))
    print("VERDICT", "SELF_CHECK_OK" if verdict else "REFUSE")
    print("SCOPE   本机自检通过；不等同第三方验证，不等同 12 门全绿。")
    return 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
