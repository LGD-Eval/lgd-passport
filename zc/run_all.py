#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_all.py —— 一条命令跑两侧全量，并判定两侧是否一致

用法：
  python run_all.py                     # 用 PATH 里的 node
  python run_all.py --node /path/to/node
  python run_all.py --fail-fast-off      # 有失败也跑完两侧（默认就跑完）

输出最后一行固定为：
  VERDICT MATCH   /   VERDICT MISMATCH   /   VERDICT INCOMPLETE

退出码：0 = 两侧全过且条数一致；1 = 有失败；2 = 跑不起来（缺 node 等）。
"""
from __future__ import annotations
import argparse, json, os, re, shutil, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))


def find_node(explicit=None):
    if explicit:
        return explicit
    env = os.environ.get("NODE_BIN")
    if env and os.path.exists(env):
        return env
    w = shutil.which("node") or shutil.which("node.exe")
    if w:
        return w
    # 常见安装位（Windows）
    for p in (r"C:\Program Files\nodejs\node.exe",):
        if os.path.exists(p):
            return p
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--node")
    a = ap.parse_args()

    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    tdir = os.path.join(ROOT, "out")
    os.makedirs(tdir, exist_ok=True)
    py_json = os.path.join(tdir, "run_all_py.json")

    print("== Python 侧")
    p = subprocess.run([sys.executable, "conformance_run.py", "--json", py_json],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8", env=env)
    tail = [l for l in (p.stdout or "").splitlines() if l.strip()][-1:] or [""]
    print("   " + tail[0])
    try:
        pyj = json.load(open(py_json, encoding="utf-8"))
    except Exception:
        print("   Python 侧没产出 JSON，停止")
        print("VERDICT INCOMPLETE")
        return 2
    py_s = f"{pyj.get('passed')}/{pyj.get('total')}"

    node = find_node(a.node)
    print("== Node 侧（" + (node or "未找到 node") + "）")
    if not node:
        print("   找不到 node：装 Node ≥ 18，或用 --node 指路径")
        print("VERDICT INCOMPLETE")
        return 2
    q = subprocess.run([node, os.path.join("conformance_js", "verify.mjs")],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    last = [l for l in (q.stdout or "").splitlines() if l.strip()][-1:] or [""]
    print("   " + last[0])
    m = re.search(r"(\d+)/(\d+)", last[0])
    if not m:
        print("VERDICT INCOMPLETE")
        return 2
    js_s = f"{m.group(1)}/{m.group(2)}"

    ok = (pyj.get("passed") == pyj.get("total") == 106 and js_s == "106/106")
    print(f"PY {py_s} | JS {js_s}")
    print("VERDICT " + ("MATCH" if ok else "MISMATCH" if py_s == js_s else "INCOMPLETE"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
