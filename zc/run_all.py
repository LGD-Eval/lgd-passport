#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_all.py —— 一条命令跑两侧全量，并判定两侧是否一致

用法：
  python run_all.py                     # 用 PATH 里的 node
  python run_all.py --node /path/to/node
  python run_all.py --json out.json      # 另存一份机器可读回执（逐例 + 用例清单哈希）
  python run_all.py --fail-fast-off      # 有失败也跑完两侧（默认就跑完）

判定口径（v2.0.2 起收紧）：
  不再只看"两侧条数都是 106"，而是要求
    ① 条数相等，② 两边逐例 id 序列完全相同，③ 每条用例的 ok 逐条相同。
  只有三条都成立才判 MATCH；任一条不成立判 MISMATCH；跑不起来判 INCOMPLETE。

输出最后一行固定为：
  VERDICT MATCH   /   VERDICT MISMATCH   /   VERDICT INCOMPLETE

退出码：0 = 三条口径全过；1 = 有失败或逐例不一致；2 = 跑不起来（缺 node 等）。
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, shutil, subprocess, sys, time

ROOT = os.path.dirname(os.path.abspath(__file__))
EXPECT_TOTAL = 106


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


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def case_manifest():
    """用例文件清单 + 每份 sha256：第三方可据此确认"跑的是同一批用例"。"""
    d = os.path.join(ROOT, "conformance")
    out = []
    if os.path.isdir(d):
        for name in sorted(os.listdir(d)):
            p = os.path.join(d, name)
            if os.path.isfile(p):
                out.append({"file": name, "bytes": os.path.getsize(p), "sha256": sha256_file(p)})
    agg = hashlib.sha256()
    for it in out:
        agg.update(it["sha256"].encode())
    return out, agg.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--node")
    ap.add_argument("--json", dest="json_out")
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
    js_json = os.path.join(tdir, "run_all_js.json")
    q = subprocess.run([node, os.path.join("conformance_js", "verify.mjs"),
                        "--dir", os.path.join("conformance"), "--json", js_json],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    last = [l for l in (q.stdout or "").splitlines() if l.strip()][-1:] or [""]
    print("   " + last[0])
    try:
        jsj = json.load(open(js_json, encoding="utf-8"))
    except Exception:
        jsj = {}
    if jsj.get("passed") is not None and jsj.get("total") is not None:
        js_s = f"{jsj.get('passed')}/{jsj.get('total')}"
    else:
        m = re.search(r"(\d+)/(\d+)", last[0])
        if not m:
            print("VERDICT INCOMPLETE")
            return 2
        js_s = f"{m.group(1)}/{m.group(2)}"

    py_rows = pyj.get("rows") or []
    js_rows = jsj.get("rows") or []
    py_ids = [str(r.get("id")) for r in py_rows]
    js_ids = [str(r.get("id")) for r in js_rows]
    same_ids = bool(py_ids) and py_ids == js_ids
    agree, diverge = 0, []
    if same_ids:
        for pr, jr in zip(py_rows, js_rows):
            if bool(pr.get("ok")) == bool(jr.get("ok")):
                agree += 1
            else:
                diverge.append({"id": pr.get("id"), "py_ok": pr.get("ok"), "js_ok": jr.get("ok")})
    counts_ok = pyj.get("passed") == pyj.get("total") == EXPECT_TOTAL and js_s == f"{EXPECT_TOTAL}/{EXPECT_TOTAL}"
    ok = counts_ok and same_ids and agree == len(py_rows) == EXPECT_TOTAL

    if py_rows:
        print(f"CASE-LEVEL {agree}/{len(py_rows)} agree" + ("" if same_ids else "  (id 序列不一致)"))
    print(f"PY {py_s} | JS {js_s}")
    verdict = "MATCH" if ok else ("MISMATCH" if (py_s == js_s and same_ids) else "INCOMPLETE")
    print("VERDICT " + verdict)

    if a.json_out:
        man, man_root = case_manifest()
        rec = {
            "tool": "lgd-passport run_all",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "verdict": verdict,
            "criteria": {
                "counts_equal_and_106": counts_ok,
                "case_ids_identical": same_ids,
                "case_ok_agreement": f"{agree}/{len(py_rows)}",
                "diverge": diverge,
            },
            "py": {"passed": pyj.get("passed"), "total": pyj.get("total"),
                   "rows": [{"id": r.get("id"), "family": r.get("family"), "ok": r.get("ok")} for r in py_rows],
                   "impl": pyj.get("impl")},
            "js": {"passed": jsj.get("passed"), "total": jsj.get("total"),
                   "rows": [{"id": r.get("id"), "family": r.get("family"), "ok": r.get("ok")} for r in js_rows],
                   "impl": jsj.get("impl")},
            "cases": {"files": man, "manifest_root": man_root},
            "env": {"python": sys.version.split()[0], "node": os.path.basename(node),
                    "platform": sys.platform},
        }
        json.dump(rec, open(a.json_out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        print("   receipt written: " + a.json_out)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
