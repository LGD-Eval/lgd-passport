#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""outsider_run.py —— 外人一条命令：跑完三件，写一份可回传的 JSON

设计原则：
  1) 不要求装任何东西：标准库 + 可选 `ots` 命令行；没有 ots 就跳过那一步并写明。
  2) 缺件就记 SKIP，不记 PASS，也不因为跳过而把整体判成 OK 之外的漂亮话。
  3) 回传文件里留三个空位（runner / platform / date_utc），由跑的人自己填；
     我们不代填、不猜。这是"是不是外人跑的"唯一凭证。

输出：external_node_result.json
  {"verdict": ..., "steps":[...], "env":{...}, "outputs_sha256":{...},
   "runner": null, "platform": null, "date_utc": null}
"""
import datetime
import hashlib
import json
import os
import platform
import subprocess
import sys

STEPS = [
    ("registry_aggregation", "registry_second_check.py", ["--dir", "."], True),
    ("interop_shape", "interop_bridge.py", ["--check", "--dir", "."], True),
    ("time_anchor", "ots_verify_any.py", ["--file", "mlog_head_20261202d.json",
                                          "--proof", "mlog_head_20261202d.json.ots"], False),
]


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(65536), b""):
            h.update(c)
    return h.hexdigest()


def main():
    d = os.path.dirname(os.path.abspath(__file__))
    steps, ok_all, outs = [], True, {}
    for name, script, args, required in STEPS:
        p = os.path.join(d, script)
        if not os.path.exists(p):
            steps.append({"step": name, "status": "SKIP", "why": "缺 %s" % script})
            if required:
                ok_all = False
            continue
        if name == "time_anchor":
            from shutil import which
            if which("ots") is None:
                steps.append({"step": name, "status": "SKIP", "why": "本机没有 ots 命令行"})
                continue
        try:
            r = subprocess.run([sys.executable, p] + args, cwd=d, capture_output=True, text=True, timeout=240)
        except subprocess.TimeoutExpired:
            steps.append({"step": name, "status": "TIMEOUT"})
            ok_all = False
            continue
        tail = [l for l in ((r.stdout or "") + (r.stderr or "")).strip().splitlines() if l.strip()]
        st = "OK" if r.returncode == 0 else "RED"
        steps.append({"step": name, "status": st, "last_line": tail[-1] if tail else ""})
        outs[script] = sha(p)
        if st != "OK" and required:
            ok_all = False

    rec = {
        "schema": "external-node-result/1",
        "verdict": "CONSISTENT" if ok_all else "INCONSISTENT",
        "steps": steps,
        "env": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cwd_files": sorted(f for f in os.listdir(d) if os.path.isfile(os.path.join(d, f)))[:40],
        },
        "outputs_sha256": outs,
        "runner": None,
        "platform": None,
        "date_utc": None,
        "note": "runner / platform / date_utc 三个字段留空，由跑的人自己填；我方不代填。",
    }
    path = os.path.join(d, "external_node_result.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rec, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")
    for s in steps:
        print("%-22s %-5s %s" % (s["step"], s["status"], s.get("last_line") or s.get("why", "")[:90]))
    print("VERDICT", rec["verdict"])
    print("WROTE", path)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
