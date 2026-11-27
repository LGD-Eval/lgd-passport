#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""didwba_check.py —— GB/Z 185.2 五段码 ↔ did:wba 绑定（v2 候选，Python 侧）

它不做什么：不解析 DID，不连 ANP 服务，不冒充 registry。
它只做两件能在离线判的事：
  1. 五段码结构可解析（并钉住"文本上是 8 段"这个陷阱）；
  2. did ↔ code 的绑定可离线复核，改一个字符就红。

段 3（注册服务方）与段 4（请求方）由注册方分配，DID 侧推不出来——`derive` 记 0/20 是
设计上的诚实留空，不是缺口被掩盖。

用法：
  python didwba_check.py --selftest
  python didwba_check.py --json
"""
from __future__ import annotations
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import didwba_map as m  # noqa: E402


def run():
    s = m.selftest()
    rows = s["rows"]
    return {"ok": s["ok"], "rows": rows,
            "denominator_parse": rows[0]["denominator"],
            "denominator_binding": rows[1]["denominator"]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    r = run()
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        for row in r["rows"]:
            if "derive" in row["case"]:
                print(f'BY-DESIGN {row["passed"]}/{row["denominator"]} {row["case"]}（段3/4 由注册方分配，推不出）')
                continue
            print(f'{"PASS" if row["passed"] == row["denominator"] else "FAIL"} '
                  f'{row["passed"]}/{row["denominator"]} {row["case"]}')
        print(f"RESULT: {'PASS' if r['ok'] else 'FAIL'} 五段码↔did:wba（离线部分）")
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
