#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""aps_suite_audit —— 把对方套件的"分母"查清：manifest 登记了几家族/几向量，目录里实际几家。

为什么需要：r6/r7 里我们只跑 `npm run verify`，得到 97 向量 / 13 家族，容易把"13 家族"当成对方的全部。
实际 fixtures 目录下有 60+ 家族目录，多数没进 manifest —— 即"未登记、未跑"。
对外若写"对方 13 家族"，就是把未跑的部分藏起来（G10 那类分母问题），反过来若写"对方 60+ 家族全过"更是造假。

本工具只读对方源码，输出可复算的事实行：
  APS-AUDIT: manifest 登记 <F> 家族 / <V> 向量；目录实际 <D> 家族；未登记 <W> 家族（逐个列名）

判据（机读，缺一即 FAIL）：
  A1 manifest 可解析且每项有 category / vector_count / canonical_sha256
  A2 目录家族数 ≥ manifest 家族数
  A3 未登记家族逐个列名（不许只给个数字）
  A4 每个未登记家族标注是否自带可跑入口（verify*.ts / ts / vectors*.json）
"""
import argparse
import json
import sys
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", required=True, help="解压后的套件根目录（含 fixtures/manifest.json）")
    args = ap.parse_args()
    root = Path(args.suite)
    fx = root / "fixtures"
    man = fx / "manifest.json"
    items = []

    j = {}
    try:
        j = json.loads(man.read_text(encoding="utf-8"))
    except Exception:
        pass
    fixtures = j.get("fixtures") or []
    bad = [f.get("category") for f in fixtures
           if not (f.get("category") and f.get("vector_count") and f.get("canonical_sha256"))]
    total_v = sum(int(f.get("vector_count") or 0) for f in fixtures)
    unasserted = sum(len((f.get("unasserted_negatives") or {}).get("vectors") or []) for f in fixtures)
    items.append({"id": "A1-manifest结构完整", "ok": bool(fixtures) and not bad,
                  "families": len(fixtures), "vectors": total_v, "bad": bad,
                  "declared_unasserted_vectors": unasserted})

    dirs = sorted([d.name for d in fx.iterdir() if d.is_dir()])
    registered = {f.get("category") for f in fixtures}
    unreg = [d for d in dirs if d not in registered]
    items.append({"id": "A2-目录家族≥manifest", "ok": len(dirs) >= len(fixtures),
                  "dir_families": len(dirs), "manifest_families": len(fixtures)})

    probe = {}
    for d in unreg:
        sub = fx / d
        ent = []
        for pat in ("verify*.ts", "verify*.mjs", "*.ts", "vectors*.json", "*.json", "README*"):
            ent += [p.name for p in sub.glob(pat)]
        probe[d] = sorted(set(ent))[:4]
    items.append({"id": "A3-未登记家族逐个列名", "ok": len(unreg) > 0 and all(d in probe for d in unreg),
                  "unregistered": unreg, "no_entry": [d for d in unreg if not probe.get(d)],
                  "probe": {k: v for k, v in probe.items()}})

    ok = sum(1 for i in items if i["ok"])
    for i in items:
        print("%s %-22s %s" % ("OK  " if i["ok"] else "FAIL", i["id"],
                               json.dumps({k: v for k, v in i.items() if k not in ("id", "ok")}, ensure_ascii=False)[:260]))
    if unreg:
        print("\n未登记家族（未跑，不许并进『对方全过』）:")
        for d in unreg:
            print("  - %-46s 入口: %s" % (d, ", ".join(probe.get(d) or [])))
    verdict = ("APS-AUDIT: manifest 登记 %d 家族 / %d 向量（其中声明不主张的 %d 条）；"
               "目录实际 %d 家族；未登记 %d 家族（已逐个列名，其中 %d 家连运行入口都没有）" % (
                   len(fixtures), total_v, unasserted, len(dirs), len(unreg),
                   len([d for d in unreg if not probe.get(d)])))
    print("\n" + verdict)
    out = Path(__file__).resolve().parent / "out" / "APS_AUDIT.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"verdict": verdict, "items": items, "unregistered": unreg,
                               "probe": probe, "spec_refs": j.get("spec_refs")},
                              ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if ok == len(items) else 1


if __name__ == "__main__":
    sys.exit(main())
