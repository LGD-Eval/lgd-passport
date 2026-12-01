#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gate_feasibility.py —— 只读诊断：在「只有我们自己动手」的前提下，12 门里哪几门结构上到不了绿。

动机：24 件 sent、12 门全绿 0 件，容易被读成「努力不够」。但其中几门按判据写死
就必须有「无关系第三方」出手（S9 读回、S5 外人跑、S10/S11 独立身份、G11 真人签），
自己跑再多也永远红。这份诊断把「差努力」与「差外部人」分开，免得把前者当借口、把后者当事故。

判据来源：standards_check_v5.py
  - S9：证据 JSON 须有 runner/run_by 且不能是 owner 三账号；evidence_class=self-run 直接判红
  - G5 = S5(分母>0 且 PASS) + S9
  - G10：S5/S6/S7/S9 四域分母>0 且有 scope（S9 的分母只能是「第三方探了几步」）
  - G11：expert/<id>.json 真人签字 + 产物 sha256

用法：
  python gate_feasibility.py --ledger <台账.json> [--json out.json]
  python gate_feasibility.py --selftest
退出码：0 正常；2 参数错。
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path

GH_TYPES = ("repo", "release", "github_comment", "issue")
# 每个门要凑齐的底层项；每一项标 access：self=我们自己做得到，out=必须无关系第三方
GATES = {
    "G1": [("S1", "out"), ("S10", "out"), ("S11", "out")],
    "G2": [("S2", "self")],
    "G3": [("S3", "self")],
    "G4": [("S4", "self")],
    "G5": [("S5", "out"), ("S9", "out")],
    "G6": [("S6", "self")],
    "G7": [("S7", "self")],
    "G8": [("S8", "self")],
    "G9": [("S9", "out")],
    "G10": [("S5", "out"), ("S6", "self"), ("S7", "self"), ("S9", "out")],
    "G11": [("SIGN", "out")],
    "G12": [("S12", "self")],
}


def reach(row, L3=True) -> dict:
    """返回每门：'self'（自己能做绿）/ 'out'（必须有外人）/ 'na'（本件不适用）。
    与判器对齐：S10/S11 允许 EXEMPT-BY-L3；G9 对邮件件是 EXEMPT；S9 的跑者不能是 owner。"""
    t = str(row.get("type", ""))
    s5 = "out" if t in GH_TYPES else "na"     # 邮件/纯评论件没有官方套件可跑
    l3 = any(str(row.get(k) or "").strip() for k in ("l3_authorization", "authorization"))
    base = {"S1": "self", "S2": "self", "S3": "self", "S4": "self",
            "S5": s5, "S6": "self", "S7": "self", "S8": "self", "S9": "out",
            "S10": "self" if l3 else "out", "S11": "self" if l3 else "out",
            "SIGN": "out", "S12": "self"}
    out = {}
    for g, subs in GATES.items():
        if g == "G9":
            out[g] = "na" if (t == "email" or "邮件" in str(row.get("viz", ""))) else "self"
            continue
        acc = [base[s] for s, _ in subs]
        if all(a == "self" for a in acc):
            out[g] = "self"
        elif all(a == "na" for a in acc):
            out[g] = "na"
        else:
            out[g] = "out"
    return out


def analyse(rows) -> dict:
    sent = [r for r in rows if str(r.get("status")) == "sent"]
    per = [{"id": r["id"], "type": str(r.get("type", "")), "reach": reach(r)} for r in sent]
    gate_sum = {g: {"self": 0, "out": 0, "na": 0} for g in GATES}
    for p in per:
        for g, v in p["reach"].items():
            gate_sum[g][v] += 1
    self_only = [p["id"] for p in per if all(v != "out" for v in p["reach"].values())]
    return {"sent": len(sent), "per_item": per, "gate_sum": gate_sum,
            "self_only_items": self_only, "self_only_count": len(self_only),
            "out_needed_count": len(sent) - len(self_only)}


def selftest() -> int:
    rows = [{"id": "A", "status": "sent", "type": "email"},
            {"id": "B", "status": "sent", "type": "repo"},
            {"id": "C", "status": "post", "type": "email"}]
    cases = []
    a = analyse(rows)
    cases.append(("只算 sent（post 不计）", a["sent"] == 2))
    cases.append(("邮件件必须借外人（G5/S9）", reach(rows[0])["G5"] == "out"))
    cases.append(("邮件件 G7 可自证", reach(rows[0])["G7"] == "self"))
    cases.append(("邮件件 G10 仍须外人（S9）", reach(rows[0])["G10"] == "out"))
    cases.append(("repo 件 G12 可自证", reach(rows[1])["G12"] == "self"))
    cases.append(("没有一件能纯自证", a["self_only_count"] == 0))
    bad = 0
    print("门可达性诊断 · 投毒自测：")
    for n, ok in cases:
        print("  %-30s %s" % (n, "PASS" if ok else "**FAIL**"))
        bad += 0 if ok else 1
    print("自测结论：%d/%d 通过" % (len(cases) - bad, len(cases)))
    return 0 if bad == 0 else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ledger"); ap.add_argument("--json"); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.ledger:
        ap.error("需要 --ledger 或 --selftest")
    d = json.loads(Path(a.ledger).read_text(encoding="utf-8"))
    rows = d["rows"] if isinstance(d, dict) and "rows" in d else d
    res = analyse(rows)
    print("门    能自证  须外人  不适用")
    for g, s in res["gate_sum"].items():
        print("%-5s %-7d %-7d %-6d" % (g, s["self"], s["out"], s["na"]))
    print("\nsent %d 件；纯靠自己能全绿的 %d 件；至少要一名外人出手的 %d 件"
          % (res["sent"], res["self_only_count"], res["out_needed_count"]))
    if a.json:
        Path(a.json).write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
        print("json ->", a.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
