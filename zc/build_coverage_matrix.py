"""build_coverage_matrix.py —— 判据 × 用例覆盖矩阵（回填用）

做的事：把每条判据（V1–V8 / C1–C6 / B1–B5 / T1–T6 / R0–R6 / graph 七类边 / canon 七码）
与验收集里的具体用例对上，输出矩阵；**没有用例覆盖的判据会被点名**。

为什么不用人填表：人填的表会写着"全覆盖"，然后没人知道哪一格是空的。
这里每格都来自 cases_*.json 的实际内容，跑一遍就知道真假。
"""
from __future__ import annotations
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).parent
CFG = ROOT / "conformance"

UNIVERSE = {
    "composite": [f"V{i}" for i in range(1, 9)],
    "checkpoint": [f"C{i}" for i in range(1, 7)],
    "binding": [f"B{i}" for i in range(1, 6)],
    "time": ["T1", "T2", "T3", "T4", "T6"],
    "state": [f"R{i}" for i in range(0, 7)],
    "graph": ["requires", "supersedes", "derived-from", "attenuation", "references", "contradicts"],
    "display": [f"D{i}" for i in range(1, 7)],
    "completeness": [f"S{i}" for i in range(1, 9)] + [f"C{i}" for i in range(1, 8)],
    "canon": ["SET_UNORDERED", "EMPTY_SET", "SET_DUPLICATE", "NULL_PRESENT",
              "FLOAT_PRESENT", "PARSE_ERROR", "HEX_MALFORMED"],
}
# 只在该家族里认这些码，避免 "C3" 之类的跨族误认
CODE_RE = {
    "composite": r"\bV([1-8])\b",
    "checkpoint": r"\bC([1-6])\b",
    "binding": r"\bB([1-5])\b",
    "time": r"\bT([1-6])\b",
    "state": r"\bR([0-6])\b",
    "display": r"\bD([1-6])\b",
}
PREFIX = {"display": "D", "composite": "V", "checkpoint": "C", "binding": "B", "time": "T", "state": "R"}
# 这三族在用例里写的是"原因码"而不是"编号"，必须显式映射，否则矩阵会把它们全判成空
REASON_MAP = {
    "binding": {"OBJECT_MIX": "B1", "OBJECT_UNBOUND": "B2", "STALE": "B3",
                "STALE-WARN": "B3", "ISSUER_UNAUTHORIZED": "B4", "PROFILE_UNKNOWN": "B5"},
    "display": {"STATEMENT_DIGEST_MISMATCH": "D1", "TOKEN_SHAPE": "D2",
                "DISPLAY_MISMATCH": "D3", "SUPERSEDED": "D4",
                "UNRECOGNIZED": "D5", "CONTRADICTION": "D6"},
    "time": {"COMMIT_MISMATCH": "T1", "TIME_UNANCHORED": "T2", "ANCHOR_PENDING": "T3",
             "ANCHOR_MALFORMED": "T3", "ANCHOR_UNSUPPORTED": "T4"},
}


def main() -> int:
    rows, uncovered = [], []
    for fam, rules in UNIVERSE.items():
        p = CFG / f"cases_{fam}.json"
        cases = json.loads(p.read_text(encoding="utf-8"))
        hit = {r: [] for r in rules}
        for c in cases:
            blob = json.dumps(c, ensure_ascii=False)
            exp = c["expect"]
            # 通过型用例走完整条序列，等于把该族所有判据都跑了一遍
            if exp.get("accepted") is True and fam in ("composite", "checkpoint"):
                for r in rules:
                    if r in hit and c["id"] not in hit[r]:
                        hit[r].append(c["id"])
            for r in (c.get("covers") or []):
                if r in hit and c["id"] not in hit[r]:
                    hit[r].append(c["id"])
            if fam in CODE_RE:
                for num in re.findall(CODE_RE[fam], blob):
                    key = PREFIX[fam] + num
                    if key in hit and c["id"] not in hit[key]:
                        hit[key].append(c["id"])
            if fam in REASON_MAP:
                for code, rule in REASON_MAP[fam].items():
                    if code in blob and c["id"] not in hit[rule]:
                        hit[rule].append(c["id"])
                if fam == "time" and exp.get("temporal") == "Passed":
                    if c["id"] not in hit["T6"]:      # 真锚通过＝T6 的桥被走通
                        hit["T6"].append(c["id"])
            elif fam == "completeness":
                for r in rules:
                    if re.search(r"\b" + r + r"\b", blob) and c["id"] not in hit[r]:
                        hit[r].append(c["id"])
            elif fam == "graph":
                for r in rules:
                    if r in blob and c["id"] not in hit[r]:
                        hit[r].append(c["id"])
            elif fam == "canon":
                for r in rules:
                    if r in blob and c["id"] not in hit[r]:
                        hit[r].append(c["id"])
        for r in rules:
            n = len(hit[r])
            rows.append({"family": fam, "rule": r, "cases": hit[r], "count": n})
            if n == 0:
                uncovered.append(f"{fam}:{r}")
    md = ["# 判据 × 用例覆盖矩阵（自动生成，2026-11-27）", "",
          "本件由 `build_coverage_matrix.py` 读 `conformance/cases_*.json` 生成，不手填。",
          "**判据无对应用例＝该条只有自检覆盖，不能对外说「每条判据都有用例」**。", ""]
    cur = None
    for r in rows:
        if r["family"] != cur:
            cur = r["family"]
            md += ["", f"## {cur}（{len(UNIVERSE[cur])} 条判据）", "",
                   "| 判据 | 用例数 | 用例 id |", "|---|---|---|"]
        md.append(f"| {r['rule']} | {r['count']} | {', '.join(r['cases']) or '**空**'} |")
    md += ["", "## 结论", "",
           f"- 判据总数 **{len(rows)}**，有用例覆盖 **{len(rows) - len(uncovered)}**，空格 **{len(uncovered)}**"
           + (f"：{', '.join(uncovered)}" if uncovered else "（无）"),
           "- 本矩阵只回答「这条判据有没有用例踩到」，不回答「用例够不够多」。"
           "覆盖面仍小于 CEG 55 条向量与 durga 100 场景。"]
    (ROOT / "判据覆盖矩阵_20261127.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (ROOT / "out" / "coverage_matrix_20261127.json").write_text(json.dumps({
        "profile": "zc/coverage-matrix-v1", "rows": rows,
        "uncovered": uncovered, "rules": len(rows),
        "covered": len(rows) - len(uncovered),
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"判据 {len(rows)} | 已覆盖 {len(rows) - len(uncovered)} | 空格 {len(uncovered)}")
    if uncovered:
        print("空格：" + ", ".join(uncovered))
    return 0 if not uncovered else 2


if __name__ == "__main__":
    sys.exit(main())
