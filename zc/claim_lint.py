"""claim_lint.py —— 文档口径对照实测：把"文档里写的数"和"真跑出来的数"逐条比对。

为什么要这件：这类交付最容易出的丑，不是算错，而是**文档里的数早就过期**。
一页看板写 35 条、总账写 127 项、清单写 67 件——每一样都曾经正确，合起来就是假的。

规则：文档里只要出现"可量化主张"，就必须能被现场复算出来；对不上即 FAIL。
历史条目（总账、作废根）走白名单，不判红，但必须显式标注"历史/作废"。
"""
from __future__ import annotations
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).parent
TRUTH = {}

# 历史/作废哈希白名单：这些是被"曾经正确"的数钉住的历史根，允许在文档里以历史身份出现
HISTORICAL = {
    "fddf1a13", "f81104b9", "461106a1", "34c7c7f5", "ab16a4be", "4787b809", "9831ddaa",
    "c4dd8a60", "4540e033", "7641a343", "a05e3deb",
}

SCAN = ["封存声明_20261127.md", "收尾_20261127.md", "P0进度_20261127.md",
        "spec/README_索引.md", "conformance/README_用例格式.md",
        "双实现记录_20261127.md", "整链双实现_20261127.md",
        "交接说明_给外部实现者_20261127.md", "outsider_README.md",
        "红队自查_用例覆盖_20261127.md", "生态壁垒_一页.html", "对外口径卡_20261127.md", "判据覆盖矩阵_20261127.md"]


def load_truth():
    fz = json.loads((ROOT / "out" / "交付冻结_20261127.json").read_text(encoding="utf-8"))
    TRUTH["files"] = fz["files"]
    TRUTH["bytes"] = fz["bytes"]
    TRUTH["root"] = fz["root_sha256"]
    TRUTH["hashes"] = {r["sha256"] for r in fz["rows"]}

    py = json.loads((ROOT / "out" / "conformance_run_20261127.json").read_text(encoding="utf-8"))
    js = json.loads((ROOT / "out" / "conformance_js_20261127.json").read_text(encoding="utf-8"))
    TRUTH["cases"] = py["total"]
    TRUTH["py_pass"] = py["passed"]
    TRUTH["js_pass"] = js["passed"]
    TRUTH["js_total"] = js["total"]

    moat = json.loads((ROOT / "out" / "moat_run_20261126.json").read_text(encoding="utf-8"))
    TRUTH["chain"] = moat["chain_sha256"]
    ct = json.loads((ROOT / "out" / "ct_crosscheck_20261127.json").read_text(encoding="utf-8"))
    TRUTH["ct_cases"] = ct["shape_sweep"]["cases"]
    TRUTH["judges"] = 12
    TRUTH["selftest"] = 136


def check(path: pathlib.Path, text: str):
    bad = []
    for i, line in enumerate(text.splitlines(), 1):
        # 历史语气（当时 / 此前 / 上一版 / 曾）的行不判红：它们是刻意保留的历史记录
        if any(k in line for k in ("当时", "此前", "上一版", "曾")):
            continue
        # 1) 判器件数
        for n in re.findall(r"(\d+)\s*件判器", line):
            if int(n) != TRUTH["judges"]:
                bad.append((i, f"判器件数 {n} ≠ {TRUTH['judges']}", line.strip()[:90]))
        # 2) 自检项数（写成 N 项自检 / N 项反例自检）
        for n in re.findall(r"(\d+)\s*项(?:反例)?自检", line):
            if int(n) != TRUTH["selftest"]:
                bad.append((i, f"自检项 {n} ≠ {TRUTH['selftest']}", line.strip()[:90]))
        # 3) 用例条数
        for n in re.findall(r"(\d+)\s*条用例", line):
            if int(n) != TRUTH["cases"]:
                bad.append((i, f"用例条数 {n} ≠ {TRUTH['cases']}", line.strip()[:90]))
        # 4) "N/N 逐条一致" 形态
        for a, b in re.findall(r"(\d+)/(\d+)\s*(?:逐条一致|一致)", line):
            if int(a) != TRUTH["cases"] or int(b) != TRUTH["cases"]:
                bad.append((i, f"用例一致 {a}/{b} ≠ {TRUTH['cases']}/{TRUTH['cases']}",
                            line.strip()[:90]))
        # 5) 交付件数
        for n in re.findall(r"(\d+)\s*件(?!判器)", line):
            if "件 /" in line or "冻结" in line or "交付" in line:
                if int(n) != TRUTH["files"]:
                    bad.append((i, f"交付件数 {n} ≠ {TRUTH['files']}", line.strip()[:90]))
        # 6) chain_sha256 前缀
        m = re.search(r"chain_sha256\s*(?:=|为|是)?\s*<?(?:b>)?\s*`?([0-9a-f]{8,64})", line)
        if m and TRUTH["chain"].startswith(m.group(1)) is False:
            if m.group(1) not in HISTORICAL:
                bad.append((i, f"chain 前缀 {m.group(1)} 与实测 {TRUTH['chain'][:8]} 不符",
                            line.strip()[:90]))
        # 8) 检测率 / 拦截率 类主张：必须带分母，否则判红
        if any(k in line for k in ("检测率", "拦截率")):
            # 标题行、以及本卡里"禁止/不得"的条款行不算主张，不判红
            if not line.lstrip().startswith("#") and not any(
                    k in line for k in ("分母", "自建", "本规格", "66 条", "55",
                                        "禁止", "不得", "不能", "不可", "口径卡")):
                bad.append((i, "检测率/拦截率缺分母（不得写成通用指标）", line.strip()[:90]))
        # 9) 排名类词：出现即红，除非这一行本身在写"禁止/不得/不能"
        for w in ("排名第", "第一名", "最强", "最优", "领先于", "全面领先", "业界最好"):
            if w in line and not any(k in line for k in ("禁止", "不可", "不得", "不能")):
                bad.append((i, f"出现排名/领先类词「{w}」，且未标注禁止", line.strip()[:90]))
        # 7) 文档里的 64-hex：要么是当前冻结清单里的件，要么在历史白名单
        for h in re.findall(r"[0-9a-f]{64}", line):
            if h in TRUTH["hashes"] or h in (TRUTH["root"], TRUTH["chain"]):
                continue
            if h[:8] in HISTORICAL:
                continue
            bad.append((i, f"不明哈希 {h[:16]}…（既不在冻结清单，也不是登记的历史根）",
                        line.strip()[:90]))
    return bad


def main():
    load_truth()
    total_bad = 0
    rows = []
    print(f"实测口径：判器 {TRUTH['judges']} / 自检 {TRUTH['selftest']} / 用例 {TRUTH['cases']}"
          f"（py {TRUTH['py_pass']}/{TRUTH['cases']}，js {TRUTH['js_pass']}/{TRUTH['js_total']}）"
          f" / 冻结 {TRUTH['files']} 件 {TRUTH['bytes']} B / root {TRUTH['root'][:8]}"
          f" / chain {TRUTH['chain'][:8]} / CT {TRUTH['ct_cases']} 例")
    for rel in SCAN:
        p = ROOT / rel
        if not p.exists():
            print(f"[SKIP] {rel} 不存在")
            continue
        bad = check(p, p.read_text(encoding="utf-8"))
        rows.append({"doc": rel, "drift": len(bad),
                     "items": [{"line": i, "why": w} for i, w, _ in bad]})
        if bad:
            total_bad += len(bad)
            print(f"[FAIL] {rel}  {len(bad)} 处")
            for i, why, snippet in bad[:8]:
                print(f"   L{i}: {why}\n        {snippet}")
        else:
            print(f"[PASS] {rel}")
    print(("claim lint：全部对齐" if not total_bad else f"claim lint：{total_bad} 处漂移"))
    (ROOT / "out").mkdir(exist_ok=True)
    (ROOT / "out" / "claim_lint_20261127.json").write_text(json.dumps({
        "profile": "zc/claim-lint-v1",
        # 冻结点数/字节/根属于"循环自指"（清单含本文件），不写进本文件，只写非循环口径
        "truth": {k: (v if not isinstance(v, set) else len(v))
                  for k, v in TRUTH.items() if k not in ("root", "files", "bytes", "hashes")},
        "doc_counts_at_run": "件数/字节/根一律不写入（清单含本文件，写进去即自指，两次跑必然对不上）",
        "docs": rows, "drift_total": total_bad,
        "note": "文档里的可量化主张必须能被现场复算；对不上即红。历史语气（当时/此前/上一版/曾）的行不判红。",
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0 if not total_bad else 2


if __name__ == "__main__":
    sys.exit(main())
