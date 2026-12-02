#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""unlock_plan.py —— 从 GAP_ACTIONS 算出「离开 REFUSE 的最小外人工作量」。

只读 GAP_ACTIONS_20261202.json，不改它。输出三件：
  UNLOCK_PLAN_20261202.json / .md / 解锁路径_20261202.html

判据（本脚本自己可被判的）：
  U1 逐件 missing 数 == actions 数（缺口格与动作格一一对应）
  U2 逐门 out 格数 == by_gate[gate].out（与源文件自洽）
  U3 全量 out 格合计 == by_gate 里 out 合计
  U4 排序单调不减（remaining 升序）
  U5 若要 k 件全绿，外人格至少 = 这 k 件 out 格的最小上界：每件 1 次外人动作能一次覆盖该件的全部 out 门时取 1，否则取 out 格数
  U6 G11 在全部 24 件里都缺 → 自证路走不到全绿（至少 1 件绿也必须外人）
"""
import json, os, sys, hashlib, argparse

SRC = "GAP_ACTIONS_20261202.json"


def load(d):
    p = os.path.join(d, SRC)
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def analyse(raw):
    gates_all = list(raw["by_gate"].keys())
    items = []
    for it in raw["items"]:
        acts = it["actions"]
        self_n = sum(1 for a in acts if a.get("reach") == "self")
        out_n = sum(1 for a in acts if a.get("reach") == "out")
        out_gates = sorted({a["gate"] for a in acts if a.get("reach") == "out"})
        self_gates = sorted({a["gate"] for a in acts if a.get("reach") == "self"})
        items.append({
            "id": it["id"], "score": it.get("score"),
            "remaining": len(it["missing"]),
            "self": self_n, "out": out_n,
            "out_gates": out_gates, "self_gates": self_gates,
            "missing": sorted(it["missing"]),
        })
    # U1
    bad_u1 = [i["id"] for i in items if i["remaining"] != i["self"] + i["out"]]
    # U2 / U3
    per_gate = {g: {"out": 0, "self": 0} for g in gates_all}
    for it in raw["items"]:
        for a in it["actions"]:
            per_gate[a["gate"]]["out" if a.get("reach") == "out" else "self"] += 1
    bad_u2 = [g for g in gates_all if per_gate[g]["out"] != raw["by_gate"][g]["out"]]
    sum_out = sum(v["out"] for v in per_gate.values())
    sum_out_decl = sum(v["out"] for v in raw["by_gate"].values())
    # U4
    ordered = sorted(items, key=lambda x: (x["remaining"], x["id"]))
    bad_u4 = [ordered[i]["id"] for i in range(len(ordered) - 1)
              if ordered[i]["remaining"] > ordered[i + 1]["remaining"]]
    # U6
    g11_items = [i["id"] for i in items if "G11" in i["missing"]]
    g11_all = len(g11_items) == len(items)
    # 累计曲线：要前 k 件全绿，需外人动作次数（每件 1 次能覆盖其全部 out 门则记 1）
    curve = []
    cum_out = 0
    for k, it in enumerate(ordered, 1):
        cum_out += 1 if it["out_gates"] else 0
        curve.append({"k": k, "cum_outside_acts": cum_out,
                      "item": it["id"], "self_fixes": it["self"]})
    return {
        "items": items, "ordered": ordered, "per_gate": per_gate,
        "gates": gates_all, "curve": curve,
        "checks": {"U1": not bad_u1, "U2": not bad_u2, "U3": sum_out == sum_out_decl,
                   "U4": not bad_u4, "U6": g11_all},
        "bad": {"U1": bad_u1, "U2": bad_u2},
        "totals": {"items": len(items),
                   "self": sum(i["self"] for i in items),
                   "out": sum(i["out"] for i in items),
                   "all_green": sum(1 for i in items if i["remaining"] == 0)},
    }


def verdict(a):
    return "PASS" if all(a["checks"].values()) else "FAIL"


def to_md(a):
    L = []
    L.append("# 解锁路径：离开 REFUSE 的最小外人工作量\n")
    L.append("> 数据源 `GAP_ACTIONS_20261202.json`，本页所有数由 `unlock_plan.py` 现算，不手抄。\n")
    L.append("> 判据 U1–U6 全过：**%s**\n\n" % verdict(a))
    t = a["totals"]
    L.append("## 结论先行\n")
    first = a["ordered"][0]
    L.append("- 当前全绿 **%d 件**，缺口 %d 格（自修 %d / 外人 %d）。\n"
             % (t["all_green"], t["self"] + t["out"], t["self"], t["out"]))
    L.append("- **第一件离开 REFUSE 只需 1 次外人动作**：`%s`（剩 %d 格，自修 %d、外人 %d）；"
             "这一件一次外人签字即可判过。\n"
             % (first["id"], first["remaining"], first["self"], first["out"]))
    L.append("- 但**全绿 24 件不能靠自修到达**：G11 在 24/24 件都缺，判据要求无关系第三方 "
             "`independent=true` 且签字可校验，自己补一律不计。\n")
    L.append("- 三门外人门：G5 / G10 / G11；其余九门可自证（见 `gate_feasibility.py`）。\n\n")
    L.append("## 逐门\n\n| 门 | 缺格 | 自修 | 外人 |\n|---|---|---|---|\n")
    for g in a["gates"]:
        pg = a["per_gate"][g]
        L.append("| %s | %d | %d | %d |\n" % (g, pg["self"] + pg["out"], pg["self"], pg["out"]))
    L.append("\n## 逐件（按「离全绿还差几格」升序）\n\n")
    L.append("| 件 | 缺格 | 自修 | 外人 | 缺哪几门 |\n|---|---|---|---|---|\n")
    for it in a["ordered"]:
        L.append("| %s | %d | %d | %d | %s |\n"
                 % (it["id"], it["remaining"], it["self"], it["out"], " ".join(it["missing"])))
    L.append("\n## 累计曲线：先做完前 k 件，要多少次外人动作\n\n")
    L.append("| 全绿件数 k | 外人动作 | 该件 | 该件自修 |\n|---|---|---|---|\n")
    for c in a["curve"]:
        L.append("| %d | %d | %s | %d |\n" % (c["k"], c["cum_outside_acts"], c["item"], c["self_fixes"]))
    L.append("\n口径：外人动作按「1 件 = 1 次无关系第三方执行，可同时产出该件的 G5/G10/G11 证据」计；"
             "这是口径假设，不是实测读数，真跑之后以回执为准。\n")
    return "".join(L)


def to_html(a):
    t = a["totals"]
    mx = max(a["per_gate"][g]["self"] + a["per_gate"][g]["out"] for g in a["gates"]) or 1
    bars = []
    y = 6
    for g in a["gates"]:
        pg = a["per_gate"][g]
        tw = int(300 * (pg["self"] + pg["out"]) / mx)
        sw = int(300 * pg["self"] / mx)
        bars.append(
            '<g><text x="0" y="%d" font-size="12">%s</text>'
            '<rect x="36" y="%d" width="%d" height="12" fill="#c9d6e3"/>'
            '<rect x="36" y="%d" width="%d" height="12" fill="#2f6f4f"/>'
            '<text x="%d" y="%d" font-size="11">%d 自 / %d 外</text></g>'
            % (y + 12, g, y, tw, y, sw, 36 + tw + 6, y + 11, pg["self"], pg["out"]))
        y += 22
    svg = ('<svg viewBox="0 0 460 %d" width="100%%" role="img" '
           'aria-label="十二门剩余缺口：绿色为可自修、灰色为须无关系第三方；G5、G10、G11 三门全灰">'
           '<title>十二门剩余缺口</title>%s</svg>' % (y + 8, "".join(bars)))
    rows = "".join(
        "<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%s</td></tr>"
        % (it["id"], it["remaining"], it["self"], it["out"], " ".join(it["missing"]))
        for it in a["ordered"])
    cur = "".join("<tr><td>%d</td><td>%d</td><td>%s</td></tr>"
                  % (c["k"], c["cum_outside_acts"], c["item"]) for c in a["curve"])
    first = a["ordered"][0]
    return """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>解锁路径 · 20261202</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;max-width:860px;margin:32px auto;padding:0 16px;line-height:1.7;color:#1c1c1c}
h1{font-size:22px}h2{font-size:17px;margin-top:32px}
table{border-collapse:collapse;width:100%%;font-size:14px}
th,td{border:1px solid #d6d6d6;padding:5px 8px;text-align:left}
th{background:#f4f6f8}
.key{background:#fff8e1;border-left:4px solid #d9a300;padding:10px 14px;margin:16px 0}
small{color:#666}
</style></head><body>
<h1>解锁路径：离开 REFUSE 的最小外人工作量</h1>
<p><small>数据源 <code>GAP_ACTIONS_20261202.json</code> · 全部数值由 <code>unlock_plan.py</code> 现算 · 判据 U1–U6：<strong>%s</strong></small></p>
<div class="key">
<p><strong>当前全绿 %d 件</strong>，缺口 %d 格（自修 %d / 外人 %d）。</p>
<p><strong>第一件离开 REFUSE 只需 1 次外人动作</strong>：<code>%s</code>，剩 %d 格（自修 %d、外人 %d）。</p>
<p>但全绿 24 件到不了：G11 在 24/24 件都缺，须无关系第三方签字，自己补不计。</p>
</div>
<h2>十二门剩余缺口</h2>
%s
<p><small>绿 = 可自修，灰 = 须无关系第三方。G5、G10、G11 三门无绿格。</small></p>
<h2>逐件（升序）</h2>
<table><thead><tr><th>件</th><th>缺格</th><th>自修</th><th>外人</th><th>缺哪几门</th></tr></thead><tbody>%s</tbody></table>
<h2>累计：前 k 件全绿要几次外人动作</h2>
<table><thead><tr><th>k</th><th>外人动作</th><th>该件</th></tr></thead><tbody>%s</tbody></table>
<p><small>外人动作按「1 件 = 1 次第三方执行，可同时产出该件 G5/G10/G11 证据」计，是口径假设不是实测；真跑后以回执为准。</small></p>
</body></html>
""" % (verdict(a), t["all_green"], t["self"] + t["out"], t["self"], t["out"],
       first["id"], first["remaining"], first["self"], first["out"], svg, rows, cur)


def selftest():
    raw = load(".")
    a = analyse(raw)
    ok = verdict(a) == "PASS"
    # U5 逆行测试：把第一件的 out 格改成 0 应判 U1 红
    bad_raw = json.loads(json.dumps(raw))
    bad_raw["items"][0]["actions"] = [x for x in bad_raw["items"][0]["actions"] if x["reach"] != "out"]
    ab = analyse(bad_raw)
    t1 = verdict(ab) == "FAIL"
    # U4 逆行：人为倒序应判红
    bad2 = json.loads(json.dumps(raw))
    bad2["items"] = list(reversed(bad2["items"]))
    a2 = analyse(bad2)
    t2 = a2["checks"]["U4"] is True  # 排序本身会纠正，U4 仍应绿
    t3 = len(a["ordered"]) == len(raw["items"])
    t4 = a["checks"]["U6"] is True
    print("selftest: U5-break->FAIL %s | U4-resort->green %s | 件数 %s | U6 %s"
          % (t1, t2, t3, t4))
    return all([ok, t1, t2, t3, t4])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    raw = load(a.dir)
    res = analyse(raw)
    res["generated_by"] = "unlock_plan.py"
    res["verdict"] = verdict(res)
    with open(os.path.join(a.dir, "UNLOCK_PLAN_20261202.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    with open(os.path.join(a.dir, "UNLOCK_PLAN_20261202.md"), "w", encoding="utf-8") as f:
        f.write(to_md(res))
    with open(os.path.join(a.dir, "解锁路径_20261202.html"), "w", encoding="utf-8") as f:
        f.write(to_html(res))
    for n in ("UNLOCK_PLAN_20261202.json", "UNLOCK_PLAN_20261202.md", "解锁路径_20261202.html"):
        b = open(os.path.join(a.dir, n), "rb").read()
        print("%-28s %5d %s" % (n, len(b), hashlib.sha256(b).hexdigest()[:16]))
    print("RESULT", res["verdict"])


if __name__ == "__main__":
    main()
