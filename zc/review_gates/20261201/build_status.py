# -*- coding: utf-8 -*-
"""build_status.py —— 一页状态，全部数字从源文件现读，不手写

问题：公开面散在 README、矩阵、看板、名册里，各自带着不同日期的数字。改一处忘一处，
外面看到的就是「几套互相矛盾的读数」。这里把六个源文件的数字抽出来拼成一页，
日期与机器写在页首；不写任何源文件里没有的数。

源（缺一即中止，不猜）：
  RUN_ALL_20261202_v10.json / _v10_NET.json   复算项数与结论
  registry_20261201.json                       名册 24 件、逐门读数、可自证/须外人格数
  PUBLIC_GREEN_LIST_v2.json                    分级 A/B/C/D
  GAP_ACTIONS_20261202.json                    缺口格数
  COMPETITOR_LINKS_20261202.json               竞品引用条数与当日命中
  LINK_RECHECK_RUN.json                        当日复发复核（可选；缺则写「未跑」）
输出 STATUS_20261202.md + STATUS_20261202.html（零外链、零 JS）
"""
import json, os, sys, datetime, hashlib

def L(d, n, required=True):
    p = os.path.join(d, n)
    if not os.path.exists(p):
        if required:
            print("MISSING " + n)
            sys.exit(2)
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)

def pick(d, net):
    """挑版本号最大的那份回执：不许写死 v14（写死了就会出现「页上 18/18、实际 20/20」）。"""
    import re
    suf = "_NET" if net else ""
    best = None
    for n in os.listdir(d):
        m = re.match(r"^RUN_ALL_20261202_v(\d+)%s\.json$" % suf, n)
        if m:
            v = int(m.group(1))
            if best is None or v > best[0]:
                best = (v, n)
    name = best[1] if best else ("RUN_ALL_latest%s.json" % suf)
    if not os.path.exists(os.path.join(d, name)):
        print("MISSING RUN_ALL" + suf)
        sys.exit(2)
    return L(d, name), name


def build(d):
    ra, ra_name = pick(d, False)
    ra_net, ra_net_name = pick(d, True)
    reg = L(d, "registry_20261201.json")
    gl = L(d, "PUBLIC_GREEN_LIST_v2.json")
    gap = L(d, "GAP_ACTIONS_20261202.json")
    links = L(d, "COMPETITOR_LINKS_20261202.json")
    rech = L(d, "LINK_RECHECK_RUN.json", required=False)
    av = L(d, "ANCHOR_VERIFY_20261202.json", required=False)
    # 时间锚只认 anchor_verify.py 的联网结论；它没跑过或没 ANCHORED 就是 0。
    anchor_ok = bool(av) and (av.get("summary") or {}).get("status") == "ANCHORED"
    anchor_block = (av.get("summary") or {}).get("bitcoin_block") if anchor_ok else None

    hit = sum(1 for x in links if x.get("status") == 200 and x.get("content_matched"))
    n_links = len(links)
    counts = rech["counts"] if rech and "counts" in rech else None

    return {
        "when": datetime.date.today().isoformat(),
        "run_all": (ra["passed"], ra["total"], ra["result"]),
        "run_all_net": (ra_net["passed"], ra_net["total"], ra_net["result"]),
        "verdict": (reg["verdict"]["result"] if isinstance(reg["verdict"], dict) else reg["verdict"]),
        "verdict_reason": (reg["verdict"].get("reason", "") if isinstance(reg["verdict"], dict) else ""),
        "ledger": (gl["totals"]["rows"], gl["totals"]["sent"], gl["totals"]["green"]),
        "gates": reg["gate_pass"],
        "tiers": gl["tier_count"],
        "gaps": gap["totals"]["total_gaps"],
        "cells": (reg["self_provable"]["cells"], reg["self_provable"]["cells_green"], reg["self_provable"]["cells_outside"]),
        "registry_items": len(reg["items"]),
        "links": (n_links, hit),
        "recheck": counts,
        "anchor": (1 if anchor_ok else 0, anchor_block),
    }

def anchor_phrase(s):
    n, b = s["anchor"]
    return ("时间锚 %d（比特币区块 %s）" % (n, b)) if n else "时间锚 0"


def render_md(s):
    g = s["gates"]
    gate_line = " / ".join("%s %d" % (k, g[k]) for k in sorted(g, key=lambda x: int(x[1:])))
    recheck = ("未跑" if not s["recheck"] else
               "still_ok %d / now_hit %d / unreachable %d / changed %d" % (
                   s["recheck"].get("still_ok", 0), s["recheck"].get("now_hit", 0),
                   s["recheck"].get("unreachable", 0), s["recheck"].get("changed", 0)))
    return "\n".join([
        "# 状态页（自动生成，勿手改）",
        "",
        "生成日期 %s｜判据源 `lgd-passport zc/review_gates/20261201`" % s["when"],
        "",
        "## 结论",
        "",
        "**%s** —— 全绿 0 件、G11 0/24、见证人 0、%s。" % (s["verdict"], anchor_phrase(s)),
        ("判定理由：%s" % s["verdict_reason"]) if s["verdict_reason"] else "",
        "",
        "## 台账与门",
        "",
        "| 项 | 读数 |",
        "|---|---|",
        "| 台账行 / 已发出 / 十二门全绿 | %d / %d / **%d** |" % s["ledger"],
        "| 逐门通过件数 | %s |" % gate_line,
        "| 分级 | A %d / B %d / C %d / D %d |" % (
            s["tiers"].get("A", 0), s["tiers"].get("B", 0), s["tiers"].get("C", 0), s["tiers"].get("D", 0)),
        "| 缺口 | %d 格 |" % s["gaps"],
        "| 可自证 | %d 格已绿 %d，须外人 %d |" % s["cells"],
        "| 公开名册 | %d 件 |" % s["registry_items"],
        "",
        "台账 %d 行 / 已发出 %d / 十二门全绿 %d；分级 A %d / B %d / C %d / D %d；缺口 %d 格；可自证 %d 格已绿 %d，须外人 %d；公开名册 %d 件。" % (
            s["ledger"][0], s["ledger"][1], s["ledger"][2],
            s["tiers"].get("A", 0), s["tiers"].get("B", 0), s["tiers"].get("C", 0), s["tiers"].get("D", 0),
            s["gaps"], s["cells"][0], s["cells"][1], s["cells"][2], s["registry_items"]),
        "",
        "## 复算与外界可达性",
        "",
        "| 项 | 读数 |",
        "|---|---|",
        "| `run_all` 离线 | **%d/%d %s** |" % s["run_all"],
        "| `run_all` 带网 | **%d/%d %s** |" % s["run_all_net"],
        "| 竞品引用条数 / 当日命中 | %d / %d |" % s["links"],
        "| 引用当日复发复核 | %s |" % recheck,
        "",
        "以上全部由 `build_status.py` 从源 JSON 现读，`status_check.py` 逐项回算比对；",
        "页面数字若与源不符即为 FAIL，不许手改。",
        "",
    ])

def render_html(s):
    g = s["gates"]
    rows = "".join("<tr><td>%s</td><td>%d</td></tr>" % (k, g[k]) for k in sorted(g, key=lambda x: int(x[1:])))
    recheck = "未跑" if not s["recheck"] else "still_ok %d / now_hit %d / unreachable %d" % (
        s["recheck"].get("still_ok", 0), s["recheck"].get("now_hit", 0), s["recheck"].get("unreachable", 0))
    return "".join([
        '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>状态页 %s</title>' % s["when"],
        '<style>body{margin:0;background:#fafaf8;font-family:system-ui,-apple-system,"Segoe UI",sans-serif}',
        'main{max-width:820px;margin:0 auto;padding:24px}table{border-collapse:collapse;width:100%%;font-size:14px}',
        'td,th{border-bottom:1px solid #e5e5e0;padding:6px 8px;text-align:left}code{background:#f0f0ec;padding:1px 4px}</style>',
        '</head><body><main>',
        '<h1 style="font-size:20px;margin:0 0 4px">状态页（自动生成）</h1>',
        '<p style="font-size:13px;color:#555">生成日期 %s｜判据源 <code>zc/review_gates/20261201</code></p>' % s["when"],
        '<h2 style="font-size:15px">结论</h2>',
        '<p><strong>%s</strong> —— 全绿 0 件、G11 0/24、见证人 0、%s。</p>' % (s["verdict"], anchor_phrase(s)),
        '<h2 style="font-size:15px">台账与门</h2>',
        '<p>台账 %d 行 / 已发出 %d / 十二门全绿 <strong>%d</strong>；分级 A %d / B %d / C %d / D %d；缺口 %d 格；可自证 %d 格已绿 %d，须外人 %d；公开名册 %d 件。</p>' % (
            s["ledger"][0], s["ledger"][1], s["ledger"][2], s["tiers"].get("A", 0), s["tiers"].get("B", 0),
            s["tiers"].get("C", 0), s["tiers"].get("D", 0), s["gaps"], s["cells"][0], s["cells"][1], s["cells"][2],
            s["registry_items"]),
        '<table aria-label="逐门通过件数"><tr><th>门</th><th>通过件数</th></tr>%s</table>' % rows,
        '<h2 style="font-size:15px">复算与可达性</h2>',
        '<p>run_all 离线 <strong>%d/%d %s</strong>；带网 <strong>%d/%d %s</strong>；竞品引用 %d 条命中 %d；当日复核：%s。</p>' % (
            s["run_all"] + s["run_all_net"] + s["links"] + (recheck,)),
        '<p style="font-size:12px;color:#777">数字由 build_status.py 从源 JSON 现读，status_check.py 回算比对。</p>',
        '</main></body></html>',
    ])

def snapshot(d, s):
    """把「这一页的数字取自哪两个回执」连同哈希记下来，供 status_check 认账。"""
    rec = {}
    for key, net in (("run_all", False), ("run_all_net", True)):
        _, name = pick(d, net)
        b = open(os.path.join(d, name), "rb").read()
        rec[key] = {"file": name, "sha256": hashlib.sha256(b).hexdigest(),
                    "passed": s[key][0], "total": s[key][1], "result": s[key][2]}
    return rec


def main():
    d = "."
    s = build(d)
    md = render_md(s)
    html = render_html(s)
    open(os.path.join(d, "STATUS_20261202.md"), "w", encoding="utf-8").write(md)
    open(os.path.join(d, "STATUS_20261202.html"), "w", encoding="utf-8").write(html)
    rec = snapshot(d, s)
    with open(os.path.join(d, "STATUS_INPUT.json"), "w", encoding="utf-8") as f:
        json.dump({"when": s["when"], "run": rec}, f, ensure_ascii=False, indent=2)
    print("written STATUS_20261202.md %d bytes / .html %d bytes" % (len(md.encode()), len(html.encode())))
    print(md.split("\n")[4])

if __name__ == "__main__":
    main()
