# -*- coding: utf-8 -*-
"""_build_matrix_page.py —— 把 CAPABILITY_MATRIX_20261202.json 渲成单页 SVG（零外链、零 JS）

只读本地 JSON，只写一个 HTML。颜色只做区分，不代替数字：每根柱右侧都写判词原文。
"""
import json, os

COLOR = {"aligned": "#2f7d4f", "partial": "#b8862b", "gap": "#a8352b"}
UNIT = 3.0  # 满格宽度（px 单位折算）
W, ROW_H, TOP, LEFT = 900, 42, 96, 300
BAR_MAX = 520


def bar_len(v):
    return {"aligned": BAR_MAX, "partial": BAR_MAX * 2 / 3, "gap": BAR_MAX / 3}[v]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    d = json.loads(open(os.path.join(here, "CAPABILITY_MATRIX_20261202.json"), encoding="utf-8").read())
    rows = d["rows"]
    h = TOP + ROW_H * len(rows) + 120

    parts = []
    parts.append('<rect x="0" y="0" width="%d" height="%d" fill="#ffffff"/>' % (W, h))
    parts.append('<text x="40" y="44" font-size="22" font-weight="bold" fill="#1c1c1c">'
                 'Capability matrix vs. publicly verifiable practice (%d items)</text>' % len(rows))
    c = d["counts"]
    parts.append('<text x="40" y="70" font-size="13" fill="#555">aligned %d / partial %d / gap %d '
                 '— verdict %s (mandatory C5, C8, C9 all gap)</text>' %
                 (c["aligned"], c["partial"], c["gap"], d["verdict"]))

    for i, r in enumerate(rows):
        y = TOP + i * ROW_H
        v = r["verdict"]
        parts.append('<text x="40" y="%d" font-size="13" fill="#1c1c1c">%s</text>' % (y + 16, r["id"]))
        parts.append('<text x="90" y="%d" font-size="13" fill="#1c1c1c">%s</text>' % (y + 16, r["capability"][:26]))
        parts.append('<rect x="%d" y="%d" width="%d" height="18" fill="%s">'
                     '<title>%s: %s</title></rect>' % (LEFT, y, bar_len(v), COLOR[v], r["id"], v))
        parts.append('<text x="%d" y="%d" font-size="12" fill="#1c1c1c">%s</text>' %
                     (LEFT + BAR_MAX + 12, y + 14, v))

    # 轴说明
    ax = TOP + ROW_H * len(rows) + 30
    parts.append('<text x="40" y="%d" font-size="12" fill="#555">Bar length encodes verdict '
                 '(full = aligned, two-thirds = partial, one-third = gap); colour repeats it, '
                 'text states it. None of the bars is evidence.</text>' % ax)
    parts.append('<text x="40" y="%d" font-size="12" fill="#555">Data: CAPABILITY_MATRIX_20261202.json '
                 '(ptr %s). Acceptance unchanged: all-green 0, G11 0/24, witnesses 0, third-party anchors 0.'
                 % (ax + 22, "91e7f05579dc963f"[:16]))

    svg = ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" '
           'role="img" aria-label="Capability matrix, %d rows: %d aligned, %d partial, %d gap, overall REFUSE">'
           '%s</svg>') % (W, h, W, h, len(rows), c["aligned"], c["partial"], c["gap"], "".join(parts))

    html = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Capability matrix ({N} items) — lgd-passport review gates</title>
<style>body{margin:0;background:#fafaf8;font-family:system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:960px;margin:0 auto;padding:24px}</style></head>
<body><main>
<h1 style="font-size:20px;margin:0 0 4px">Capability matrix</h1>
<p style="font-size:13px;color:#555;margin:0 0 16px">What we can actually demonstrate, item by item,
against a competitor source that resolved today. Machine-readable source is cited in the page footer.</p>
%s
</main></body></html>
""" % svg
    html = html.replace("{N}", str(len(rows)))
    out = os.path.join(here, "能力矩阵_20261202.html")
    open(out, "w", encoding="utf-8").write(html)
    print("written", out, len(html.encode("utf-8")), "bytes")


if __name__ == "__main__":
    main()
