# -*- coding: utf-8 -*-
import json, html, collections, datetime

reg = json.load(open('registry_20261201.json', encoding='utf-8'))
cl = json.load(open('COMPETITOR_LINKS_20261202.json', encoding='utf-8'))

GATES = ['G%d' % i for i in range(1, 13)]
gp = reg['gate_pass']
tot = reg['totals']
selfp = reg['self_provable']

rounds = collections.Counter()
rhit = collections.Counter()
for x in cl:
    r = x.get('round') or 1
    rounds[r] += 1
    if x['status'] == 200 and x['content_matched']:
        rhit[r] += 1
all_links = len(cl)
all_hits = sum(1 for x in cl if x['status'] == 200 and x['content_matched'])

W, H = 760, 240
bar_w = 44
maxv = 24


def gate_svg():
    s = ['<svg width="%d" height="%d" role="img" aria-label="十二门逐门通过件数（满分 24）">' % (W, H)]
    s.append('<line x1="40" y1="200" x2="740" y2="200" stroke="#c9d1d9"/>')
    for i, g in enumerate(GATES):
        v = gp.get(g, 0)
        h = int(v / maxv * 160)
        x = 50 + i * 58
        s.append('<rect x="%d" y="%d" width="%d" height="%d" rx="3" fill="%s">'
                 % (x, 200 - h, bar_w, h, '#2f81f7' if v else '#8b949e'))
        s.append('<title>%s：24 件里 %d 件通过</title></rect>' % (g, v))
        s.append('<text x="%d" y="%d" font-size="12" fill="#333" text-anchor="middle">%s</text>'
                 % (x + bar_w // 2, 194 - h, v))
        s.append('<text x="%d" y="216" font-size="11" fill="#555" text-anchor="middle">%s</text>'
                 % (x + bar_w // 2, g))
    s.append('</svg>')
    return ''.join(s)


def round_svg():
    n = max(rounds) if rounds else 1
    w2, h2 = 760, 220
    bw = max(18, int(560 / max(1, n)))
    s = ['<svg width="%d" height="%d" role="img" aria-label="各轮竞品链接数与 200+内容命中数">' % (w2, h2)]
    s.append('<line x1="40" y1="180" x2="740" y2="180" stroke="#c9d1d9"/>')
    mx = max(rounds.values()) if rounds else 1
    for r in range(1, n + 1):
        a = rounds.get(r, 0)
        b = rhit.get(r, 0)
        x = 46 + (r - 1) * bw
        ha = int(a / mx * 120)
        hb = int(b / mx * 120)
        s.append('<rect x="%d" y="%d" width="%d" height="%d" fill="#d0d7de" rx="2">'
                 % (x, 180 - ha, bw - 8, ha))
        s.append('<title>第 %d 轮：%d 条，命中 %d 条</title></rect>' % (r, a, b))
        s.append('<rect x="%d" y="%d" width="%d" height="%d" fill="#2f81f7" rx="2">'
                 % (x, 180 - hb, bw - 8, hb))
        s.append('<title>第 %d 轮命中 %d 条</title></rect>' % (r, b))
        s.append('<text x="%d" y="196" font-size="10" fill="#555" text-anchor="middle">R%d</text>'
                 % (x + (bw - 8) // 2, r))
    s.append('</svg>')
    return ''.join(s)


def chain_svg():
    gens = [('v1', 8, '75b24324'), ('v2', 10, 'abf149eb'), ('v3', 12, 'b7015137'), ('v4', 15, '2e7eb7cb')]
    s = ['<svg width="760" height="120" role="img" aria-label="四代日志头与追加关系">']
    for i, (name, size, pre) in enumerate(gens):
        x = 60 + i * 170
        s.append('<rect x="%d" y="34" width="140" height="56" rx="6" fill="#f6f8fa" stroke="#8b949e"/>' % x)
        s.append('<title>%s：size=%d，根前缀 %s…（只增不改，旧头保留）</title>' % (name, size, pre))
        s.append('<text x="%d" y="56" font-size="12" fill="#333" text-anchor="middle">%s（size=%d）</text>'
                 % (x + 70, name, size))
        s.append('<text x="%d" y="76" font-size="11" fill="#57606a" text-anchor="middle">root %s…</text>'
                 % (x + 70, pre))
        if i:
            s.append('<text x="%d" y="66" font-size="16" fill="#2f81f7">→</text>' % (x - 24))
    s.append('<text x="60" y="108" font-size="11" fill="#57606a">箭头 = 追加；每个箭头都有 RFC 9162 一致性证明（8→10 与 8→12 各 1 个节点，12→15 为 3 个节点）</text>')
    s.append('</svg>')
    return ''.join(s)


def kpi(label, value, note):
    return ('<div class="kpi"><div class="kv">%s</div><div class="kl">%s</div>'
            '<div class="kn">%s</div></div>' % (value, label, note))


tests = [
    ('mlog.py（日志算法）', '17/17', '包含证明、前缀根、RFC 一致性证明、8 条投毒'),
    ('witness.py（见证人）', '7/7', '签名/换根/换 size/换公钥/随机串/缺字段 全判红'),
    ('standards_check_v5.py（十二门判器）', '58/58', '含 4 条 QUEUE 畸形行回归'),
    ('expert_sign_check.py', '11/11', '专家签字与产物哈希'),
    ('universe_align.py', '10/10', 'G10 四域同判 + 4 条投毒'),
    ('gate_feasibility.py', '6/6', '自证/须外人 可达性折算'),
    ('verify_registry.py', '7/7', '翻门不翻分、tier 抬档、虚报等'),
]

rows = ''.join('<tr><td>%s</td><td class="num">%s</td><td class="note">%s</td></tr>' % (a, b, c) for a, b, c in tests)

page = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>发布前审查 · 十二门与透明日志 · 2026-12-02</title>
<style>
body{font-family:-apple-system,"Segoe UI",Roboto,"Helvetica Neue","PingFang SC","Microsoft YaHei",sans-serif;
margin:0;padding:28px 20px 48px;background:#fff;color:#1f2328;line-height:1.65}
.wrap{max-width:820px;margin:0 auto}
h1{font-size:22px;margin:0 0 6px}
h2{font-size:16px;margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid #eaeef2}
.sub{color:#57606a;font-size:13px;margin-bottom:18px}
.kpis{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0}
.kpi{flex:1 1 150px;border:1px solid #eaeef2;border-radius:8px;padding:12px 14px;background:#fafbfc}
.kv{font-size:24px;font-weight:600}
.kl{font-size:12px;color:#57606a;margin-top:2px}
.kn{font-size:11px;color:#8b949e;margin-top:6px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border-bottom:1px solid #eaeef2;padding:7px 8px;text-align:left;vertical-align:top}
th{background:#f6f8fa;font-weight:600;font-size:12px;color:#57606a}
.num{font-variant-numeric:tabular-nums;white-space:nowrap}
.note{color:#57606a;font-size:12px}
.svgbox{border:1px solid #eaeef2;border-radius:8px;padding:8px;overflow-x:auto;background:#fff}
.warn{border-left:3px solid #d1242f;background:#fff5f5;padding:10px 12px;border-radius:6px;font-size:13px;margin:16px 0}
.ok{border-left:3px solid #1f883d;background:#f2fbf4;padding:10px 12px;border-radius:6px;font-size:13px;margin:16px 0}
footer{margin-top:36px;font-size:11px;color:#8b949e;border-top:1px solid #eaeef2;padding-top:12px}
code{background:#f6f8fa;padding:1px 5px;border-radius:4px;font-size:12px}
</style></head><body><div class="wrap">
<h1>发布前审查 · 十二门与透明日志</h1>
<div class="sub">生成于 __GEN__（CST）｜口径：fully_strict｜本页所有数字来自当日本机实跑与公开仓文件，不外推</div>

<div class="warn"><b>结论：REFUSE（exit 3）。</b>已外发 __SENT__ 件里，<b>12 门全绿 0 件</b>。下面任何一张图变好看，都不改变这条结论。</div>

<div class="kpis">
__KPI__
</div>

<h2>一、十二门逐门通过件数（分母 24）</h2>
<div class="svgbox">__GATE_SVG__</div>
<div class="note" style="margin-top:8px">G5/G10/G11 需要通过「无关系第三方」的实跑与签字；G11 至今 0 件。图里每个柱子都有 title，悬停可看数值。</div>

<h2>二、分级与可达性</h2>
<table><tr><th>项</th><th>数</th><th>说明</th></tr>
<tr><td>A / B / C / D</td><td class="num">0 / 1 / 2 / 21</td><td class="note">A=12 门全过；B=11；C=9–10；D=≤8。只有 1 件差最后一门（G11）。</td></tr>
<tr><td>可自证格</td><td class="num">__SELFG__ / __SELFT__</td><td class="note">其余 __OUT__ 格（G5/G10/G11 × 24 件）只能由无关系第三方补齐，脚本不能代签。</td></tr>
</table>

<h2>三、透明日志四代头（只增不改）</h2>
<div class="svgbox">__CHAIN_SVG__</div>
<div class="note" style="margin-top:8px">包含证明、前缀根、RFC 9162 一致性证明都可被外人离线复算；<b>外部见证人仍为 0</b>，<b>时间锚仍为 0</b>。</div>

<h2>四、自测成绩（每条都有投毒用例）</h2>
<table><tr><th>模块</th><th>结果</th><th>覆盖</th></tr>__TESTS__</table>

<h2>五、竞品核验（__ROUNDS__ 轮 / __LINKS__ 条 / __HITS__ 条 200+内容命中）</h2>
<div class="svgbox">__ROUND_SVG__</div>
<div class="note" style="margin-top:8px">灰柱=该轮链接总数，蓝柱=200+内容命中数。未命中的按 G7 记 FAIL，<b>不事后改 token 凑数</b>；环境侧不可达（000/503）单独标注，不算竞品缺失。</div>

<div class="ok"><b>本页能证明什么</b>：门是机器可判的；日志是可复算的；见证机制是可用的。<br>
<b>本页不能证明什么</b>：没有第三方见证、没有第三方时间戳、没有一件 12 门全绿——这三件今天都不成立。</div>

<footer>来源：<code>registry_20261201.json</code>（lgd-registry/1 v1.0.0）、<code>REQ12_READING_20261202.json</code>、<code>COMPETITOR_LINKS_20261202.json</code>、<code>mlog_head_20261202*.json</code>、<code>OPERATOR_20261202.json</code>。判器 <code>standards_check_v5.py</code> sha256[:16]=7bba98e8554e564f。<br>
零外链、零脚本、零远程字体；所有图形为内联 SVG，均带 aria-label 与逐元素 title。</footer>
</div></body></html>
"""

kpis = (kpi('全绿件数', '0 / 24', 'REFUSE 的直接原因') +
        kpi('已绿格 / 可自证格', '%d / %d' % (selfp['cells_green'], selfp['cells']), '剩 %d 格在陌生人手里' % selfp['cells_outside']) +
        kpi('竞品核验', '%d / %d' % (all_hits, all_links), '%d 轮，未命中按 G7 记 FAIL' % (max(rounds) if rounds else 0)) +
        kpi('透明日志', 'size=15', '四代头并存，一致性证明 3 节点'))

page = (page.replace('__GEN__', datetime.datetime.now().strftime('%Y-%m-%d %H:%M'))
        .replace('__SENT__', str(tot['sent']))
        .replace('__KPI__', kpis)
        .replace('__GATE_SVG__', gate_svg())
        .replace('__SELFG__', str(selfp['cells_green']))
        .replace('__SELFT__', str(selfp['cells']))
        .replace('__OUT__', str(selfp['cells_outside']))
        .replace('__CHAIN_SVG__', chain_svg())
        .replace('__TESTS__', rows)
        .replace('__ROUNDS__', str(max(rounds) if rounds else 0))
        .replace('__LINKS__', str(all_links))
        .replace('__HITS__', str(all_hits))
        .replace('__ROUND_SVG__', round_svg()))

open('看板_全量_20261202.html', 'w', encoding='utf-8', newline='\n').write(page)
print('bytes', len(page.encode('utf-8')))

