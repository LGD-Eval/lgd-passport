# 发布前审查 · 十二门判器（2026-12-01 快照）

把「参加国际组织的基本要求」做成**可判不合格**的常驻门：九条原话各对应 G1–G12 中的门，
每门都有机器判据（缺一即红），门禁自己也有投毒样本。

## 怎么复跑（三条命令，都是只读）

```bash
# 1. 判器自测：每门投毒样本都必须判红
python standards_check_v5.py --selftest          # 期望：自测结论：58/58 通过

# 2. 原话 → 门映射
python standards_check_v5.py --map               # 期望：十条原话逐条有门

# 3. 跑一份台账（只读，--json 才落读数）
python standards_check_v5.py --ledger <台账.json> --json REQ12_READING.json
# 有 status=sent 且未过 12 门的件 → REFUSE，exit 3；全绿 → CLEAR，exit 0
```

## 文件

| 文件 | 是什么 |
|---|---|
| `standards_check_v5.py` | 十二门判器（本快照含 2026-12-01 的预扫健壮性修复与 3 条回归投毒样本） |
| `REQ12_READING_20261201.json` | 44 行台账的逐件逐门读数（sent 24 件，12 门全绿 0 件） |
| `看板_十二门_20261201.html` | 看板：0 外链、内联 SVG、每图 aria-label、断网可读；第七节画可达性（哪几门自己做不出绿） |
| `竞品对照_发布前审查门禁_20261201.md` | OpenID / W3C CCG / in-toto / Witness / APS / Sigstore / SPIFFE / OpenSSF / SLSA / SCITT / C2PA / ToIP / deps.dev / npm / Rekor / Trillian 对照，八轮共 61 条链接当场实测（57/61 命中，4 条 404／跳转页／token 未命中记 FAIL） |
| `COMPETITOR_LINKS_20261201.json` | 上述链接的逐条 GET 结果（状态码 + 内容命中 + 字节数），61 条记录 |
| `GAP_ACTIONS_20261202.json` | 缺口→动作：24 件逐门给出「补什么、落到哪个文件、自己还是外人」，共 189 格；由读数与 registry 只读生成，不代填、不代签 |
| `缺口清单_20261202.md` | 上一件的可读版：按门聚合（先补哪门最划算）+ 逐件缺口 + 动作口径 + 边界 |
| `MACHINE_CHECKS_20261202.md` | 外人可复算清单：7 条命令 + 7 条实测期望输出（含 1 条负向用例），以及"这些证明不了什么" |
| `witness.py` / `WITNESS_HOWTO_20261202.md` | Ed25519 见证人工具（keygen/sign/verify，自测 7/7，五条投毒）+ 外人三步说明 |
| `mlog_20261202d.jsonl` / `mlog_head_20261202d.json` | d 版 15 条，新头 size=15 root=2e7eb7cb…；包含证明+前缀根+RFC 一致性证明全部 OK，附 demo 见证签名（非外部背书） |
| `mlog_consistency_20261202c.json` / `mlog_20261202c.jsonl` | RFC 9162 §2.1.4 一致性证明（生成+校验，三处核对 fr/sr/sn）；c 版 12 条，8→12 只需 1 个节点；自测 17/17 |
| `mlog_latest.txt` / `OPERATOR_20261202.json` | 一行机器可读树头（含校验命令）+ 运营方自报（单一运营方、零见证人，空字段照实留空） |
| `CROSSENV2_20261202.json` | 云主机匿名 clone 复验：自测 13/13、新旧两头同时可验、前缀表逐字段一致（跨机复核，非外人实测） |
| `mlog_20261202b.jsonl` / `mlog_head_20261202b.json` / `mlog_prefix_heads_20261202b.json` | 日志 v2：只增不改追加到 10 条（旧 size=8 头保留），前缀根 size 1..10 全部公开可重算；自测 13/13，含"改写历史/抬早期根"两条投毒 |
| `mlog.py` / `mlog_20261202.jsonl` / `mlog_head_20261202.json` / `mlog_proofs_20261202.json` | 最小可验证透明日志（RFC 6962 风格 Merkle 树 + 包含证明，自测 10/10）：8 条已发布产物哈希、树头 `size=8 root=75b24324…`、逐条证明；外人可离线重算 |
| `ATTEST_20261202.json` | 隔日复验：12-01 与 12-02 两次读数逐门求和、逐件 n_green、全绿件数完全相同（sha256 不同只因时间戳字段），registry 复算 exit 0 |
| `CROSSENV_RUN_20261202.json` / `.md` | 跨机复核：Linux 云主机 + Python 3.12 + 匿名 clone 复跑，selftest 7/7、registry 复算 exit 0、sha256 与页头一致；明确标注「同操作者，不算外人实测」 |
| `registry_20261201.json` | 机器可读名册/分数 API（schema `lgd-registry/1`，version 1.0.0）：逐件 score/scale、十二门布尔、missing_self / missing_outside、判器与读数 sha256；带 changelog |
| `verify_registry.py` | registry 独立复算器（自测 7/7：1 正样本 + 6 投毒样本）：翻门不翻分、分数 +1、tier 抬档、gate_pass 虚报、totals 虚报、版本不同号，改一格即红 |
| `REGISTRY_CHANGELOG_20261201.md` | 版本变更表：判据或读数变则版本加一、追加一行、旧版本不覆盖 |
| `公开名册_20261201.html` | 可枚举名册页：24 件逐门点阵表 + 3 张内联 SVG（各带 aria-label）+ 0 外链 + 断网可读；A 0 / B 1 / C 2 / D 21 |
| `竞品对齐_第四轮_20261201.md` | 把「信」拆成 5 个可机判能力（公开可复算分数 / 公开名册 / 透明日志 / 准入策略 / 分级），逐格判「已对齐 / 部分 / 未对齐」，并列可推进动作 |
| `PUBLIC_GREEN_LIST.json` / `PUBLIC_GREEN_LIST_20261201.md` | 公开通过清单：谁 12 门全绿（本轮 0 件）、谁差哪门、补什么；带判器与读数的 sha256 |
| `PUBLIC_GREEN_LIST_v2.json` | 分级名册 v2：按过了几门分 A/B/C/D 四级公开（A=全绿 0 件、B=11/12 1 件、C=9–10/12 2 件、D=≤8/12 21 件），并列每件「自己能补」与「须外人」两栏；判据未改 |
| `external_receipt_check.py` | 外人回执验真器（自测 13/13）：身份、commit、命令、步骤、时效、产物哈希，缺一 FAIL |
| `OUTSIDER_RUNBOOK_20261201.md` | 外人实跑 runbook：怎么跑、怎么写回执、怎么自验、口径边界 |
| `universe_align.py` | G10 对齐诊断器（自测 10/10，四域同判）：逐件算 universe / S5·S6·S7·S9 分母 / 点名条数，只出建议不写台账 |
| `G10_ALIGN_20261201b.json` | 对齐器第二版对 24 件 sent 的读数（对齐 3 件、21 件有缺口） |
| `G10_PATCH_20261201.json` | 按授权给 12 行补 universe 与 scope 的逐件 diff、备份文件名、改后 sha256 |
| `expert_sign_check.py` | G11 专家签字验真器（自测 11/11）：六步齐 + 产物 sha256 对得上，产物一改即 FAIL |
| `G10_G11_补法_20261201.md` | 双低门的补法（第二版）：含「上一版 12 件只差两格是错的」的自我纠错与真因 |
| `G10_G11_补法_20261201_v1_作废.md` | 被推翻的第一版原文，留档不删（可对照看出错在哪） |
| `OUTSIDER_VIEW_20261201.md` | 匿名 raw 取回 7 件逐件哈希一致 + 干净目录复跑 58/58、11/11、6/6（同操作者干跑，非外人实测） |
| `gate_feasibility.py` | 可达性诊断器（自测 6/6）：逐件逐门判「自己做得绿 / 必须外人 / 不适用」，只出口径不写台账 |
| `FEASIBILITY_20261201.json` | 24 件 × 12 门的可达性读数：可自证 204 格，须无关系第三方 72 格（G5/G10/G11 × 24） |
| `门可达性_20261201.md` | 可达性结论：已绿 83/204（40.7%）、缺口 121 格、72 格在陌生人手里 |
| `发布前审查_九条要求本机实况_20261201.md` | 本机实况与本轮红队发现 |
| `PUSH6_RECEIPT_20261201.md` | 第六批推送回执：提交号、7 件 blob 与本地 sha256、API 读回与匿名 raw 复核、当日判器读数、没解决什么 |

## 想拿自己那件（脚本版）

```bash
curl -s -O https://raw.githubusercontent.com/zhaoxinghua09-cell/lgd-passport/main/zc/review_gates/20261201/registry_20261201.json
curl -s -O https://raw.githubusercontent.com/zhaoxinghua09-cell/lgd-passport/main/zc/review_gates/20261201/verify_registry.py
python verify_registry.py --registry registry_20261201.json     # 改一格即红；不全对就 exit 1
python -c "import json;d=json.load(open('registry_20261201.json',encoding='utf-8'));print([i['id'] for i in d['items'] if i['all_green']])"   # 本快照应为 []
```

分数是「过了几门 / 12」，不是质量分；全绿才进通过清单。registry 的每一分都可被 `verify_registry.py` 独立复算，不需要信本仓的任何叙述。

## 口径

- 只判「这一件能不能出」，不判「你尽力了」。
- 门禁自己也被攻：改判器必须同时加回归投毒样本，否则视为未完成。
- 对外不写「唯一/首创/无人做到/断崖式领先/全部通过」。

