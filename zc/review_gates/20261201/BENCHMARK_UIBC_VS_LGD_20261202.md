# UIBC 与 lgd-passport 对标：谁更好、差在哪、怎么补

**English abstract.** UIBC (uibc-core 0.5.8) and lgd-passport (main `88c0731`) are not
racing on the same track. UIBC leads on evidence grading (L1–L4), two named external
nodes, a from-spec second implementation (70 checks), a 288/288 third-party corpus run,
and an RFC 9162 tree corpus cross-checked by pymerkle (49/49). lgd-passport leads on
time anchoring (Bitcoin block 978436 verified by its own seven-check verifier, plus a
DigiCert RFC 3161 token verified with a pinned root) and on gate granularity (12 gates ×
24 items = 288 cells with ownership on each cell). Both lack m-of-n cosigning. Neither
is "the best" alone; the honest claim is that they are complementary, and the bridge
already committed here is a shape-and-provenance contract — **zero counterparty runs so
far**.

日期 2026-12-02。对齐基线：uibc-core `0.5.8`（`main`，README/STATUS/EVIDENCE-INDEX 于今日读取）；lgd-passport `main 88c0731`（186 件）。

## 一、先回答"是不是最好"

不是，两边都不是，而且**不是同一件事上的最好**。

UIBC 是"给别人出的证据能不能被验"；lgd-passport 是"我们自己要说的话能不能放出去"。把它们排成一条强弱榜会立刻失真，因为同一个维度上往往只有一边有对应物。十六个维度逐行比对后：**UIBC 领先 8 行、lgd 领先 3 行、打平 1 行、两边都缺 1 行**（明细见 `COMPARE_UIBC_VS_LGD_20261202.json`）。

最硬的两个差：

- **外部节点 2 : 0。** UIBC 有两位具名外部跑者（Correctover，2026-11-19；EMILIA Protocol，2026-11-20），回传文件带 sha256，其中一位还首跑就复现了我们自己报的 S4/S5 分歧。lgd-passport 至今 0，全部"复核"都是同操作者换机器。
- **时间锚 1 : 1 但深度不同。** lgd 把 OTS 从 pending 推到了比特币区块 **978436**，并用自建 `anchor_verify.py` 七条（反序列化→根消息→区块头→dHash→merkle→端序）验完，另加 DigiCert RFC 3161 应答（genTime 2026-12-02T10:12:44Z，钉死根指纹 `552F7BDC…89988`，`Verification: OK`）。UIBC 的 RFC 3161 已是真 token，但 OTS 仍 pending、Rekor 只写了 entry 没验包含证明。

也就是说：**证据分级 UIBC 更强，证据锚定 lgd 更强**。这两件事恰好可以互相喂。

## 二、落后项清单（按"补了能立刻改口径"排序）

| # | 落后方 | 落后项 | 现状证据 | 补法 | 需外部 |
|---|---|---|---|---|---|
| 1 | lgd | 外部节点 0 | 台账 44 行无一条 L4 | 把 UIBC 的 `external_node_check.py` 形态改成 lgd 版（一条命令、stdlib only、回传 JSON 带 sha256） | 是 |
| 2 | UIBC | OTS 仍 pending；Rekor 包含证明未验 | INTEROP-MATRIX 自述 | 直接搬 lgd 的 `anchor_verify.py`（已验证可用，且不依赖 Bitcoin Core） | 否 |
| 3 | lgd | 无第二实现 | 判器与实现同源 | 照 UIBC 的 independent_verifier 做一份只读规格重建版，交叉比对 12 门 | 否 |
| 4 | UIBC | m-of-n 门限签名 absent | STATUS 六维第一行 | 照 NovaFabric 公开规范补 witness cosigning；两边都缺，谁先做谁先有 | 是 |
| 5 | lgd | 无外部语料 | 58 例全自造 | 用 UIBC 已跑通的 288/288 语料驱动 lgd 回执校验 | 否 |
| 6 | lgd | 回执无签名/无链/无 scope | receipt 只有布尔与哈希 | 已落地 `lgd-uibc-bridge/1`（见下节），签名与 scope 待接 | 否 |
| 7 | UIBC | 门禁粒度只到维度级 | 六维页无逐格 | 引 lgd 的 12×24 格形状 | 否 |
| 8 | lgd | 主张未逐句钉命令 | registry 有行无命令列 | 引 UIBC claims-register 的"一句话一条命令" | 否 |
| 9 | lgd | 采纳度未测 | 无 | 引 UIBC 四桶 adoption（全零，下载仅 context） | 是 |
| 10 | lgd | CI 发布闸 failure | `publish.yml` 每推必红 | 修 trusted publisher，或把"publish 未接"写进状态页 | 是 |

补完 1–6 项，lgd 才第一次有"外部节点 ≥1 + 第二实现 + 外部语料 + 签名回执"；补完 2、4、7，UIBC 才补上它自己列的六维缺口里最硬的两条。

## 三、已经落地的对接件（不是设计稿）

三件，全离线可校验，已进本仓：

1. **`INTEROP_CONTRACT_20261202.json`** —— 双向契约。L2U（lgd 门禁回执 → UIBC 校验器）逐字段写清来源文件；U2L（UIBC 一致性结果 → lgd 的 G10 materials 证据）写清什么算外部证据、什么只能记自跑。附禁止项：删边界句、改 verdict 不改 gates、把 pending 的日历承诺当锚。
2. **`interop_bridge.py`** —— `--build` 从 `registry_20261201.json`、日志头、`ANCHOR_VERIFY_20261202.json` 现读生成回执，一个字段都不手填；`--check` 九条（B2–B9）；`--selftest` 六条投毒。今日读数：**B2–B9 全 OK，STATUS SHAPE_OK；SELFTEST 6/6**（改 verdict、删边界句、未签名标已签、动一道门的结论、把锚写成未验证 —— 五类篡改全被拒）。
3. **`INTEROP_RECEIPT_20261202.json`** —— 实际产物：24 件、0 件全绿、`verdict=REFUSE`、`bitcoin_block=978436`、`previousReceiptHash` 全零（首条）、`verification_status=UNSIGNED`。**未签名就是未签名**，任何门都不得把它计为证据。

诚实边界写在文件里也写在这里：**`counterparty_runs = 0`**。UIBC 的 `verify_receipt` 至今没有跑过这份回执。所以这次交付证明的是"形状与来源自洽、篡改会被抓"，不是"对方能验"。后者只能等对端跑一次。

## 四、上下游与互补项：能接到哪一步

今日实测 14 条上游地址（`UPSTREAM_PROBE_20261202.json`），13 条 200，A2A 站 503（记为今日不可达，不当成不存在）。

| 上游/邻接 | 今日 | 与我们的关系 | 接到哪一步 |
|---|---|---|---|
| W3C VC 2.0 / DID Core | 200 / 200 | 身份层 | lgd 回执 subject 加 `did`；映射走 UIBC 现有中间层，不新造 |
| IETF SCITT 架构 / SCRAPI | 200 / 200 | 最接近的上游 | 沿用 UIBC 18 行 crosswalk（3 same / 8 partial / 6 absent），不另开一套 |
| in-toto / SLSA v1.0 | 200 / 200 | 软件供应链 | 回执可作 SLSA provenance 的 predicate；**只做形状映射，不声称合规** |
| Sigstore Rekor | 200 | 透明日志 | UIBC 已有 entry；包含证明待用 lgd 的取头+验根办法补 |
| Trillian / RFC 9162 | 200 / 200 | 哈希树 | UIBC 已有 63 条语料 + pymerkle 49/49；lgd 可借来复算自己的日志根 |
| SPIFFE | 200 | 工作负载身份 | 与 DID 同走身份中间层 |
| MCP / A2A | 200 / 503 | 工具与代理间协议 | MCP 可作证据产生侧；A2A 今日不可达，不下结论 |
| OpenTimestamps / RFC 3161 | 200 / 200 | 时间锚 | 两边都已接；lgd 是唯一把两边都验到"全过"的一方 |

## 五、还剩什么没做到

- 对端实跑 0：这份回执没有被 `uibc_core` 跑过，也没有任何第三方跑过 lgd 的 12 门。
- 签名缺位：回执 `UNSIGNED`，所以链与 scope 只是形状，不是证据。
- 两边共同的硬缺口：m-of-n 见证人。NovaFabric 有，我们都没有。
- 口径不动：台账仍 44 行，全绿仍 0，G11 仍 0/24。这次没有把任何一格从红改绿。

下一步最小动作（按性价比）：把 `anchor_verify.py` 回流 UIBC 解 OTS pending → 给 lgd 做第二实现判器 → 把外部包改成"一条命令 + 回传 JSON"。第一件今天就能做完，第二件两天，第三件取决于有没有人愿意跑。

## 六、补记：一次"外人能不能取到锚"的实测（当日新增）

对标里 D4 原本只写"lgd 锚得更深"。今天多做了一步：**假装外人去取 UIBC 的 OTS 原文**，结果走不通。

- `aka.doubaocdn.com` 跨机上传回链：三次 503，落地产物 2 字节空对象，不可用。
- `raw.githubusercontent.com/.../tools/out/release_status.json.ots` 与 `.../tests/fixtures/anchor/ots_head.ots`：两条不同路径都返回 HTTP 200，但**是同一个 207 字节字节流**（sha256 前 16 位 `9c22be2489a0fd5b`），且头 8 字节 `f0087497e71943f5` **不是 OTS 的 magic**（应为 `004f70656e54696d6573…`）。

结论只到能证的那一步：**UIBC 的外部锚目前在公开渠道不可复取**，我无法在本机复核它到底确认没有；lgd 侧相反——`.ots`、`.tsr`、根证书都是公开可逐字节回读的（今天六件线上大小与本地一致）。这不说明 UIBC 内部没做成，只说明"外人验"这一环它缺一块，而这块正是我们刚在 lgd 上补好的。

同一份实测也顺手记了两条不该下的结论：不判定 UIBC OTS 已确认/未确认；不判定那个 207 字节是什么。记录在 `UIBC_ANCHOR_PROBE_20261202.json`。
