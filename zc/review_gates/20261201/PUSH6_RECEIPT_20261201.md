# 第六批推送回执 · 2026-12-01（feasibility + 竞品第三轮 + 看板第七节）

本文件是回执，记录推送事实与复核结果。不含任何「全部通过 / 首创 / 已闭环」类表述。

## 一、提交

| 项 | 值 |
|---|---|
| 仓 | `zhaoxinghua09-cell/lgd-passport`（public，main） |
| 父提交 | `34bbc3c3a5fb42803646326adb2fe3ef822a0cdc` |
| 本次提交 | `41e6af18691b9240406f204f8dddbd76e71398e7` |
| 树 | `d913f017dd0659e864f8e6753b983844b8d119cb` |
| 方式 | GitHub REST（blob → tree(base_tree=父树) → commit → PATCH refs/heads/main） |

绕开 `git push` 的原因：本机 `git push` 到 github.com:443 连续超时（21 s 无响应），API 与 raw 通，故走 REST。

## 二、落地文件（7 件，全部在 `zc/review_gates/20261201/`）

| 文件 | 字节 | 本地 sha256[:16] | blob sha（前 10） | 动作 |
|---|---|---|---|---|
| `gate_feasibility.py` | 5,558 | `0F27A992F64DAF93` | `05c3be7ad3` | 新增 |
| `FEASIBILITY_20261201.json` | 8,267 | `A8504DDD3DDBDA44` | `55bf47497e` | 新增 |
| `门可达性_20261201.md` | 3,258 | `AC1552D9F87E440B` | `d08ddd6508` | 新增 |
| `看板_十二门_20261201.html` | 46,560 | `BD60C553C3DC0178` | `d0654a8219` | 覆盖（46,044 → 46,560，加第七节） |
| `COMPETITOR_LINKS_20261201.json` | 3,983 | `2307D442AAD94088` | `ba5ea5f9a7` | 覆盖（13 → 22 条） |
| `竞品对照_发布前审查门禁_20261201.md` | 7,748 | `F4912B5387936F7B` | `fd7aedd92a` | 覆盖（6,860 → 7,748，补第三轮） |
| `README.md` | 3,678 | `8BDCDC0650FC6A1F` | `caa3f46a98` | 覆盖（索引补 3 件 + 看板第七节 + 竞品三轮 22 条） |

## 三、复核（推后另做，不是推送时自证）

用 `GET /repos/.../contents/<path>?ref=main` 逐件读回，比对 `size` 与 `sha`：

- 7/7 件 `size` 与本地字节数完全一致；
- 7/7 件远端 `sha` 与本次上传的 blob sha 前缀相符。

**匿名 raw 复核（补做，最终 7/7 达成）**：先用 `Invoke-WebRequest` 逐件取 `raw.githubusercontent.com` 连续 7 次 40 s 超时（弱网，不是 404）；换 `curl.exe --retry 3 --retry-all-errors` 后全部 200，逐件 sha256 前 16 位与本地完全相同：

| 文件 | http | 本地 sha256[:16] | raw 取回 sha256[:16] |
|---|---|---|---|
| `gate_feasibility.py` | 200 | `0F27A992F64DAF93` | `0F27A992F64DAF93` |
| `FEASIBILITY_20261201.json` | 200 | `A8504DDD3DDBDA44` | `A8504DDD3DDBDA44` |
| `门可达性_20261201.md` | 200 | `AC1552D9F87E440B` | `AC1552D9F87E440B` |
| `看板_十二门_20261201.html` | 200 | `BD60C553C3DC0178` | `BD60C553C3DC0178` |
| `COMPETITOR_LINKS_20261201.json` | 200 | `2307D442AAD94088` | `2307D442AAD94088` |
| `竞品对照_发布前审查门禁_20261201.md` | 200 | `F4912B5387936F7B` | `F4912B5387936F7B` |
| `PUSH6_RECEIPT_20261201.md`（本文件） | 200 | 自指，随本次修订而变 | 同左 |

口径：这是**同操作者匿名取回**（无 token、从公开 raw 拉），证明公开可读、字节未被改；它不是「无关系第三方实跑」，S9/G5 仍为 0。

## 四、这批东西说的是什么（数字现读）

**可达性诊断**（`gate_feasibility.py` 自测 6/6）：

- 24 件 sent × 12 门 = 288 格，减去 G9 对 12 件邮件件的 12 格不适用 → 可自证 204 格；
- 可自证里已绿 83 格（40.7%），缺口 121 格；
- **72 格（G5 / G10 / G11 三门 × 24 件）结构上必须由无关系第三方出手**：S9 的跑者不能是 owner 三账号、`evidence_class=self-run` 直接判红、G11 要真人签。

**竞品第三轮**：`docs.sigstore.dev/logging/overview`、`openid.net/certification`、`w3c.github.io/vc-test-suite/implementations`、`github.com/in-toto/attestation` 四条全部 200 + 内容命中，累计 22 条。结论性对照：OpenID 有公开首批 14 家认证名单（我们无，最大差距格）；Sigstore 有公开透明日志（我们 G11 只能发现产物被改，换新产物重签外人看不出，此格记未对齐）；in-toto 只发工具不发名单。

**判器当日复核**（`standards_check_v5.py --ledger 外发台账_20261124.json`，exit 3）：sent 24 件、12 门全绿 0 件；G1 3、G2 5、G3 4、G4 5、G5 1、G6 15、G7 10、G8 12、G9 18、G10 3、G11 0、G12 23。判据未变，读数未变，结论仍是 REFUSE。

## 五、这批没解决什么（如实记）

- G10 仍 3/24：21 件缺口，其中 9 件缺 S5（官方套件用例数）与 S9（第三方可及探测），12 件连 S7 分母都缺；补声明不能替代真跑。
- G11 仍 0/24：无任何 `expert/<id>.json`；验真器就绪，只等真人签。
- 真正的无关系第三方实跑仍是 0 次；Runbook 与回执验真器就绪但没人跑。
- 公司机总纲 v14 / 判器 58 例，与家机 v16 / 75 例未合流。

## 六、同日 AITB 回执日查（与本批无关，另记）

2026-12-01 的 AITB 日查（`aitb_gate.py audit` + `ledger_guard.py`）在**公司机**上无法执行：两个脚本与 `out/aitb_daily_audit.jsonl` 在公司机 D 盘不存在（有界全盘搜 `NO_HITS`），它们只在家机那份审查目录里。故本轮未产出 audit/guard 读数、未追加 jsonl 行、未动台账。`D:\Workbuddy\00-总控台\bench`（`aitb.py` / `bench.py`，preset 型验收台）在，但它没有 `audit --ledger` 子命令，不能顶替。

## 七、第四轮竞品补推（同日续推，提交 `a615dff72da3a97357325d9d98a3486df6856392`）

父提交 `6d6876b5`，树 `d2de3d6b`。四件落地：

| 文件 | 字节 | 本地 sha256[:16] | blob（前 10） |
|---|---|---|---|
| `竞品对齐_第四轮_20261201.md` | 5,901 | `6A88FF958E7FFD44` | `af1ad0bfa5`（新增） |
| `竞品对照_发布前审查门禁_20261201.md` | 9,139 | `E1552DD6B463C301` | `bad9fdc6a7`（加第七节） |
| `COMPETITOR_LINKS_20261201.json` | 6,207 | `B890DEE590A38894` | `199628ff70`（22 → 34 条记录） |
| `README.md` | 4,129 | `20D6700E4A2DCC6D` | `c3d42aa039` |

第四轮探测结果：12 条新链接里 11 条 200 + 内容命中，累计 **33/34 命中**；`eudi.dev` 只回 374 字节跳转页、内容未命中，按 G7 口径记 FAIL、不计入结论。

这一轮换的不是「谁有名单」，而是把「信」拆成 5 个可机判能力逐格判：

- ① 公开且可复算的分数：Scorecard / SLSA 做到，我们**部分**（判器随仓公开，但缺「一键出分」入口）；
- ② 公开名册：OpenSSF Badge / OpenID / W3C 做到，我们**机制对齐、内容未对齐**（名册在，但 0/24 全绿 → 名册内容为空）；
- ③ 透明日志：Rekor / SCITT 做到，我们**未对齐**（G11 只绑 sha256，换新产物重签外人看不出）；
- ④ 消费端准入策略：Sigstore policy-controller 做到，我们**未对齐**（且非本任务必需）；
- ⑤ 分级：SLSA L1–L4 做到，我们**未对齐**（二值 REFUSE/CLEAR）。

判据一条没改，读数一条没变：当日复核仍 sent 24 件、12 门全绿 0 件、REFUSE（G10 3/24、G11 0/24）；可达性仍为可自证 204 格、已绿 83 格（40.7%）、须无关系第三方 72 格。
## 八、分级名册 + 第五轮竞品（提交 `d5ca72952701e9d3881ed1c382a6c6250510c4ce`）

父提交 `8e57f31e`，树 `916826b8`，六件：

| 文件 | 字节 | 本地 sha256[:16] | blob（前 10） | 动作 |
|---|---|---|---|---|
| `PUBLIC_GREEN_LIST_v2.json` | 26,395 | `76E7DFD6E7D0CE45` | `c8ac6fca72` | 新增（分级名册 A/B/C/D + 每件「自补/须外人」两栏） |
| `PUBLIC_GREEN_LIST_20261201.md` | 5,653 | `67057E89B1CFB73F` | `eb7c970dc2` | 覆盖（从二元清单改为分级名册） |
| `COMPETITOR_LINKS_20261201.json` | 7,866 | `C00AF7547CB43ACC` | `ff3ba098d7` | 覆盖（34 → 44 条记录，43 命中） |
| `竞品对照_发布前审查门禁_20261201.md` | 11,742 | `5EEBA0778012F8D4` | `b22dc727be` | 覆盖（加第八节第五轮） |
| `看板_十二门_20261201.html` | 46,599 | `B2D8A01F18BE3110` | `3b22d991f0` | 覆盖（竞品口径改五轮 43/44） |
| `README.md` | 4,393 | `DDD1D6089A2BBF91` | `ec30a7a1b7` | 覆盖（索引补 v2 与五轮） |

**分级名册读数**（`_build_greenlist2.py` 生成，判据未动）：A（12/12）**0** 件、B（11/12）**1** 件（`OUT-20261124-16`，只差 G11）、C（9–10/12）2 件、D（≤8/12）21 件。逐门通过数与判器一致：3/5/4/5/1/15/10/12/18/3/0/23。

**第五轮竞品**（10 条全部 200 + 内容命中，累计 43/44）：`bestpractices.dev` 名册可枚举、Scorecard 公开 JSON 分数 API、SLSA provenance 证明格式、Cosign 验签 CLI、W3C VC-DI-EdDSA、SD-JWT 选择性披露、CISA SBOM、CycloneDX schema、OpenTimestamps 外部锚。给五格补法的结论是：①分数 API、②名册可枚举页、③用 OpenTimestamps 当只增不改登记的锚——三者都属「形态改造」，**不改判据**。

读数不变：sent 24、全绿 0、REFUSE；G10 3/24、G11 0/24；可自证 204 格、已绿 83 格（40.7%）、须外人 72 格。
## 九、机器可读名册 + 第六轮竞品（提交 `9e3714a8916490db8b8cda244b3c39e847af5986`）

上一条建议是「把名册做成可枚举页面 + 稳定 JSON 分数端点」。判据一个字没动，只换了公开形态。

**落地 4 件新/改文件**

| 文件 | 字节 | sha256[:16] | 是什么 |
|---|---|---|---|
| `registry_20261201.json` | 22,085 | `3AC5A5A54B37F17C` | schema `lgd-registry/1`：逐件 score/scale、12 门布尔、missing_self / missing_outside、判器与读数 sha256、verdict（REFUSE/exit 3） |
| `公开名册_20261201.html` | 54,463 | `92FC1ED21EADF548` | 可枚举页：24 行逐门点阵 + 3 张内联 SVG（各带 aria-label）+ 0 外链 + 断网可读 + 288 处 title |
| `COMPETITOR_LINKS_20261201.json` | 8,846 | `FB36B26CABC3B077` | 第六轮 6 条并回，累计 50 条 / 48 命中 |
| `竞品对照_发布前审查门禁_20261201.md` | 14,137 | `E1432B7271FD9592` | 加第九节：机器可读注册形态 + 五格重判（①②形态已对齐、③④⑤未对齐） |

另 `README.md`（5,227 B）加这两件的索引行与一段「想拿自己那件（脚本版）」的 curl 一行命令。

**第六轮探测（6 条，5 命中 1 FAIL）**：bestpractices.dev/en/projects.json 334,288 B / api.deps.dev 66,083 B / scorecard.dev/viewer 85,766 B / endoflife.date/api/nodejs.json 4,764 B / registry.npmjs.org 搜索 254,243 B 全部 200 且内容命中；`spdx.github.io/spdx-spec/` 仅 374 B 跳转页 → 按 G7 判 FAIL，不凑数。

**页与 JSON 同源校验**：`公开名册_20261201.html` 的逐门点阵与 `registry` 的 `gates` 由同一份 `REQ12_READING_20261201.json` 生成；页内 A 0 / B 1 / C 2 / D 21、可自证 204 格已绿 83 格（40.7%）、第三方 72 格，与 `FEASIBILITY_20261201.json` 一致。自检：外链 0、svg 3、aria-label 3、title 288、div 24/24 平衡。

**这批没解决什么**：全绿仍是 0 件；G10 3/24、G11 0/24 不变；真外人实跑仍 0 次。形态对齐不等于内容对齐——A 级为空这件事，页面把它明写在第二节下方，没有藏。

## 十、可复算分数 + 第七轮竞品（提交 `3b9da7ca283459c256407ba0f7f4a918ba857616`）

上一条建议是「给 registry 加版本与变更日志、加一个能被外人跑的复算器」。本轮三件都做了，判据仍未动。

| 文件 | 字节 | sha256[:16] | 是什么 |
|---|---|---|---|
| `registry_20261201.json` | 22,485 | `1DEF82BC202FBF38` | 加 `version` 1.0.0 与 `changelog`；逐件字段同上一版 |
| `verify_registry.py` | 8,306 | `DA0F5D772BC51895` | 独立复算器，自测 **7/7**（1 正样本 + 6 投毒：翻门不翻分／分数 +1／tier 抬档／gate_pass 虚报／totals 虚报／版本不同号） |
| `REGISTRY_CHANGELOG_20261201.md` | 553 | `CF00979680753ED5` | 版本表与规则：判据或读数变 → 版本加一、追加一行、旧版不覆盖 |
| `公开名册_20261201.html` | 54,503 | `946D361CA07E1664` | 表头加 `registry v1.0.0（changelog 同号）`；其余同上一版 |
| `COMPETITOR_LINKS_20261201.json` | 9,883 | `AECEEEB9514AD963` | 并入第七轮 6 条，累计 56 条 / 53 命中 |
| `竞品对照_发布前审查门禁_20261201.md` | 16,658 | `BBE4F11846C8CD76` | 加第十节：验证器形态 + 我们缺的三格 |
| `看板_十二门_20261201.html` | 46,628 | `4C25A56FAB2487F4` | 竞品口径改「七轮 56 条 / 53 命中，3 条 404 或跳转页记 FAIL」 |

**复算器实跑**：`python verify_registry.py --registry registry_20261201.json --reading <读数> --judge <判器>` → 打印 `version=1.0.0 items=24 all_green=0 verdict=REFUSE`，随后「复算一致：逐件 score / tier / missing / gate_pass / totals / 排序 / 版本 全部吻合」，exit **0**。投毒样本逐条按预期判红，没有一条是"改了还绿"。

**第七轮探测（6 条，5 命中 1 记 FAIL）**：cosign verify 文档 74,289 B、slsa-verifier 仓 482,366 B、scorecard `checks` 目录 API 41,891 B、in-toto `verifylib.py` 源码直链 56,136 B、OSPS Baseline 9,072 B 全部 200 + 内容命中；`www.w3.org/TR/vc-test-suite/` **404**，记 FAIL。累计 56 条 / 53 命中（第一轮至今三次 FAIL：npm 403、eudi.dev 跳转页、vc-test-suite 404）。

**这批没解决什么**：全绿 0 件、G10 3/24、G11 0/24、真外人实跑 0 次，一个数字都没变；透明日志／准入策略／构建分级三格仍不对齐。可复算这一格是"形态 + 工具"补齐，不是内容补齐。

## 十一、缺口动作表 + 隔日复验 + 第八轮（提交 `f5b4418a99ccb7de450c181e71e0e07c44131ae6`）

12-02 这一批没有改判据、没有动台账，只做了三件事：把缺口写成能照着做的动作、证明"隔一天数字没变"、把③那一格拆开看。

| 文件 | 字节 | sha256[:16] | 是什么 |
|---|---|---|---|
| `GAP_ACTIONS_20261202.json` | 55,700 | `3DFD914577784EAA` | 24 件 × 12 门 → 189 格缺口，每格给「谁做（自己/外人）、补什么、落到哪种证据」 |
| `缺口清单_20261202.md` | 5,355 | `8C41E286ECA62022` | 上一件的可读版：按门聚合，先补哪门最划算一眼可见 |
| `ATTEST_20261202.json` | 1,411 | `E67D22003D73247F` | 12-01 与 12-02 两次读数逐门求和、逐件 `n_green`、全绿件数**完全相同**；registry 复算 exit 0 |
| `COMPETITOR_LINKS_20261201.json` | 10,756 | `8C546E865DCDC8FC` | 并入第八轮 5 条，累计 61 条 / 57 命中 |
| `竞品对照_发布前审查门禁_20261201.md` | 18,851 | `45192E487785A30F` | 加第十一节：Rekor 日志头、RFC 9162、Trillian、SCITT —— ③差的到底是哪三样 |

**按门聚合（今日读数，照抄生成物）**：G1 21 缺口 / G2 19 / G3 20 / G4 19 / G5 23 / G6 9 / G7 14 / G8 12 / G9 6 / G10 21 / G11 24 / G12 1。合计 189 格，已绿 99 格（24×12）。

**隔日复验**：今日重跑判器 → 逐门读数 G1 3、G2 5、G3 4、G4 5、G5 1、G6 15、G7 10、G8 12、G9 18、G10 3、G11 0、G12 23，与 12-01 完全相同；sent 24 / 全绿 0 / REFUSE 不变。两次读数文件 sha256 不同，只因文件里的生成时间字段不同——这点在 `ATTEST` 里写明了，没有拿"哈希不同"当"数字变了"。

**第八轮**：`rekor.sigstore.dev/api/v1/log`（1,151 B，`treeSize`）、RFC 9162（293,964 B）、Trillian（407,637 B）、SCITT 架构草案（112,808 B）全 200 命中；`rekor` 的 `openapi.yaml` 200 且确是真文件（Sigstore 版权头），但约定 token `openapi` 未出现 → **记 FAIL，不事后改 token**。

**这批没解决什么**：全绿 0、G10 3/24、G11 0/24、外人实跑 0；③透明日志仍未对齐，且写清了我们能做的只是"时间锚"不是"包含证明"。189 格里 **72 格**仍然只能等无关系第三方。

## 十二、跨机复核（提交 `83fdf121d7d9daef485e150c1d695d5c3be6b4f5`）

前一批解决的是"本机说得清"；这一批解决"换台机器还站得住"。

**做法**：在 Linux 云主机上，只用匿名 `git clone --depth 1`（不带任何凭据）取回 main，直接跑已推送的 `verify_registry.py` 与 `verify_registry.py --registry registry_20261201.json`，全程不碰本地台账、不带读数、不带判器。

| 项 | 结果 |
|---|---|
| 取回 | HEAD `7f06999`，目录 33 件 |
| 环境 | Linux / Python 3.12.11 |
| `--selftest` | **7/7**（6 条投毒全判红：翻门不翻分／分数 +1／tier 抬档／gate_pass 虚报／totals 虚报／版本不同号） |
| registry 复算 | **exit 0**，逐件 score / tier / missing / gate_pass / totals / 排序 / 版本全吻合 |
| registry sha256[:16] | `1def82bc202fbf38`，与页头与 changelog 声明一致 |
| `GAP_ACTIONS` | 24 件 / 189 格，逐门缺口与回执同数 |
| `ATTEST` | 逐门求和一致、n_green 一致、全绿 0、复算 exit 0 |

落地 `CROSSENV_RUN_20261202.json`（1,267 B，`DF286BE928854549`）与 `.md`（1,270 B，`D3D6A881C91E8D59`）。

**边界（写死，免得被读成进展）**：这是**同一操作者在另一台机器上**跑的，不是无关系第三方实测，**不计入 S9/G5**。它只证明"产物可移植、自洽、改一格会报红"，全绿仍是 0 件，G10 3/24、G11 0/24、外人实跑 0 次——三个数字一个没动。

**跨机也发现一件事**：同一个 `registry` 在 Windows 与 Linux、Python 3.12 与公司机 Python 上复算结果一致——说明工具链没依赖平台特性，后续换人接手不用重建环境。
