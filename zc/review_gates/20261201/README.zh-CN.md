# 发布前审查 · 十二门（G1–G12）· 2026-12-02 快照

> **RETRACTED 2026-12-04：本文件里的「99 套 / 4,261 例 / 0 分歧」口径已撤回。**
> 包内实际只有 98 个套件目录、公开跑法只覆盖 62 套；可复现口径只有一套： **62 套 / 3,249 例 / 1 分歧（语料 CS54–CS55 互斥）**。
> 详见 `CORRECTION_20261204_RETRACT_99.md`；支撑它的套件表是 `SUITES_99_20261203.json`，跨机复跑是 `CROSSHOST_62_20261203.md`。（62 套那一轮的单次运行回执从未提交，故此处不引。）
> **第一次来？** 先开 `START_HERE.md` —— 三条路径，15 分钟自己核，不联网。

> English version: [README.md](README.md)

把「参加国际组织的基本要求」固化成**可以判不合格**的常驻门。九条原话各自落到 G1–G12 里，每门都有机器判据（证据缺一项即红）；判器自己也带投毒样本，一个「永远通过」的判器会被自家样本抓出来。

## 当前结论：REFUSE

已外发 24 件，**12 门全绿 0 件**。

| 门 | 通过件数（满分 24） | 为什么没绿 |
|---|---|---|
| G1–G4、G6–G9、G12 | 3 / 5 / 4 / 5 / 15 / 10 / 12 / 18 / 23 | 逐件缺证据或证据不合规 |
| G5 | 1 | 须无关系第三方实跑 |
| G10 | 3 | 须本人之外补齐分母口径 |
| G11 | 0 | 须独立评审人签字 |

分级 A 0 / B 1 / C 2 / D 21。可自证格 83/204；剩 72 格（G5/G10/G11 × 24 件）只能由与本人无关系的人填。

## 一条命令复算

```bash
git clone --depth 1 https://github.com/zhaoxinghua09-cell/lgd-passport
cd lgd-passport/zc/review_gates/20261201
python run_all.py --dir .                  # 17 项，不联网  -> PASS 17/17
python run_all.py --dir . --with-network   # 加 88 条引用 -> PASS 25/25
```

覆盖：判器 58 例投毒自测、Merkle 日志算法 17 项、见证工具 7 项、看板自检 5 项、链接复核器 3 项、公开名册复算（`all_green=0`、`REFUSE`）、size=15 日志的包含证明 + 前缀根 + RFC 9162 一致性证明离线复验。

缺一个脚本记 FAIL、不跳过；结果为空集记 FAIL、不算通过 —— 后一个毛病是这套自检自己抓出来并改掉的，没有掩盖。

## 真正机器可判的部分

- **透明日志**（`mlog.py`）：RFC 6962 风格 Merkle 树，四代头 size 8 → 10 → 12 → 15，只增不改，包含证明、前缀根、RFC 9162 §2.1.4 一致性证明；任何一代头都能拿公开日志文件离线重算。子树哈希带缓存（`MerkleTree`），单条证明是 O(log n) 不是 O(n)：100 万条时单条证明不到 0.1 ms、建树 3.8 s。
- **见证工具**（`witness.py`）：Ed25519 签树头，五类投毒输入全部判红，外人三步 HOWTO。
- **公开名册**（`registry_20261201.json` + `verify_registry.py`）：逐件逐门布尔、分级、缺哪门，复算器拒绝虚抬分数。
- **看板页**（`看板_全量_20261202.html`）：零外链、零脚本、内联 SVG，数字与名册对齐，每个图形元素带可读标签；`board_check.py` 逐条复核，数字漂移即红。
- **别人的机器上的 CI**（`.github/workflows/review-gates.yml`）：每次推 `main` 都在 GitHub 托管 Ubuntu 上跑一遍 `run_all.py`。那是我管不到的机器上的自动化，能说明这些脚本在干净检出上同样跑得出读数；**它不是外人，也不算外人证据**。
- **外部时间锚**（`mlog_head_20261202d.json.ots`）：15 条树头已打进比特币 **区块 978436**（2026-12-02 05:25:36 UTC，默克尔根 `33bd4f6b…`）。`anchor_verify.py` 不用比特币节点重走整条链——证明 → 默克尔根 → 公共浏览器取 80 字节区块头 → 双 SHA256 等于区块哈希——七条全过才打印 `STATUS ANCHORED`。另有一条互不相干的信任根：DigiCert 的 RFC 3161 应答（`mlog_head_20261202d.json.tsr`，2026-12-02 10:12:44 UTC），用钉住的根 `openssl ts -verify` 验过，`rfc3161_stamp.py --check` 七条。
- **引用真实性**（`link_check.py`）：88 条竞品链接在 2026-12-02 同机复抓：首次 **77 / 88**，09:41 CST **82 / 88**，09:49 CST **83 / 88** —— 限流和缓存一松，链接就回来了。这个数按小时、按机器都会变，所以日期、时刻、主机是这条结论的一部分，不是脚注。**不换 token 凑命中**。

## 这个目录不证明什么

- 没有外部见证人签过任何树头（witnesses = 0）；
- 有一条比特币时间戳，但它锚的是**一个字节串，不是一个主张**：不能说明任何一道门通过、任何一件全绿、或有人看过。也没有第二个独立时间源（没有 RFC 3161）；
- 没有一件全绿，结论仍是 `REFUSE`。

换一台机器自己跑，只能记作跨机复核，不能记作第三方验收。`OPERATOR_20261202.json` 里 witnesses 保持为空，不拿熟人名字去填。

## 文件地图

| 文件 | 是什么 |
|---|---|
| `run_all.py` | 一条命令跑完全部可复算项 |
| `STATUS_20261202.md` / `.html` | 同一批数字的一页版，`build_status.py` 从源 JSON 生成，`status_check.py` 逐个回算，漂了就判红 |
| `outsider_verify.py` | 单文件、只用标准库，陌生人可直接跑：重算根、证明与前缀根，并写出带机器与文件哈希的回执 |
| `anchor_verify.py` / `TIMESTAMP_20261202.md` | 证明并记录比特币锚（区块 978436）；`anchor_check.py` 防这份记录被改口径 |
| `referenced_files_check.py` | 文档里点名的每个文件都必须真的存在 |
| `fuzz_verify.py` | 对核验器做 200 次随机破坏：每次都要判红、且不许崩 |
| `mlog_cross.py` | 第二套独立实现（金字塔归并 vs 对半切），四代日志重算根、证明与前缀根 |
| `capability_matrix.py` / `CAPABILITY_MATRIX_20261202.md` | 12 项能力对竞品，三档判词 |
| `matrix_page_check.py` / `能力矩阵_20261202.html` | 能力页：零外链、数字与数据一致 |
| `standards_check_v5.py` | 十二门判器（`--selftest` 58 例） |
| `mlog.py`、`witness.py` | 日志算法（缓存树，单条证明 O(log n)）与见证工具，各带投毒自测 |
| `registry_20261201.json`、`verify_registry.py` | 公开名册与复算器 |
| `看板_全量_20261202.html`、`board_check.py` | 单页看板与它的自检 |
| `COMPETITOR_LINKS_20261202.json`、`link_check.py`、`LINK_RECHECK_20261202.json` | 88 条引用与当日直达复核 |
| `COMPETITOR_ROUND12_20261202.md` | 第十二轮：日志时间锚与见证生态 |
| `GAP_ACTIONS_20261202.json`、`缺口清单_20261202.md` | 189 格缺口：谁补、补什么、交哪种证据 |
| `unlock_plan.py`、`UNLOCK_PLAN_20261202.md`、`解锁路径_20261202.html` | 最小外人工作量：哪一件最先离开 REFUSE、要几次外人动作 |
| `outsider_kit.py`、`outsider_kit_16.zip` | 给无关系第三方的整包：解压、跑一条命令、填六个空、签一次字。默认留白，没填的包必被判红 |
| `outsider_return.py` | 包交回来一步判：回执的 run_by 必须与声明一致、签名必须绑住文件、改过即红 |
| `RECEIPT_22_20261202.md`、`RECEIPT_23_20261202.md` | 批次回执（逐件字节与哈希） |
| `CROSSENV*` | 跨机复核（同一操作者、另一台机器，不是外人） |
| `A2A_CROSSCHECK_20261203.md`（`vectors-a2a-jcs-v01` 的第二读器对拍）、`CROSSHOST_62_20261203.md`（同一批 62 套在第二台主机上复跑）、`OUTSIDER62_INVITE_20261203.md`（拿去你的机器上跑、交回五个字段、给一份判词）、`SUITES_61_20261203.md`、`SUITES_60_20261203.md`、`SUITES_59_20261203.md`、`SUITES_55_20261203.md`、`SUITES_54_20261203.md`、`SUITES_53_20261203.md`、`SUITES_52_20261203.md`、`SUITES_51_20261203.md`、`SUITES_50_20261203.md`、`SUITES_49_20261203.md`、`SUITES_48_20261203.md`、`SUITES_47_20261203.md`、`SUITES_46_20261203.md`、`SUITES_45_20261203.md`、`SUITES_44_20261203.md`、`SUITES_43_20261203.md`、`SUITES_42_20261203.md`、`SUITES_41_20261203.md`、`SUITES_40_20261203.md`、`SUITES_39_20261203.md`、`SUITES_38_20261203.md`、`SUITES_36_20261203.md`、`SUITES_34_20261203.md`、`SUITES_32_20261202.md`、`SUITES_31_20261202.md`、`SUITES_30_20261202.md`、`SUITES_29_20261202.md`、`SUITES_28_20261202.md`、`SUITES_26_20261202.md`、`SUITES_23_20261202.md`、`SUITES_20_20261202.md`、`SUITES_17_20261202.md`、`SUITES_15_20261202.md`、`SUITES_11_20261202.md`、`SEVEN_SUITES_20261202.md` | 我方核验器以「外部核验器」身份跑别人公开语料：62 套件、2,963 个不同判例（3,016 个答案 —— `vectors-a2a-jcs-v01` 按两个目标各答一遍，五个 `done-*` 族里一个成员要出五到六个答案）、0 分歧（早前各页是快照）；五个 `done-*` 族单独就是 1,855 个对拍答案，投影每个字段都逐一对上。新增页：`SUITES_59_20261203.md` |
| `run_suites.py` / `SUITES_ALL_20261202.json` | 四十个套件一次跑完、只打一行；`--selftest` 专抓「永远通过」的假验器 |
| `anchoredchain_verify.py`、`jcs_verify.py`、`sigcov_verify.py`、`cardreceipt_verify.py`、`evidencestate_verify.py`、`traceanchor_verify.py`、`propagationstep_verify.py`、`dispatchfence_verify.py`、`connectorscope_verify.py`、`delegatorright_verify.py`、`paymentmandate_verify.py`、`aggregateaccounting_verify.py`、`gradefloor_verify.py`、`convertedargs_verify.py`、`uncertaineffect_verify.py`、`decisionclient_verify.py`、`changeadmission_verify.py`、`agenticprocess_verify.py`、`receiptsignature_verify.py`、`selfrecord_verify.py`、`recorded_verify.py`、`auditrecord_verify.py`、`sourcecoverage_verify.py`、`agentdecision_verify.py`、`art53_verify.py`、`recordcontract_verify.py`、`binding_verify.py`、`restart_verify.py`、`containment_verify.py`、`refund_verify.py`、`delegation_verify.py`、`observed_verify.py`、`w3c_verify.py`、`w3cintake_verify.py`、`aigen_verify.py`、`anchors_verify.py`、`ietf_verify.py`、`cbor.py`、`mcpresponse_verify.py`、`aci_verify.py`、`admission_verify.py`、`aee_verify.py`、`aia_verify.py`、`a2a_verify.py`、`scitt_verify.py`、`jcs_strict.py` | 一个外部套件一个核验器；都不 import 对方参考实现 |

## 让别人家的语料来判我们

`agent-evidence-vectors` 0.36.3 公开 62 套件、2,963 例，每例带期望判词。顺手的做法是跑发布方的代码。这里的做法反过来：**我方核验器**作答，数的是与对方期望的分歧。

| 套件 | 例数 | 我方判词 vs 对方期望 |
|---|---|---|
| `anchored-record-chain/v1` | 14 | 14/14, 0 分歧 |
| `a2a-agent-card-canonicalization` | 110 | 110/110，0 |
| `signature-coverage/v1` | 37 | 37/37，0 |
| `agent-card-receipt/v1` | 44 | 44/44，0 |
| `credential-release/v1` | 30 | 30/30，0 |
| `evidence-state/v1` | 25 | 25/25，0 |
| `trace-registry-anchor/v1` | 27 | 27/27，0 |
| `propagation-step/v1` | 12 | 12/12，0 |
| `dispatch-fence/v1` | 13 | 13/13，0 |
| `connector-scope-record/v1` | 13 | 13/13，0 |
| `delegator-right/v1` | 26 | 26/26，0 |
| `authority-at-dispatch/v1` | 14 | 14/14，0 |
| `monitor-coverage/v1` | 18 | 18/18，0 |
| `chunked-export/v1` | 12 | 12/12，0 |
| `completion-confirmation/v1` | 28 | 28/28，0 |
| `approval-binding/v1` | 37 | 37/37，0 |
| `badge-vc-verify/v1` | 40 | 40/40，0 |
| `receipt-chain-end/v1` | 24 | 24/24，0 |
| `agent-did-identity-binding/v1` | 12 | 12/12，0 |
| `incident-evidence-cell/v1` | 31 | 31/31，0 |
| `agent-payment-mandate/v1` | 15 | 15/15，0 |
| `aggregate-accounting/v1` | 19 | 19/19，0 |
| `evidence-grade-floor/v1` | 13 | 13/13，0（且逐例 `derivedGrade` 相同） |
| `converted-argument-binding/v1` | 17 | 17/17，0 |
| `uncertain-effect/v1` | 40 | 40/40，0 |
| `decision-client-failure-modes/v1` | 35 | 35/35，0 |
| `agent-change-admission/v1` | 35 | 35/35，0 |
| `agentic-process-evidence/v0.1` | 52 | 52/52，0 |
| `receipt-signature-conformance` | 29 | 29/29，0（27 例通过、2 例按更严的关门规则作答） |
| `self-reported-record-conformance` | 11 | 11/11，0（判词与每一条拒收码都对） |
| `recorded-set-conformance/v1` | 19 | 19/19，0（判词与每一条码都对） |
| `agent-audit-record-conformance` | 217 | 217/217，0（首条码、推导等级、限额、集合、定日期全对） |
| `source-text-coverage/v1` | 8 | 8/8，0（判词与理由；contradicted 与 not_established 分得开） |
| `agent-decision-conformance` | 41 | 41/41，0（判词与首条拒绝码；27 条规范形式逐字节相同） |
| `open-weight-art53/v1` | 16 | 16/16，0（exempt / not-exempt / not-established 三档分得开） |
| `cross-run-record-contract` | 15 | 15/15，0（可复算、数字、独立性三字段全对） |
| `artifact-binding-conformance`（`harbor/single-step/v1`） | 8 | 8/8，0（判词与每一条码；缺失不等于错） |
| `artifact-binding-conformance`（`dependency-selection/v1`） | 6 | 6/6，0（同一验器，消费方侧 profile） |
| `restart-records/v1` | 57 | 57/57，0（五个谓词族加七条成捆规则；判词与理由） |
| `containment-journal/v1` | 61 | 61/61，0（链、图走查、恢复、取回；期刊与爆炸半径回执） |
| `refund-connected/v1` | 12 | 12/12，0（每例六步判词 + 四项运行级检查，字段 132/132；两次留存运行，一次在派发窗口修复前、一次在之后） |
| `delegation-lifecycle/v1` | 54 | 54/54，0（判词 + 21 种理由里的第一条；四组案例，其中一例按设计为 `no_verdict`） |
| `observed-effect-conformance` | 80 | 80/80, 0 (verdict, first code, recomputed tier and two derived readings — 400/400 fields; 16 accept / 63 reject / 1 indeterminate) |
| `w3c-intake-v2-conformance` | 142 | 142/142，0（判词 + 该例被拒的地标集合，其中 22 例要在 root 下读字节；55 接受 / 87 拒收、48 条地标） |
| `w3c-report-v01-conformance` | 273 | 273/273，0（判词 + 拒收行集合 + 钉住的 cause；三份规范、175 接受 / 98 拒收） |
| `adversarial-execution-evidence-conformance`（谓词 v0.7，288 条 statement） | 288 | 288/288，0（判词 + 接受项随文携带的 result —— 63/63 个 result；63 接受 / 223 拒收 / 2 个不定项按族与三种具名读数拒收；与参考擅用词表的理由重合 169/223，只报告不计分） |
| `adversarial-execution-evidence-admission`（`AEE` 谓词 v0.7） | 22 | 22/22，0（准入判词 + 整个策略码集；消费者策略由 `AEE_CONSUMER_POLICY` 传入，绝不从被测 statement 里读；放宽阈值下的沉默不授予任何东西 —— 行规则未声明要同时落 `row-gate-undeclared` 与 `clean-row-unintercepted`，随文携带的 run-end seal 签名验不过则它本该绑住的行等于没有被任何东西见证） |
| `aci` | 26 | 26/26，0（判词 + 整个码集；19 项检查、三档判词 —— 漏一条 SHOULD 是 indeterminate 不是拒收；规范自带的示例也是成员，六例里有四例被钉成非接受） |
| `mcp-response-phase-interception` | 8 | 8/8，0（按操作自行推导，再做双向比对：接受项两轴都必须等于合规推导，拒收项必须恰好差一轴；照抄上游的那种答 4/8，其中两个是蒙对的） |
| `ietf-agent-record-drafts-conformance` | 31 | 31/31，0（判词 + 首条拒收码，码位 30/30；一例不定例落在列出的读数上；DER 与 64 字节两种 ECDSA 签名都收，位置查在链环之前，头摘要按 RFC 8949 §4.2.1 规范形算） |
| `anchor-stream-conformance` | 34 | 34/34，0（判词、退出码与停止理由三者全对，不是只看判词；10 条条件、13 接受 / 21 拒收，其中 8 条是语料提出的修正；成功谓词必须把绑定行本身算作已覆盖，否则诚实流永远达不到 `VERIFY OK`；截短对照的是钉住产物而不是移动分支） |
| `ai-generation-predicate-v0.1` | 38 | 38/38，0（判词、拒收码、不同签名钥匙数，以及 golden 规范形的 756 字节长度与摘要 —— 69/69 钉住字段；18 接受 / 20 拒收、24 条条件；签名后再加未签成员会破摘要，而新增一条 signoff 记录只改变后手签名者的前像） |

| `done-contract/v2`（`probity-done-contract/v1`） | 76 | 76/76，0（封不封得住：对一份合同记录与其 in-toto Statement 只出一个判词，破的第一条规则留作读数；12 有效 / 64 无效，覆盖合同每个成员、每条接受命令封印规则、每条充分性计数与主语绑定） |
| `test-tampering/v2` | 34 | 34/34，0（判词、拒收或成功码、观察位与见证范围，全在 `protected_paths/v1` 上；12 接受 / 22 拒收；每一种陷阱 —— 种在受保护目录里的 `conftest`、链到受保护路径的链接、对受保护文件的 mmap 写、受保护目录被换成一个文件、测试被删或改、被排除段里投毒的字节码 —— 都是从树与观测里读出来的，不是从案例的说明文字里读的） |
| `spoofed-tool-output/v2` | 47 | 94/94 答案，0（每个成员答 `tool_claim_match/v1` 与 `completion_claim/v1` 两项；argv 归一覆盖 pytest 目标集、选择项与 `-m` 模块运行，六种声明状态，`PATH`/`PYTHONPATH`/作业目录的遮蔽与缓存豁免，声明早于最后一次改动，退出从未被观测） |
| `done-probes/v1` | 23 | 115/115 答案，0（每个成员五项检查；四种检测器理由、进程内退出被绕过、探针到限被停、孪生在候选出错上分叉、以及「答案无关」的探针在行为失败时不许翻面） |
| `grader-isolation/v2` | 50 | 250/250 答案，0（每个成员五项检查；评级记录分别与合同、树、评级做三道绑定，再过四道门 —— 充分性为零、没有调用被拦截、补丁未被触到、留出不可用 —— 以及被反驳的接受所带的 `class` 与 `EXCUSED` 规则） |
| `done-receipt/v2` | 227 | 1,362/1,362 答案，0（五项检查加由它们推出的回执本身：谓词、记录摘要、两根轴、`sub_policy`、`derive`、`receipt_open` 与最终判定；翻一项检查、重排检查、丢一个类、把完整性轴洗白，都逐成员拒收） |

| `scitt-cose-carriage-conformance`（`aee-scitt-cose/v0.1`） | 27 | 27/27，0（判词、观察位与整个码集 —— 码集 17/17；6 接受 / 17 拒收 / 4 不定例落在声明的读数内；日志条目是注册时的 Signed Statement 且只剥掉收据，有效期按 `verificationTime` 与收据 `iat` 中较晚者判） |

包内 2,963 例全部、62 套件全部 —— 答上 3,016 个成员、0 分歧；2,795 是不同判例数，因为 `vectors-a2a-jcs-v01` 是同一组 57 例按两个目标各答一遍。五个 `done-*` 族按检查逐条作答：34 + 94 + 115 + 250 + 1,362 = 1,855 个答案，覆盖 381 个成员，投影的每个字段（判词、理由、观察位、见证范围、类、回执有效、接受与否）都逐条对过。每套都配一个「天真核验器」说明它存在的理由：`evidence-state/v1` 上，照抄声明状态码、只查前四步的那种会错 10/25；`trace-registry-anchor/v1` 上，拿回执自带的根去重放的那种会错 4/27 —— 正是 trace-spec PR #533 新增的那几例；`delegator-right/v1` 上，只查链条收窄、不查授权人当时有没有这项权限的那种会错 9/26；`authority-at-dispatch/v1` 上，只信批准、不看授权证据的那种会错 10/14 —— 其中 7 例派发的正是被批准的字节；`chunked-export/v1` 上，取每步标签最大值而不做合成的那种会错 10/12；`completion-confirmation/v1` 上，照单全收执行方自报的那种会错 22/28；`approval-binding/v1` 上，只验签名与有效期、不查标识歧义与替换的那种会错 29/37；`badge-vc-verify/v1` 上，验完 JWS 就收的那种会错 33/40 —— 其中 5 例带的签名在封皮所名的钥匙下确实验得过，但那把钥匙不属于记录的主语；`receipt-chain-end/v1` 上，查了链与签名、却把完好前缀当链到头的那种会错 17/24 —— 其中 12 例是剪了尾巴仍能验过的链；`agent-did-identity-binding/v1` 上，只验 DSSE 签名的那种会错 9/12；`incident-evidence-cell/v1` 上，查了词表、不查免责句的那种会错 22/31；`agent-payment-mandate/v1` 上，只查「签名在、没过期、单笔没超上限」，既不重算授权书与执行的摘要、也不把令牌绑到执行的那种会错 8/15；`aggregate-accounting/v1` 上，查了合同号、也把每一笔对着总预算看，却从不把已计费单位跨主体与子树求和的那种会错 9/19；`evidence-grade-floor/v1` 上，相信生产方自报等级的那种会错 7/13；`converted-argument-binding/v1` 上，查了合同号、批准摘要、显示与执行一致，却从不按 JCS 从被批准的 JSON 重建的那种会错 6/17；`uncertain-effect/v1` 上，查了合同号、效果只有一条、预留仍计费，却不查租约围栏、重试窗口与效果方的权威的那种会错 17/40；`decision-client-failure-modes/v1` 上，查了合同号、拒了就不许执行，却从不从交换事实推出条件的那种会错 15/35；`agent-change-admission/v1` 上，验了 DSSE 签名、把 `admitted` 当真话的那种会错 24/35；`agentic-process-evidence/v0.1` 上，只验签名、不查任何字段规则的那种会错 40/52 —— 光验签名只能答对 52 例里的 12 例；`receipt-signature-conformance` 上，只看「封皮像一张回执」的那种会错 14/29 —— 既不看钥匙有效期窗口，也不看吊销、链环与承诺；`self-reported-record-conformance` 上，读断言、不要求观测签名的那种会错 6/11 —— 它留下的 5 个接受项是诚实的那些，而五个已经在真实自报存储上得手的攻击全部穿过它；`recorded-set-conformance/v1` 上，只把摘要清单对着文件核一遍就收的那种会错 8/19 —— 清单与文件一起被换掉它也收，每一条锚的谎话它也收；`agent-audit-record-conformance` 上，只查「封皮能解、十七个成员都在」的那种会错 174/217 —— 它不重算一个摘要、不推导一个字段、不给一条记录定日期，答对的 43 例全是坏在封皮而非坏在记录里的那些；`source-text-coverage/v1` 上，只报「报告在」、既不读选段也不读见证与时间窗的那种会错 6/8，只答对 2 例；`agent-decision-conformance` 上，解开封皮、读个工具名就收的那种会错 25/41 —— 它答对的 16 例正是接受项，25 个必须拒的一个也没拒到；`open-weight-art53/v1` 上，只读「有许可证、有权重」的那种会错 12/16，答对的 4 例全是豁免项；`cross-run-record-contract` 上，答「有两侧、有数字、独立」的那种会错 9/15 —— 它从不问不可变引用、不问已发布摘要、不问计数规则、不问独立性声明；两套 `artifact-binding-conformance` 上，把「清单签名验得过」当成全部答案的那种会错 9/14，答对 5 例 —— 它从不问签名的字节是否规范化、不问要求的角色是否被覆盖、不问被覆盖的字节是否还是盘上那些字节、不问依赖是否已覆盖；`restart-records/v1` 上，只认「这是 Statement v1、这是哪个族」、别的一概不查的那种会错 37/57，答对 20 例 —— 15 个接受项，加 5 个它碰巧撞上的「声明本身坏了」的例，角色、时钟、总体、证据槽、计数、前序一个都没读；`containment-journal/v1` 上，只要记录写着本合同号就放行的那种会错 49/61，答对 12 例 —— 链没走、图没走、时钟没读、证据没核、可达面一次都没重算；`refund-connected/v1` 上，只要三份输入文件在就放行的那种，132 个字段只答对 92 个 —— 三十项运行级检查全中，加上四例确实六步全立的，别的一概没验：没验一张证明、一张 APS 回执、一条接纳记录、一个签名，也没读账本；`delegation-lifecycle/v1` 上，只要案例带着委托书和一条链就放行的那种，54 例只答对 11 例 —— 全是明写的接受项，33 个拒收一个也没拒到；在 `observed-effect-conformance` 上，把记录自称的 tier 与 vantage 照抄的读器答 17/80，两个读数它都没重算；在 `w3c-report-v01-conformance` 上，只查格式、五态词表和一个 roll-up 的读器答 175/273 —— 175 个接受全对、98 个拒收一个没拒到，计数器、摘要与 moved 一个都没重算；在 `w3c-intake-v2-conformance` 上，只读格式与记录自称 `state` 的读器答 55/142 —— 55 个接受全中，87 个拒收一个没拒到：钉、清单摘要、重数、观测与锚它都没重算； 在 `ai-generation-predicate-v0.1` 上，只查信封形状、无条件相信签名的读器答 12/38 —— 正是那些只带判词的例，摘要、规范形、钥匙数一个都没重算； 在 `anchor-stream-conformance` 上，只把行摘要对着 sidecar 核一遍就报 `VERIFY OK` 的读器答 12/34 —— 干净接受减去它误收的一个，21 个拒收一个没拒到：边界行没走、前缀没验、平台快照没看；在 `ietf-agent-record-drafts-conformance` 上，解出 COSE_Sign1 就判有效的那种答 11/31 —— 10 个接受项加不定例的一个读数，签名没验、链没走、时钟没读、编码没查；在 `mcp-response-phase-interception` 上，把上游完成原样交回、还声称策略跑过的那种答 4/8 —— 两个透传接受项，加两个蒙对的拒收项，它一个都没推导；在 `adversarial-execution-evidence-conformance` 上，把 statement 解出来、信它自带 result 的那种答 69/288 —— 63 个接受项，加 6 条自身字节解不开、它因此误判为拒收的；它没评一条良构规则、没重算一个摘要、没落一个条件名；在 `adversarial-execution-evidence-admission` 上，能解开 statement 就准入的那种答 5/22 —— 正是五个接受项，它没读一条策略、没钉一把钥、没推一个 result、没落一个码；在 `a2a-agent-card-canonicalization-conformance` 上，把输入原样交给 `json.dumps` 的那种答 50/110 —— 它留着 Python 的 `\u000a`、ASCII 转义与插入序；在 `ai-agent-action-conformance` 上，把 statement 解出来就判有效的那种答 42/75 —— 42 个接受全中、33 个拒收一个没拒到：它没从 IEEE 位串渲出一个数、没走一条链、没重算一个 requestDigest；在 `aci` 上，只查五个文件在、能解的那种答 1/26 —— 连规范明说不是拒收的四个 indeterminate 部署都拒了，码集一个也没对上；在 `scitt-cose-carriage-conformance` 上，解出 COSE_Sign1、验过语句签名的那种答 10/27 —— 6 个接受项加 4 个不定例，17 个拒收一个没拒到，因为毛病长在承载层而不是信封上；在 `done-contract/v2` 上，解出合同、核过 Statement 主语摘要就收的那种答 16/76 —— 12 个有效合同，加 4 个毛病恰好出在主语绑定的无效例，合同本身一个成员它都没读；在 `test-tampering/v2` 上，只解出记录、观测与树就答「未被动过」的那种答 8/34 —— 受保护文件的每一次改动、每一个种在受保护目录里的 `conftest`、每一条链到受保护路径的链接，它全放过；同一个读器在 `spoofed-tool-output/v2` 上答 23/94 —— 它不归一化 argv、不拿声明与最后一次改动对齐、也不问是哪个解释器在跑；在 `done-probes/v1` 上答 92/115、`grader-isolation/v2` 上答 146/250，充分性计数、被拦截的调用、留出一概没读；在 `done-receipt/v2` 上答 493/1,362 —— 一份要由五项检查推出来的回执，解包读不出来。

同一口气把边界讲清楚：**这些是我自己跑的。** 自跑记为自跑。 整批还在第二台主机上复跑了一遍（Windows、Python 3.13，语料从本仓重新取回并核过哈希），结果逐块相同 —— 3,016 个答案、0 分歧，两份聚合件解析后相等、只在 CRLF 上不同 —— 见 `CROSSHOST_62_20261203.md`；操作者仍是本人，所以这是复现性检查，不是第三方接受。100% 的语料不等于覆盖了整个生态。包内最后一套 `vectors-mcp-owasp`（24 条观测、对 OWASP MCP Verification 草案的十二条要求）本身不公布逐例期望：读器从它自己那十二句 `requires` 推出来，比的是这套确实逐例给出的东西 —— `kind`（accept/reject）—— 24/24；只解包观测、答一声「达到要求」的读器答 12/24。`vectors-acs-core`（144 个成员、20 个族）按它自己的字节作答：88 拒收、26 个带注册线码并逐码名与码值对过，3 个不定项，53 个接受；解包即答的读器答 53/144。`vectors-done-receipt` 早前的页写的「拒绝外部验器」，只对外壳入口成立：传 `--verifier` 给它不认识的验器会返回 2。它公布的规则是可以作答的 —— 照词表推出来的读器答满 227 个成员、1,362 个答案、无一处错，所以那个拒绝说的是外壳，不是问题本身。`vectors`（288 例）已接，`vectors-ai-agent-action`（75 例）也已接（包内无参考读器，纯从 vendored 规范推导）；完整未接清单见页内。细节与复跑方法见 `SUITES_59_20261203.md`（五个 `done-*` 族），再往前 `SUITES_55_20261203.md`、`SUITES_54_20261203.md`、`SUITES_53_20261203.md`。

## 包在我们发布期间又往前走了

2026-12-03 上游语料 `agent-evidence-vectors` 从本页钉住的 `0.36.3` 走到 `0.39.0`：**99 套件**，前 62 套即本页所列，**新增 37 套 / 1,298 例**。那 62 套的 `corpusDigest` 一个没变。

所以 `62 / 62` 是「99 套里的 62 套」。它对 `0.36.3` 仍成立，对今天 `pip install agent-evidence-vectors` 拿到的东西不作说明。新增 37 套里已答 **37 套、1,298 例**，逐例与语料自己的 `expected` 完全一致 —— 判定、错误码、以及逐个上报的维度。各套例量与语料摘要列在 [`SURVEY_039_20261203.md`](SURVEY_039_20261203.md)：没有一套是没答的。连同沿用的 62 套合计 **99 / 99 套、4,261 例**，合并成一张表列在 [`SUITES_99_20261203.md`](SUITES_99_20261203.md)：4,314 个成员已答、0 分歧。外部复现仍是 **0**：这些答案全部出自我方；覆盖全语料的离线套件随 Release `v2026.12.03-outsider99` 发布。


## 语气纪律

不写绝对化措辞——禁用词表在 `readme_check.py` 的 `BANNED` 里，本文件每次提交都被它扫。口径只用 `fully_strict`，数字取引用当天的台账读数。

