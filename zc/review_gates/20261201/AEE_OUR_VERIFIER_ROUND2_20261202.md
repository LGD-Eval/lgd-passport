# 我方验器跑外部套件 · 第 2 个套件：a2a Agent Card 规范化（2026-12-02）

上一轮把 `anchored-record-chain/v1`（14 条）跑通。这一轮开第二个套件：`a2a-agent-card-canonicalization-conformance`（57 条，两个 target 共 110 条），用的是我方**独立实现**的 RFC 8785 规范化器 `jcs_verify.py`。

## 一、结论

| target | 条目 | executed | pass | fail |
|---|---|---|---|---|
| `card-signing-input` | 57 | 57 | **57** | 0 |
| `rfc8785` | 53 | 53 | **53** | 0 |

- 两份报告由**官方 rail** 自己产出（`--verifier` 模式，`rail: external`），不是我方拼的统计：`A2A_JCS_REPORT_card-signing-input_20261202.json`、`A2A_JCS_REPORT_rfc8785_20261202.json`
- 报告里 `suiteRefusals 0`、`reasonParityMismatch 0`、`fail 0`
- 语料指纹：`corpusDigest 29b3f2c5…`、`manifestSha256 d38f4121…`
- `jcs_verify.py` **不 import 他们的模块**：ECMAScript `Number::toString` 的四种点位规则、UTF-16 码元键序、lone surrogate 拒判、重复成员拒判（I-JSON）、`signatures` 剔除（a2a 8.4.1 rule 3）都是本地写的

## 二、这一轮真正把「能力」而不是「跑通」前移的地方

- **判词对齐的是行为，不是名字**：MUST-ACCEPT 必须给出**逐字节相同**的 canonical bytes，MUST-REJECT 必须**拒**（exit 1）。只做到「不崩」过不了这条线。
- **数字是最容易翻车的地方**：`-0`、`1e21`、`1e-7`、超 2^53 整数、`NaN/Infinity` 这五类各有用例，`Number::toString` 的点位规则错一处就是 `diverged` 而不是 `pass`；本轮全过。
- **`signatures` 剔除是 a2a 自己的规矩，RFC 8785 没有**：A2 组专门测这条——剔除后重算的字节若仍带 `signatures`，判 `accepted`（等于验器把签名覆盖范围算错了）。本轮 A2 组全过。

## 三、累计覆盖（必须带着上限说）

| 套件 | 条目 | 我方通过 |
|---|---|---|
| `anchored-record-chain/v1` | 14 | 14 |
| `a2a-agent-card-canonicalization-conformance` | 110 | 110 |
| **合计** | **124** | **124 / 124** |

但全套件仍是 **62 个 suite / 2,963 条**，覆盖 **124/2,963 ≈ 4.2%**。剩下的 `agent-audit-record`（217）、`acs-core`（144）、`agent-change-admission`（35）等，判据是 DSSE/17 个必填谓词/审批绑定/消费状态机，我方**没有**对应实现，不能拿这 124 条外推。

另外这一轮仍是 **同操作者自跑**（`run_by: same operator`），不是外人实测，不计入外部节点数。

## 四、为什么不直接上 217 条的 `agent-audit-record`

读了它的 reader：17 个必填谓词成员、按 Appendix B 章节号逐条落码、规则执行顺序本身是判据（manifest 钉的是**第一个**拒绝码）、还要处理 revision 01 与 v1/v2 predicate URI 的分叉。这不是「再写一个验器」的量级，是「把一份 I-D 读透并按它们的码表复现」的量级。硬上只会得到一张大面积 `diverged` 的表，然后把「我方不会」写进证据——不如先按可复现的套件把覆盖面抬到两位数百分比，再动它。

## 五、下一步

1. `agent-card-receipt`（44 条）与 `agent-change-admission`（35 条）：判据偏「结构 + 签名」，比 217 那条线轻，适合接着抬覆盖；
2. 覆盖破 500 条后再谈 `agent-audit-record`；
3. 把两个验器的判词映射进 `one_check.py` 的五档（`verified`→OK，各 code 落 FAILED/PARTIAL）。
