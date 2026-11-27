# spec/08 · 完整性（zc/completeness-v1）

状态：**v1，已进 88 条验收集**（2026-11-27）。两侧实现：`completeness_judge.py`（Python）与 `conformance_js/verify.mjs`（Node，函数 `checkCompleteness`）。
用例：`conformance/cases_completeness.json`（8 条：3 正 5 负… 实为 2 正 6 负）。生成器：`_build_completeness_cases.py`（固定密钥，可复跑）。

## 1. 范围

本规范只回答两个问题，别的一概不管：

- **A（抽样）**：给定一个由验证方派生抽检集的挑战，应答方交出的 k 条包含证明，是否恰好覆盖抽检集且都验到同一树头？
- **B（链）**：给定一条链陈述与逐位出示的记录，是否**每一位都在**（没有"列了却不给"）、位次连续、摘要自洽？

不回答：内容真假、树外是否还有别的判定、跨日志互认。

## 2. 术语与规范用语

MUST / MUST NOT / SHOULD / MAY 按 RFC 2119 读。`head` 是树头（`tree_size`、`root_hex`、`timestamp`、`signature`，Ed25519 于 `canonical(去掉 signature)`）；`plan` 是审计方先封的抽样计划（`plan_id`、`population`、`k`、`created_at`、`window_end`，同法签名）。

## 3. A：抽样的判据（S1–S8）

| 码 | 要求 |
|---|---|
| S1 | `head` MUST 存在；`root_hex` MUST 是 64 位小写 hex；签名 MUST 在 `head` 自身上验证通过 |
| S2 | `tree_size` MUST 为正；若 `range_complete=true`，`range[1]` MUST 等于 `tree_size`；`count_claimed` MUST NOT 大于 `tree_size` |
| S3 | 抽检下标与每条证明的 `index` MUST ∈ [0, tree_size) |
| S4 | 每条证明 MUST 由 (leaf, index, tree_size, path, root) 验成（RFC 6962 语义；叶哈希 `SHA-256(0x00‖data)`） |
| S5 | 证明条数 MUST = `k`；`index` MUST NOT 重复；集合 MUST 恰等于由 seed 派生的抽检集 |
| S6 | 声明的 `range` MUST 覆盖全部抽检下标 |
| S7 | `plan` MUST 在场并由**审计方**签名；`plan.population` MUST = `tree_size`；`plan.k` MUST = `challenge.k` |
| S8 | `seed_source.observed_at` MUST 晚于 `plan.created_at`；`challenge.seed` MUST = `SHA-256(plan_id ‖ "\|" ‖ value)` |

**派生规则（MUST，否则两侧会分歧）**：抽检下标由 `SHA-256(seed_bytes ‖ counter_be64)` 取前 8 字节大端整数 `x`；
若 `x ≥ 2^64 − (2^64 mod tree_size)` 则**拒绝**该次取样（拒绝采样，去模偏），否则取 `x mod tree_size`，去重后取前 k 个，最后按数值升序。

## 4. B：链的判据（C1–C7）

记录 MUST 形如 `{"chain": {"tag", "seq", "prev", "account"}, "body": …}`；`prev` 是**上一条记录本体的 SHA-256(canonical)**，首位 MUST 全零。

| 码 | 要求 |
|---|---|
| C1 | 链陈述 MUST 由日志签名；陈述的 `tree_size` 与 `root_hex` MUST 等于 `head` 的同名字段（**`tree_size` MUST 在被签的陈述里**） |
| C2 | `positions` 的 `seq` MUST 为 1..length 连续无跳号；`length` MUST = 位次数 |
| C3 | 每位出示记录的 `digest` MUST = 陈述列的摘要；`tag`/`seq` MUST 自洽；`prev` MUST = 上一位记录的摘要 |
| C4 | 每位出示记录 MUST 用 (canon(record), leaf_index, tree_size, path, root) 验成 |
| C5 | `links_digest` MUST = `SHA-256(join("\n", seq\|leaf_index\|created_at\|digest))` |
| C6 | 陈述列出、却**没有出示**的位次 → MUST 拒（"被留下的记录"） |
| C7 | 追加阶段：同一 `chain_tag` 被另一账户占用、或 `seq` 不接末位 → 日志 MUST 拒收 |

## 5. 判定输出

- 任一码命中 → `Failed`，`reasons` = 命中的码（升序、去重）；**拒了却说不出码 → `Unestablished`（不许算通过）**。
- 全部通过 → `Passed`。

## 6. 边界（写进规范，不藏附录）

- 抽样是**概率性的**：藏起比例 f 的记录，k 次全落空概率 `(1−f)^k`（k=8 对 f=5% 是 0.663）。本规范**不主张**"证明日志完整"。
- 链只覆盖**单链单树**，不做多链交叉。
- `plan` 只由审计方本地自签：能判时序，**防不住事后重签 plan**（要防得把 plan 落第三方）。
- C6 的代价：陈述必须列出每一位，**泄露面是位次数与摘要列表**（内容级选择性披露见 `spec/08` 之外的 A6 候选）。
