# spec/09 · 展示面（zc/display-v1）

状态：v1，已进验收集（2026-11-27，6 条）。判器：`display_judge.py`（Python）与 `conformance_js/verify.mjs` 的 `checkDisplay`（Node）。出处：`draft-yetis-scitt-figure-receipts-00` §6 四态、`draft-rampalli-scitt-capsule-provenance-binding-00` PB-4。

## 1. 为什么单开一族

此前把"出示的值与承诺的值不符"混在摘要校验里报"摘要不符"，把**展示面被改**与**承诺被改**当成同一件事。这两件事的处置不同：前者是"这句话里的数字被换过"，后者是"登记的内容被换过"。分开判，才说得清发生了什么。

## 2. 输入

- `statement`：`{value, claim, digest?}`。`claim` 是机器形态（本族要求**值全为字符串**，避免跨语言数字序列化分歧），`value` 是显示形态。
- `token`：`{value, digest8}`。`digest8` 是 8 位小写 hex。
- `issued_history`（可选）：该 id 历次发过的 `digest8` 列表。
- `record`（可选）：`{verdict_class, divergence_class}`。

## 3. 判据

| 码 | 条件 |
|---|---|
| D1 `STATEMENT_DIGEST_MISMATCH` | 陈述自带 `digest` 且 ≠ `SHA-256(canon(claim))` |
| D2 `TOKEN_SHAPE` | `digest8` 不是 8 位 hex |
| D3 `DISPLAY_MISMATCH` | `SHA-256(canon(claim))` 前 8 位 = `digest8`，但 `token.value` ≠ `statement.value` → 状态 `altered` |
| D4 `SUPERSEDED` | 前 8 位不符且 `digest8 ∈ issued_history` → 状态 `superseded` |
| D5 `UNRECOGNIZED` | 前 8 位不符且不在历史 → 状态 `unrecognized` |
| D6 `CONTRADICTION` | `divergence_class` 在场且 `verdict_class == "executed"` |

四态输出：`current` / `altered` / `superseded` / `unrecognized`。任一码命中 → `Failed`；0 码 → `Passed`（此时状态必为 `current`）。

## 4. 不判什么（边界，必须写在规范里）

- **不判签名**：本族只做展示面与跨字段自洽；签名/包含证明在 `spec/04` 与 `spec/08`。
- **不证内容真假**：`current` 只说明"这就是该发布方此刻登记的那个值"，不说明值对（照 yetis 自己的边界）。
- **32 bit 摘要不是证明**：`digest8` 只有 32 位，本族把它当**指针**；凡判定为 `current` 也只在此 32 位上成立，真实比对须用全长摘要（本族内已用全长推导，仅示出前 8 位）。
- **`D6` 只覆盖一种组合**：发散类 × 已执行。其余字段组合的通用一致性检查不在本族。
- **历史列表由产出方给**：本族不证明 `issued_history` 完整；漏列会让 `superseded` 误判成 `unrecognized`（两者都拒，故不放大风险，但归因不同）。
