# `zc/composite-v1`：复合对象与固定验证顺序

## 对象成员（封闭集）

| 成员 | 必选 | 说明 |
|---|---|---|
| `typ` | 是 | MUST 为 `zc/composite.v1` |
| `composite_id` | 是 | 64-hex，**必须可复算** |
| `statements` | 是 | 数组；每条含 `id`、`subject`、`aggregate`、`signature_sha256` |
| `receipts` | 是 | 数组；每条含 `for`、`leaf_index`、`receipt_sha256`、`log_id` |
| `declared_aggregate` | 是 | 声明者给出的整体结论 |
| `log_view` | 是 | 布尔；无外部日志视图时为 `false` |
| `claims_complete` | 否 | 是否声称"完整"；`log_view=false` 时置 `true` 即越界 |
| `pubkey_hex` | 否 | Ed25519 32 字节裸公钥（hex），启用 V7 的前提 |
| `log` | 否 | `{sth, pubkey_hex, entries}`，启用 V8 的前提 |

多一个成员或少一个必选成员 → **`V1 结构` 拒**。

## 身份

```
composite_id = H(canonical({"statements": statements, "receipts": receipts}))
```

注意：参与计算的是**含 `sig_hex` 的完整 statement**。声明值与复算不符 → **`V2 身份` 拒**。

## 固定验证顺序（V1→V8，报告必须六至八步齐全，跳步无效）

| 步 | 判什么 | 不过的编码 |
|---|---|---|
| V1 结构 | `typ` 正确、成员集封闭 | `V1 结构` |
| V2 身份 | `composite_id` 可复算 | `V2 身份` |
| V3 签名 | 每条 `signature_sha256` 为 64-hex | `V3 签名` |
| V4 收据 | 每条 statement 有 receipt；`leaf_index` **严格递增** | `V4 收据` |
| V5 绑定 | `receipt.for` 指向存在 statement；`receipt_sha256` 64-hex；有 `log_id` | `V5 绑定` |
| V6 一致性 | 逐条复算（fail-closed）＝`declared_aggregate`；且不得越界声称完整 | `V6 一致性` |
| V7 真签 | 启用即强制：每条 `sig_hex` 128-hex、`S<L`、验签通过 | `V7 真签` |
| V8 日志 | 树头签名可验；每条包含证明在树头内成立 | `V8 日志` |

**顺序本身是判据**：先看整体结论再看逐条，是真实的锚定偏差来源；顺序固定即消除这条路径。

### V6 的两条复合语义

- 复算规则：有 `Failed` → `Failed`；有非 `Passed` → `Incomplete`；全 `Passed` → `Passed`；空 → `Error`
- 越界：`log_view=false` 且 `claims_complete=true` → 拒（**不许说"没有别的判定"**）

### V7 若非启用

未给 `pubkey_hex` 且无任何 `sig_hex` 时，V7 MUST 显式记为 `skipped`，**不得记为通过**；一旦给了其中之一，则全部 statement 都必须有合法签名，**不许半开**。

## 输出

```json
{"profile": "zc/composite-v1", "accepted": true, "steps": [{"step": "V1 结构", "ok": true}],
 "computed_aggregate": "Incomplete", "declared_aggregate": "Incomplete",
 "limits": "能证明该次评估存在、签名与收据自洽、整体结论与逐条一致；不能证明不存在其他未提交的评估"}
```

`limits` MUST 原样出现在输出中；这是本规格的可信度来源，不是装饰。
