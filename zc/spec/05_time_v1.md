# `zc/time-v1`：时间承诺与外部锚

## 为什么要有这一份

`chain_sha256` 刻意不含 `ts`，为的是"重放同哈希"。这个决定**保住了可复算，却把时间留在了外面**：任何人都无法从证据里证明这批判定是何时做的。

`draft-fassbender-scitt-time-anchor-08` 把这个结构问题说得最直白：

> "the system that manages the evidence also manages the timeline. The operator can: Delay recording without detection / Backdate entries / Present different log views to different auditors"

> "Receipts may carry consistency proofs, but such proofs are relative to the log itself. **There is no external reference point.**"

第二句正是我方现状：检查点的 `C3` 只证明"与前序一致"，不证明"与外部时间的关系"。

## 做法：把两个承诺拆开

| 承诺 | 覆盖 | 特性 |
|---|---|---|
| `chain_sha256` | 阶段序列 + 结论 + 证据指纹 | **重放同哈希**，不含时间 |
| `run_time_commit` | `{chain_sha256, ts}` | 承诺"这一次的 ts"，**不声称 ts 为真** |

```
run_time_commit = H(canonical({"chain_sha256": …, "ts": …}))
```

拆分而不是合并的理由：合并会让可复算性消失（两跑不同哈希），不合并则时间完全脱离证据。**拆开后，重放稳定性和时间可追溯各自成立、互不污染。**

## T1–T4

| 判据 | 判什么 | 原因码 | 结果 |
|---|---|---|---|
| T1 | `chain_sha256` 必须 64 位小写 hex；给了 `run_time_commit` 必须与复算相等 | `COMMIT_MISMATCH` | 时间结论 `Unestablished` |
| T2 | 声明 `verify_time=true` 但无外部锚 → **不许自证时间** | `TIME_UNANCHORED` | `Unestablished` |
| T3 | 锚 `pending` → 不得作为时间主张（照其 F9 口径） | `ANCHOR_PENDING` | `Unestablished` |
| T3 | 锚 `confirmed` 但缺 64 位 `digest` | `ANCHOR_MALFORMED` | `Unestablished` |
| T3 | 出现 `promoted_at` → 本地时钟读数，**不得当作锚定时刻**（忽略） | —（写明） | 不影响 |
| T4 | 锚 `kind` ∉ `{ots-btc, rfc3161}` | `ANCHOR_UNSUPPORTED` | `Unestablished` |

`temporal` 只有两个取值：`Passed`（锚已确认）与 `Unestablished`。**没有"大概有时间"这一档。**

## 输出

```json
{"profile":"zc/time-v1","temporal":"Unestablished","temporal_basis":"none",
 "chain_sha256":"…","run_time_commit":"…","reasons":["TIME_UNANCHORED"],
 "limits":"run_time_commit 只承诺本机记录的 ts；无外部锚时不证明该 ts 真实。",
 "time_sha256":"<64 hex>"}
```

`time_sha256` 不含 `ts` 原文，只含其承诺后的派生值。

## 真锚已跑通（T6，由 `real_tsa.py` 实施，2026-11-27）

第一次吃到真 token：FreeTSA（`https://freetsa.org/tsr`），ECDSA P-384 / SHA-512，签发 `2026-11-26 14:02:46+00:00`，serial `178486688`。

```
imprint_matches_payload: True
signature_verified:     True
message_digest_matches: True
temporal: Passed   temporal_basis: anchor
```

**T6（锚必须与证据有可复算的桥）**：提交给 TSA 的字节里 MUST 含 `chain_sha256` 与 `run_time_commit`；验证方 MUST 重算 `H(payload)` 与 token 的 imprint 相等，MUST 验 token 签名，MUST 确认 payload 里确含那两个承诺。三条任一不过，锚不得记为 `confirmed`。

实现细节（踩过的坑）：`rfc3161ng.check_timestamp` 只按 PKCS#1 v1.5 验签，而 FreeTSA 2026-03 起改用 ECDSA——用它会把好 token 判成坏 token。真锚验签必须按 `signature_algorithm` 分派。

## 界限（必须随输出一起给）

- 本规格**不提供**外部时间锚，也**不做** OTS / RFC 3161 验证；`anchor` 字段是"如果上游给了锚，这里怎么用"的接口。
- 因此本机产出的一切证据，`temporal` 只能是 `Unestablished`。**这不是缺陷披露，是口径。**
- 与 OTS 不互认：它的规范值是**区块高度绑定**，不是墙钟；`block.time(H)` 明确"不是墙钟下界"。任何"我们有时间戳"的说法都必须避免。
