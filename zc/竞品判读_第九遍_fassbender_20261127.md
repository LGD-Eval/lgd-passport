# 竞品判读·第九遍：fassbender 时间锚（指向我方一处结构性弱点）

`draft-fassbender-scitt-time-anchor-08`（Umarise Temporal Proofs，2026-10，Expires 2027-04）。
六锚点 comp 47 / tv 14 / int 1，总分 62，此前未读。

## 它一句话就打中我方的软处

> "This creates an architectural gap: the system that manages the evidence also manages the timeline. The operator can: Delay recording without detection / Backdate entries (within operational constraints) / Present different log views to different auditors (equivocation)."

> "Receipts may carry consistency proofs, but such proofs are **relative to the log itself**. **There is no external reference point.**"

我方 `C3` 一致性证明就是"相对日志自身"。这句话直接说明：**一致性证明不能拿来支撑任何时间主张。**

## 我方原先的错误做法

前几轮为了"重放同哈希"，我把 `ts` 从 `chain_sha256` 的覆盖范围里剔出去了。重放稳定了，**但时间也顺手掉出了证据**——两次跑哈希一样，谁也没法从证据里说这是哪天跑的。

这不是取舍失误，是**没意识到剔除 `ts` 等于放弃了时间追溯**。fassbender 把这一点讲成了结构问题（管证据的人同时管时间线），我才看清。

## 改法：拆成两个承诺，不是把 `ts` 塞回去

| 承诺 | 内容 | 特性 |
|---|---|---|
| `chain_sha256` | 阶段 + 结论 + 证据指纹 | 重放同哈希（不变，仍是 `a4aa8eb82f90bb43…`） |
| `run_time_commit` | `{chain_sha256, ts}` | 承诺这一次的 ts，不声称它为真 |

塞回去会让重放哈希漂移，等于用"时间可追溯"换掉"可复算"——两败。拆开后两边各自成立。

## 从它身上抄到的四条，逐条落地

| 它的口径 | 我方落地 |
|---|---|
| pending 锚不得作为时间主张（F9） | `T3 ANCHOR_PENDING` → `Unestablished` |
| `anchored_at` 是本地读数，"MUST NOT treat it as the time at which A was anchored" | `promoted_at` 出现即写明忽略 |
| 没有外部锚就没有独立时间主张 | `T2 TIME_UNANCHORED`：自称有时间即拒 |
| 规范值是区块高度绑定，不是墙钟；`block.time` "is not a lower bound on the wall-clock time" | 输出里 `temporal_basis` 只许 `anchor`/`none`，不出现"时间戳"式表述 |

## 学到我方做不到的部分（不许含糊）

- 它用 **比特币 PoW** 做信任根，"verification does not depend on Umarise"，还有三个独立实现（Umarise、python-opentimestamps、verify-anchoring.org）互相印证——**这是真正的第三方互认**，正是我方第三块墙最缺的东西。
- 它的价值不只是时间，而是**"证明存在"这件事不需要信任任何运营方**。我方一切证明的信任根仍是"我方日志 + 我方签名"，结构上低于它一档。
- 因此**不得写**"我方时间证据更可靠"。正确表述：我方**没有**外部时间锚，`temporal` 恒为 `Unestablished`，并把这个限制写进每次输出。

## 一处细节值得记：它自己也留了退化口

> "If the Anchor Proof is lost or corrupted, the Receipt remains valid within the SCITT framework. The temporal independence guarantee is degraded but the claim integrity is unaffected."

时间与完整性分开降级——和我方"`chain_sha256` 与 `run_time_commit` 分离"是同一个思路，只是它做到了外部锚，我方只做到接口。
