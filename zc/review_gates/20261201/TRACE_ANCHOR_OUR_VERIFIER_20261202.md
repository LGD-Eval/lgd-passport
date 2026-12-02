# Our verifier as an external verifier — suite 7: `trace-registry-anchor/v1`

**English first, 中文在后.**

## English

**27 of 27 answered, 0 disagreements, 0 suite refuses, rail `external`.**

This is the first suite that meets our own main line — Merkle inclusion against a time
anchored registry. TRACE Registry Anchor Format v1, as amended by trace-spec#533, states
the rule that decides what a Level 2 verdict may rest on: **the verdict rests on the
registry entry; a `merkle_root` or `leaf_count` the producer copied into its receipt is a
claim to be checked against that entry, never the thing the proof is replayed against.**

Nine checks, fixed order, first failure wins:

1. `receipt_absent` — no proof was handed over;
2. `receipt_malformed` — `leaf_index` not an integer, `audit_path` not `sha256:<64 hex>` strings, a present `merkle_root` not of that form, a present `leaf_count` not an integer;
3. `entry_absent` — section 6: without an entry a verifier **must not** report Level 2, however self-consistent the receipt is;
4. `entry_malformed` — the five section-4 fields missing or mistyped (`ts`, `producer`, `batch_id` non-empty text, `merkle_root` a hash, `leaf_count` an integer ≥ 1);
5. `receipt_root_mismatch` / 6. `receipt_count_mismatch` — the carried values are compared with the entry's, and a disagreement is a refusal rather than a tie-break;
7. `index_out_of_range` — the leaf must be inside the entry's batch;
8. `claim_outside_profile` — a float, or an integer past ±(2^53−1), has no section-1 byte form that two implementations agree on;
9. `proof_does_not_replay` — section 5.1 over the section-1 bytes.

The replay is the part that failed in my first Rekor attempt and is now done right: the
leaf is `SHA-256(0x00 ‖ claim)`, interior nodes are `SHA-256(0x01 ‖ left ‖ right)`, and the
index and count are folded together (`fn`/`sn`) so that a leaf in the rightmost,
incomplete subtree is lifted the right number of times. **A path that leaves `sn` non-zero
is not a proof** — that single condition is what separates a proof from a path that
happens to end at a hash.

A pass is `anchored` with reason `included_link_unchecked`, always: trace-spec#448 finding
21 says nothing yet defines the link from a record's `transparency` value to the entry it
was given, so a verifier must say the link was not checked even when everything else
passed. That the corpus insists on this reason is itself the discipline worth copying.

**Two controls:**

| control | result | cases that bite |
|---|---|---|
| accepts everything | 27 of 27 wrong | — |
| replays against the receipt's own root and count | 4 of 27 wrong | `self-anchored-with-real-entry`, `receipt-root-lies`, `receipt-subtree-root`, `receipt-count-lies` |

The second control is the one that matters: it is the mistake the amendment exists to
stop, and the corpus names it in four separate shapes.

**Track position:** 7 suites, 287 vectors, 62 suites / 2,963 vectors, about 9.7%
coverage. Still **run by the same operator**; external node count remains 0.

## 中文

**27 条全 answered，0 disagreements，0 suiteRefusals，轨道 `external`。**

这是第一个撞上我方主线的套件——对着有时间锚的登记册做默克尔包含证明。TRACE Registry Anchor Format v1 经 trace-spec#533 修正后，把“Level 2 判定能建立在什么之上”写死了：**判定建立在登记条目上；生产方抄进回执的 `merkle_root` 或 `leaf_count` 只是一条待核的声明，绝不是拿来重放证明的根。**

九项检查，顺序固定，先命中即判：

1. `receipt_absent`——没给证明；
2. `receipt_malformed`——`leaf_index` 不是整数、`audit_path` 不是 `sha256:<64 小写十六进制>`、带了的 `merkle_root` 不合形式、带了的 `leaf_count` 不是整数；
3. `entry_absent`——第 6 节：没有登记条目，验器**不得**报 Level 2，回执再自洽也不行；
4. `entry_malformed`——第 4 节五个字段缺失或类型不对（`ts`/`producer`/`batch_id` 为非空文本、`merkle_root` 为哈希、`leaf_count` 为 ≥1 的整数）；
5. `receipt_root_mismatch` / 6. `receipt_count_mismatch`——带回执的值与条目一比，不一致就拒，不做折中；
7. `index_out_of_range`——叶子必须在条目的批次内；
8. `claim_outside_profile`——浮点、或整数超出 ±(2^53−1)，就没有两份实现都认的第 1 节字节形式；
9. `proof_does_not_replay`——按第 1 节字节跑第 5.1 节重放。

重放这一段正是我最早做 Rekor 时翻车、现在做对的地方：叶子是 `SHA-256(0x00 ‖ claim)`，内部结点是 `SHA-256(0x01 ‖ left ‖ right)`，索引与计数用 `fn`/`sn` 一起折叠，好让落在“最右、不完整子树”里的叶子被抬升正确的次数。**走完路径 `sn` 不为零，就不是证明**——这一个条件，是“真证明”与“恰好停在一个哈希上的路径”之间的分界。

通过一律是 `anchored` + `included_link_unchecked`：trace-spec#448 第 21 条发现说明，从记录的 `transparency` 值到“被给到的那条条目”之间的链接尚无定义，所以哪怕其它全过，验器也必须声明这条链接没核。语料硬性要求这个理由，这件事本身就值得抄。

**两条对照：**

| 对照 | 结果 | 咬住的例子 |
|---|---|---|
| 什么都接受 | 27 条全错 | — |
| 按回执自带的根与计数重放 | 27 条错 4 条 | `self-anchored-with-real-entry`、`receipt-root-lies`、`receipt-subtree-root`、`receipt-count-lies` |

第二条是要紧的那条：它正是这条修正案要挡的错，语料用四种形态把这个错点了出来。

**位置：** 7 套件 / 287 条，全套件 62 套 / 2,963 条，覆盖约 9.7%。仍为同操作者自跑，外部节点计数 0。
