# 我方验器跑外部套件 · anchored-record-chain/v1（2026-12-02）

此前 AEE 探针里那一栏一贯写 `our_verifier: not_run`：我们只证明过「本机能跑他们的语料」，没证明过「我们的验器能被他们当外部验器用」。这一轮把这条补上了 —— 用的是**一个 suite**，不是全套。

## 一、结论

- 套件：`anchored-record-chain/v1`，14 条，`corpusDigest a92cf47c…`
- 官方驱动 `anchoredchain.check(verifier=…)` 以**我方验器**身份实跑：**answered 14 / disagreements 0**
- 对照：同一驱动用其参考读者跑，同样 14 / 0 —— 两条轨判词完全重合
- 判词 + `reason` **逐条一致 14/14**（不是只对上 verified/rejected 的粗档），退出码也逐条对上 0/1
- 自研验器 `anchoredchain_verify.py`（7251 B，sha256[:16] `b648141965119f9b`）**不 import 他们的任何代码**：RFC 8785 规范化与 Ed25519 验签均本地实现（`cryptography`，缺则 `openssl` 兜底，两者都缺则明确拒判而不是猜）

## 二、逐条对照

| # | 用例 | 构造 | 期望 | 我方实得 | exit | 判 |
|---|---|---|---|---|---|---|
| `intact` | control: no edit, anchor on the newest record | verified/chain_anchored | verified/chain_anchored | 0 | 一致 |
| `records-after-last-anchor` | control: no edit, two records written after the last anchor | verified/records_after_last_anchor | verified/records_after_last_anchor | 0 | 一致 |
| `t1-content-tamper` | T1: one record's fact changed in place | rejected/signature_invalid | rejected/signature_invalid | 1 | 一致 |
| `t2-tail-removal` | T2: the two newest records deleted, both written before the last anchor | rejected/anchored_head_missing | rejected/anchored_head_missing | 1 | 一致 |
| `t2-tail-removal-after-last-anchor` | T2 limit: the two newest records deleted, both written after the last anchor; the bytes are an honest store anchored at its head | verified/chain_anchored | verified/chain_anchored | 0 | 一致 |
| `t3-middle-deletion` | T3: a record that is neither first nor last deleted | rejected/chain_link_broken | rejected/chain_link_broken | 1 | 一致 |
| `t4-reorder` | T4: two records swapped | rejected/chain_link_broken | rejected/chain_link_broken | 1 | 一致 |
| `t5-forged-insertion` | T5: a record of the adversary's authorship appended, signed with a key the consumer does not trust | rejected/signature_invalid | rejected/signature_invalid | 1 | 一致 |
| `t6-cross-context-replay` | T6: a genuine record of context B copied over one of A | rejected/record_from_other_chain | rejected/record_from_other_chain | 1 | 一致 |
| `t7-rollback-older-record` | T7: a genuine older record of A copied over A's newest record | rejected/chain_link_broken | rejected/chain_link_broken | 1 | 一致 |
| `t8-metadata-tamper` | T8: a record's owner changed, content kept | rejected/signature_invalid | rejected/signature_invalid | 1 | 一致 |
| `t9-snapshot-rollback` | T9: the whole store restored from a copy taken before the newest record was written; the anchor was taken after it | rejected/anchored_head_missing | rejected/anchored_head_missing | 1 | 一致 |
| `rollback-to-abandoned-branch` | rollback: the store restored from a backup taken on a branch the producer signed and later abandoned; every record is genuine and every link holds | rejected/anchored_head_mismatch | rejected/anchored_head_mismatch | 1 | 一致 |
| `tail-removal-reanchored` | T2 followed by a new anchor the adversary signed over the shortened store | rejected/anchor_signature_invalid | rejected/anchor_signature_invalid | 1 | 一致 |

## 三、变异自测（判器不是回声）

| 变异 | 期望 | 实得 | exit |
|---|---|---|---|
| store 内一处字符改写（French→Ftench） | rejected | rejected / `signature_invalid` | 1 |
| 删去首行（genesis 前驱被破坏） | rejected | rejected / `chain_link_broken` | 1 |

## 四、分寸（不越界的部分）

- 全套件是 **62 个 suite / 2,963 条**，本轮只跑通 **1 个 suite / 14 条**。其余 61 个 suite 各有自己的判据（签名、审批绑定、派遣、退款、支付授权…），我方验器**没有**对应实现，不能拿这 14 条外推成「我方通过 AEE」。
- 这次是**同操作者自跑**（`run_by: same operator`），不是外人实测；按纪律，这一栏不能计入外部节点数。
- 契约（`<verifier> <case.json> --json`、单行 JSON 带 `decision`/`reason`、exit 0/1）不是猜的：来自该套件读者模块的 docstring 与 `check()` 的 `_external_answer()` 实现，这次是照着真契约接的。

## 五、下一步（若要真的「全面超越」）

1. 按同一契约再补 2–3 个高价值 suite（`agent-audit-record` 217 条、`agent-card-receipt` 44 条、`acs-core` 144 条），把覆盖面从 14/2,963 抬起来；
2. 把 `anchoredchain_verify.py` 的判词映射进 `one_check.py` 的五档（verified→OK，各 reason 落到 FAILED/PARTIAL）；
3. 覆盖够了再谈「成为 AEE 验器」——现在只能说「在一个 suite 上按真契约跑通」。
