# Our verifier as an external verifier — suite 4: `agent-card-receipt/v1`

**English first, 中文在后.**

## English

**44 of 44 answered, 0 disagreements, 0 suite refusals, rail `external`.** The corpus
drives the verifier as a black box (`cardreceipt_verify.py agent-card-receipt/v1
<case-dir> --json`), and the verifier imports nothing from the corpus package.

This suite is about a second statement beside a self-declared card: someone ran the
agent, graded it, and says until when. The receipt names the card by the **SHA-256 of
its RFC 8785 form without the top-level `signatures`** (A2A 8.4.1 rules 2 and 3), so
suite 4 reuses the canonicalizer that suite 2 already validated — one function, two
suites, no second implementation to drift.

Eleven checks run in the corpus's order, first failure wins:

| # | check | refuses |
|---|---|---|
| 1–3 | `statement_malformed` / `statement_type_wrong` / `predicate_type_wrong` | a Statement that is not exactly its four members, is not in-toto v1, or names another predicate |
| 4 | `subject_malformed` | a subject that is not one member with a lowercase SHA-256 |
| 5 | `predicate_malformed` | a receipt predicate missing a member, carrying a stranger, or with a malformed field (time with a fraction or an offset, an `http://` list URL, unsorted thumbprints, a short digest, an unregistered `result`) |
| 6 | `validity_window_inverted` | `issuedAt` not before `validUntil` |
| 7 | `card_malformed` | a card that is not an I-JSON object: a duplicate member, a non-object, an integer past ±(2^53−1) |
| 8 | `card_digest_mismatch` | a subject digest that is not the digest of the card as served — defaults pruned, signatures included, non-RFC-8785 spelling, or the card changed after signing |
| 9 | `receipt_not_yet_valid` / `receipt_expired` | a check time before `issuedAt`, or at/after `validUntil` |
| 10 | `revocation_list_absent` / `_malformed` / `_signature` / `_stale` | no list, a list that breaks its shape, one signed by another key, one that is not current at the check time |
| 11 | `receipt_revoked` | a current list that names this receipt |

The two edges that matter: the window is **half-open** (`issuedAt ≤ now < validUntil`),
which is why `accept-at-issued-at` passes and `receipt-expired-at-valid-until`
rejects; and the list is signed over **DSSE PAE**, not over the raw payload, with the
revoked set sorted and unique so one list has one form.

**Both crypto paths were run:** `cryptography 45.0.7` 44/44, and with the package hidden
so the `openssl 3.0.2` PEM fallback takes over, 44/44 again.

**The corpus is not vacuous:** a verifier that accepts everything gets 33 of 44 wrong —
every reject case bites.

**Track position:** 4 suites, 205 vectors, 62 suites and 2,963 vectors offered — about
6.9% coverage. Still **run by the same operator**; no third party has returned a result,
so the external-node count stays at 0.

## 中文

**44 条全 answered，0 disagreements，0 suiteRefusals，轨道 `external`。** 套件以黑盒方式驱动 `cardreceipt_verify.py agent-card-receipt/v1 <case-dir> --json`，验器不 import 套件任何代码。

这套件讲的是“自述卡片旁边的第二份陈述”：有人跑过这个 agent、打了分、说了有效到什么时候。回执用**卡片去掉顶层 `signatures` 后的 RFC 8785 形式的 SHA-256** 指名卡片（A2A 8.4.1 规则 2、3），所以第 4 套件直接复用第 2 套件已验过的规范化器——一个函数、两个套件，没有第二份实现会漂移。

十一项检查按套件顺序跑，先命中即判：

- 1–3：`statement_malformed` / `statement_type_wrong` / `predicate_type_wrong`——不是恰好四个成员的 Statement、不是 in-toto v1、谓词类型不对；
- 4：`subject_malformed`——subject 不是一条、或摘要不是小写 SHA-256；
- 5：`predicate_malformed`——谓词缺成员、带外人、字段不合格（带小数或时区偏移的时间、`http://` 的清单地址、未排序的指纹、过短的摘要、未注册的 `result`）；
- 6：`validity_window_inverted`——`issuedAt` 不早于 `validUntil`；
- 7：`card_malformed`——卡片不是 I-JSON 对象：重复成员、不是对象、整数超出 ±(2^53−1)；
- 8：`card_digest_mismatch`——subject 摘要不等于“按原样服务出去的卡片”的摘要：剪掉了默认值、把签名算进去、非 RFC 8785 写法、或签发后卡片被改；
- 9：`receipt_not_yet_valid` / `receipt_expired`——检查时间早于 `issuedAt`，或达到/超过 `validUntil`；
- 10：`revocation_list_absent` / `_malformed` / `_signature` / `_stale`——清单缺失、形状不合格、由别的钥匙签、在检查时间已不新鲜；
- 11：`receipt_revoked`——当前清单里点了这份回执。

两处关键分寸：窗口是**左闭右开**（`issuedAt ≤ now < validUntil`），所以 `accept-at-issued-at` 通过、`receipt-expired-at-valid-until` 拒绝；清单签名走 **DSSE PAE** 而不是裸 payload，撤销集合排序去重，保证一份清单只有一种形态。

**两条密码路径都跑了：** `cryptography 45.0.7` 44/44；把该包藏起来让 `openssl 3.0.2` 的 PEM 兜底接管，同样 44/44。

**语料不是空转：** 一个“什么都接受”的验器 44 条错 33 条——每条拒绝例都会咬人。

**这条线的位置：** 4 套件、205 条，全套件 62 套 / 2,963 条，覆盖约 6.9%。仍为**同操作者自跑**，无第三方回传，外部节点计数仍为 0。
