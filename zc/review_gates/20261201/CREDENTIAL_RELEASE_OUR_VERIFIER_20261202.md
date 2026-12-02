# Our verifier as an external verifier — suite 5: `credential-release/v1`

**English first, 中文在后.**

## English

**30 of 30 answered, 0 disagreements, 0 suite refusals, rail `external`.** Same file as
suite 4 (`cardreceipt_verify.py`), because the corpus puts these two in one reader for a
reason: a credential release is only meaningful against the receipt it names.

The release is a third statement stacked on the first two. It says: this credential
(kind, audience, scope), for this long (`ttlSeconds`), on this receipt (named by digest),
whose result must be at least this good (`minResult`), checked against this revocation
list (named by digest). Eighteen checks run in order:

| # | check | refuses |
|---|---|---|
| 1–4 | statement shape, in-toto type, predicate type, subject | a Statement that is not the release, or a subject that is not one member with a SHA-256 |
| 5 | `credential_fields` | a credential object carrying a member outside `{kind, audience, scope}` — a closed set, and named before shape errors so it is not mistaken for one |
| 6 | `predicate_malformed` | a missing member, a `ttlSeconds` outside `0 < ttl < 2^31`, an unsorted scope, a non-https audience or broker, a receipt member that is not the receipt type |
| 7 | `receipt_digest_mismatch` | a receipt whose bytes do not hash to the digest the release names |
| 8 | `receipt_malformed` | receipt bytes that are not a well formed receipt |
| 9 | `receipt_fields_differ` | the `result` or `validUntil` the release copied differs from the receipt's |
| 10 | `subject_not_receipted` | the release is about a different subject than the receipt |
| 11 | `receipt_not_passing` | the receipt's result ranks below `minResult` (`fail < degraded < pass_indirect < pass`) |
| 12 | `receipt_not_current` | the release time is outside the receipt's window — half-open, so releasing at `issuedAt` passes and at `validUntil` does not |
| 13 | `credential_outlives_receipt` | `releasedAt + ttlSeconds` past `validUntil`: a credential may not outlive what it rests on |
| 14 | `revocation_list_digest_mismatch` | a list that is absent or does not hash to the named digest |
| 15–17 | `_malformed` / `_signature` / `_stale` | a list judged **at `releasedAt`**, not at a check time — the release carries its own clock, and nothing else |
| 18 | `receipt_revoked` | a current list that names the receipt |

The subtle one is 5 before 6: a credential with a stranger member must be reported as
`credential_fields`, not as a generic shape error, so the reason tells a relying party
which rule it broke.

**Both crypto paths:** `cryptography 45.0.7` 30/30; `openssl 3.0.2` PEM fallback 30/30.
**Control:** an accept-everything verifier gets all 30 wrong.
**Regression:** the agent-card-receipt suite still answers 44/44 after the release code
landed in the same file — one canonicalizer, two suites, no drift.

**Track position:** 5 suites, 235 vectors, 62 suites / 2,963 vectors, about 7.9%
coverage. Still **run by the same operator**; external node count remains 0.

## 中文

**30 条全 answered，0 disagreements，0 suiteRefusals，轨道 `external`。** 与第 4 套件共用同一个文件（`cardreceipt_verify.py`）——套件把这两者放进同一个读取器有道理：凭证发放只有在对照它指名的那份回执时才有意义。

发放是叠在前两份陈述之上的第三份陈述：这份凭证（kind、audience、scope）、有效这么久（`ttlSeconds`）、依据这份回执（按摘要指名）、回执的结果至少要好到 `minResult`、对照这份撤销清单（按摘要指名）。十八项检查按序跑：

- 1–4：Statement 形状、in-toto 类型、谓词类型、subject；
- 5：`credential_fields`——凭证对象带了 `{kind, audience, scope}` 之外的成员；这是个封闭集合，且排在校验形状之前，免得被误报成一般形状错；
- 6：`predicate_malformed`——缺成员、`ttlSeconds` 不在 `0 < ttl < 2^31`、scope 未排序、audience/broker 非 https、receipt 成员不是回执类型；
- 7：`receipt_digest_mismatch`——回执字节哈希不等于发放指名的摘要；
- 8：`receipt_malformed`——回执字节不是一份合格回执；
- 9：`receipt_fields_differ`——发放抄来的 `result` 或 `validUntil` 与回执不符；
- 10：`subject_not_receipted`——发放讲的是另一个 subject；
- 11：`receipt_not_passing`——回执结果低于 `minResult`（`fail < degraded < pass_indirect < pass`）；
- 12：`receipt_not_current`——发放时间落在回执窗口之外，左闭右开，`issuedAt` 那一刻放行、`validUntil` 那一刻不放；
- 13：`credential_outlives_receipt`——`releasedAt + ttlSeconds` 超过 `validUntil`：凭证不得活得比它所依据的东西更久；
- 14：`revocation_list_digest_mismatch`——清单缺失或哈希不等于指名摘要；
- 15–17：`_malformed` / `_signature` / `_stale`——清单**按 `releasedAt` 判**，不是按别处的检查时刻；发放自带时钟；
- 18：`receipt_revoked`——当前清单点名了这份回执。

最微妙的是 5 排在 6 之前：凭证带了外人成员，必须报成 `credential_fields` 而不是笼统形状错，理由要能让依赖方知道破的是哪条规则。

**两条密码路径：** `cryptography 45.0.7` 30/30；`openssl 3.0.2` PEM 兜底 30/30。**对照：** 什么都接受的验器 30 条全错。**回归：** 发放代码进同一文件后，agent-card-receipt 套件仍 44/44——一个规范化器、两个套件、不漂移。

**位置：** 5 套件 / 235 条，全套件 62 套 / 2,963 条，覆盖约 7.9%。仍为同操作者自跑，外部节点计数 0。
