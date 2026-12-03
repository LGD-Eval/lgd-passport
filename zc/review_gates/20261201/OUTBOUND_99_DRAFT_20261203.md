# Draft — upstream note (NOT SENT)

Status: drafted for the owner's approval. Nothing here has been posted, mailed or opened as an issue.
Per the standing rule, outward text needs the owner's explicit yes on this exact wording.

Target: `github.com/probityai/agent-evidence-vectors` — an issue, or a discussion if issues are closed.

---

## English (primary)

Subject: `0.39.0` corpus read independently — 37 new suites, happy to hand back the disagreements

Hello,

We maintain a small verification repository and have spent the last two days reading `agent-evidence-vectors==0.39.0` end to end.

What we did: for each of the 99 suites in the package, we wrote our own reader from the suite's rule text and compared its answer to the corpus' own `expected` — verdict, code or reason where one is published, and every reported dimension — member by member. 62 suites were read from `0.36.3` earlier; the 37 new ones were read after the 12-03 release of `0.39.0`. We did not import the package or call its reference readers.

What we found, in the form we would want if we were you:

- 4,261 cases, 4,314 members, and our answers agree with `expected` on every member. No `corpusDigest` of the 62 older suites changed, so the older answers did not have to be redone.
- Five places where our first reading was wrong and the corpus was right, kept in our notes: ambiguous-record coverage; base64url versus standard base64 in one envelope; `prev` being the hash of the whole line rather than the record; entry membership checked after kind validity in `revocation-list`; and a fractional threshold that must speak as `thresholds_invalid` rather than as a signature failure.
- Two suites — `dns-aid-sig-binding/v1` and `ocsf-decision/v1` — ship no Python reference reader. We judged those against the published rule text and your expected codes. If either of them has a reference elsewhere that we did not find, we would rather be corrected than keep a wrong reading.

What we are not claiming: that a corpus is an ecosystem; that agreement with `expected` is independent evidence; or that we are first. External replications of our own numbers are zero — every answer is ours.

The offer: if you want a third reading of any suite, our offline kit for the whole corpus is at `github.com/zhaoxinghua09-cell/lgd-passport`, release `v2026.12.03-outsider99` — 93 standalone readers, per-member rows, and a `RUN_99.md` that takes about ten minutes per suite. Answer one suite, send back the members where you differ, and we will publish the disagreement before the agreement.

Thanks for the corpus; the vector sets are unusually well built for exactly this exercise.

---

## 中文（对照）

主题：`0.39.0` 语料独立读了一遍 —— 新增 37 套，愿意把分歧交回

你好：

我们维护一个小的验证仓，过去两天把 `agent-evidence-vectors==0.39.0` 逐套读完。

做法：包内 99 套，每套按它自己的规则正文写一份独立读者，再把答案与该语料自己的 `expected` 比对 —— 判定、已公布的错误码或理由、以及它上报的每一个维度，逐成员比。62 套是早前读 `0.36.3` 的，37 套是 `0.39.0` 12 月 3 日发布后读的。我们没有 import 这个包，也没有调用它的参考读者。

结论按我们希望别人反馈给我们的样子写：

- 4,261 例、4,314 个成员，逐成员与 `expected` 一致。旧 62 套的 `corpusDigest` 一个没变，所以旧答案不必重做。
- 有五次我们第一遍读错、语料是对的，留在笔记里：歧义记录的覆盖；某信封里 base64url 与标准 base64 之别；`prev` 是整行的哈希而不是记录；`revocation-list` 里条目成员资格要排在种类有效性之后查；以及一个分数阈值该说 `thresholds_invalid` 而不是签名失败。
- 两套 —— `dns-aid-sig-binding/v1` 与 `ocsf-decision/v1` —— 没有 Python 参考读者。我们是照规则正文和你们公布的期望码判的。若它们另有一份我们没找到的参考，宁可被纠正，也不愿留一个错的读法。

我们不主张：语料等于生态；与 `expected` 一致就算独立证据；或者我们第一。我们自己数字的外部复现是零 —— 每一个答案都出自我方。

可以给的东西：若要第三份读法，全语料的离线套件在我们仓 `github.com/zhaoxinghua09-cell/lgd-passport` 的 `v2026.12.03-outsider99` 这个 Release 里 —— 93 个独立读者、逐成员行、以及一份每套约十分钟的 `RUN_99.md`。答一套，把你不同的成员发回，我们会先公布分歧，再公布一致。

谢谢这份语料；这批向量集正是为这种练习造的。

---

## Owner checklist before this goes anywhere

- [ ] approve this exact wording (or mark the sentences to cut)
- [ ] choose the channel: issue on the upstream repo / discussion / email to the maintainer / no send
- [ ] if sent, record it in the coordination ledger with `aitb_run` and `aitb_receipt`
