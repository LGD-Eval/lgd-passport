# Interop status, one page — 2026-12-04

Everything below is a dry run: one operator, machines he controls. The count of unrelated
replays is 0, and no line here claims otherwise.

## What exists, with the numbers it actually has

| Item | Number | Where |
|---|---|---|
| `vectors` (AEE predicate) | 288 / 288 | `out_vectors.json` |
| `vectors-scitt-cose` (COSE carriage) | 26 / 27 | `out_scitt.json` |
| `vectors-admission` (policy-conditioned, Python) | 22 / 22 | `out_admission.json` |
| `vectors-admission` (same corpus, Node) | 22 / 22, differential 0 of 22 | `out_admission_node.json` |
| In-profile total | 336 / 337 | `matrix99_v3.csv` |
| Remaining failure | corpus-side exp sign error, +82,800 s | issue #821 |

Beyond in-profile: 96 out-of-profile suites carry 4,157 members, and 1,850 members have no
comparable decision from upstream. 77 of 99 `MANIFEST.json` files carry no `predicateType`,
covering 1,742 members — that is the evidence behind the fourth request in #817.

## What can be replayed today

- Kit `interop-kit-cose-r4.zip`, 56,103 B, sha256 `66e62e59…f7a6`, attached to release
  `v2026.12.04-interop-cose`; empty-directory replay reproduces the four layers above and
  exits 0 on the freeze check.
- `EXPECTATIONS_FROZEN.json`, sha256 `4ad20ebb…f820e`, timestamped by FreeTSA serial
  `0x0B087D1A` at `2026-12-04T05:13:34Z`, `openssl ts -verify` OK: per-suite totals, per-case
  digests, and the sha256 of all 16 kit files.
- `verify_frozen.py`: one command, compares a replay to the freeze and names the first
  divergence.
- `.github/workflows/kit-replay.yml`: ubuntu + windows matrix, any fork.

## Where this stands against the field, as published facts

- Receipt breadth: the CCF profile reports C++ emit and C++/Python verify, a Go verifier, and
  a Microsoft-internal C# verifier — roughly four languages. Ours is two, and only for the
  admission contract. Breadth is not a lead.
- Independent reproduction: a sibling effort records two named external replays with pinned
  revisions (GitHub Actions in the reviewer's own repository; a local macOS run), and states
  plainly that running published expectations is neither independent nor blind. We have zero.
- Not covered here: conformance mapping to RFC 9942/9943 registries. Not claimed, not done.

## What would change the picture, in order of leverage

1. Three unrelated replays against the freeze. Cost is people, not code.
2. A blind expectation set: expectations frozen before the author's own first run. This is a
   process change for the next corpus, not something that can be retrofitted to this one.
3. A third language (Go) on the admission contract, to reach three and stop.

## Open and unsent

- `lgd-passport#4` is the only public solicitation; `REPLAY_ASKS.md` holds three
  audience-tailored drafts, none of them sent to a named person.
- `probityai/agent-evidence-vectors#821` has no upstream reply; #817 likewise.
- Not done, by decision: Zenodo DOI, OpenTimestamps, GitHub artifact attestations, standing
  registration.

## Links

release: https://github.com/zhaoxinghua09-cell/lgd-passport/releases/tag/v2026.12.04-interop-cose
status log: https://github.com/zhaoxinghua09-cell/lgd-passport/issues/3
replay invitation: https://github.com/zhaoxinghua09-cell/lgd-passport/issues/4
upstream defect: https://github.com/probityai/agent-evidence-vectors/issues/821
reader requirements: https://github.com/probityai/agent-evidence-vectors/issues/817

---

# 互操作状态，一页 — 2026-12-04

以上每个数字都是干跑：一位操作者、他控制的机器。无关复跑计数为 0，本文不声称相反。

在 profile 内三套件：288/288、26/27、22/22（Python）、22/22（Node，逐成员差分 0/22），合计 336/337；唯一失败是语料侧 exp 符号错（+82,800 秒），已以 #821 提交上游。

profile 外仍有三笔账：96 套 4,157 例、上游无可比判词 1,850 例、77 套 `MANIFEST.json` 不带 `predicateType`（覆盖 1,742 例）——后者是 #817 第 4 条请求的实证。

今天可复跑的东西：包 r4（56,103 B，`66e62e59…f7a6`）；冻结文件（`4ad20ebb…f820e`，FreeTSA `0x0B087D1A`，`2026-12-04T05:13:34Z`，verify OK）；`verify_frozen.py` 一条命令判通过/不通过；双平台 CI 工作流。

与同行的位置，只写公开事实：CCF 那一支约四种语言，我们两种且仅对准入契约，广度不算领先；同族工作已有两次具名外部复跑并自陈"既不独立也不盲"，我们是 0；RFC 9942/9943 的符合性映射未做、也不声称。

要改变局面，按收益排序：三位无关复跑（成本是人不是代码）、下一次语料改成"先冻结再自己跑"的盲测流程、再加一门 Go 到三为止。

未发与未做：#4 是唯一公开征集，`REPLAY_ASKS.md` 三份草稿未发给任何具名者；#821、#817 无上游回复；Zenodo DOI、OTS、制品证明、站位登记按前议未做。
