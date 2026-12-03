# Diagnosis of the 37 uncovered suites: the driver was wrong, not the readers

Date: 2026-12-04 · Package `agent-evidence-vectors 0.39.0` · Same-operator run

## What this is, and is not

This is **not** a new headline reading. The published, verified reading stays **74 suites / 3,708 vectors / 1 disagreement** (`v2026.12.04-outsider74`). What follows is the engineering result of chasing the 21 suites that disagreed in the first mechanical attempt: three defects in my own driver, and what remains after fixing two of them.

## The three driver defects

1. **Entry file assumed, not read.** The driver handed every case `record.json` while several contracts say `case.json`. Result: 16 suites wrong on every vector.
2. **Vector shape misread.** When `vectors[i].path` names a file (`.../record.json`), the driver treated it as a directory and joined an entry name onto it. The verifier then received a path that does not exist.
3. **JSON flag never appended.** The published `run_case_verifier` takes `use_json=True` but never adds `--json`; verifiers that print JSON only on request returned human text, which the driver scored as silent.

Fixes 1 and 2 are in `run_suites_all3.py` in this directory; fix 3 is applied there too, with a retry without the flag when a verifier rejects it.

## Where that lands

| Pass | Suites attempted | Answered | Disagreements | Note |
|---|---|---|---|---|
| Published reading (v7/v10) | 74 | 3,708 / 3,708 | 1 | hand-written specs + 12 clean derived |
| Contract-driven, entry read | 97 | 4,219 / 4,290 | 180 | 88 clean; arm 2+3 not yet fixed |
| File-or-dir + `--json` | 96 | 4,184 / 4,286 | 58 | 86 fully clean; **640 → 58** |

## What still fails, and why

- `vectors-agent-registration-classification` (24/24). Its `expected` blocks carry **no `decision` key** — only `reason` and `registration_credit`. Our comparator compares `decision`, so every vector scores wrong even though the verifier's `reason` and credit match. Needs an expected-shape comparator, not a reader fix.
- `vectors-dns-aid-sig-v01` (33/33). Verifier exits 0 with nothing on stdout for every case; invocation shape not resolved yet.
- `vectors-x402-payment-binding` (15 of 21 unanswered). Same signature: exit 0 or 2, no parsable body.
- `vectors-agent-audit-record` (1/259). The known CS54/CS55 corpus contradiction, unchanged.

Three suites were skipped rather than guessed: `vectors-agent-identity-statement` (contract wants `verifier <suite> <case-dir> --json`), `vectors-catalog-trust-manifest` and `vectors-revocation-list` (no reader for them in this workspace).

## Honest status

Fixing my own driver moved a number; it did not produce a new proven reading. Until those three suites are resolved and the whole set re-runs clean outside this directory, the only defensible headline remains the 74-suite one already published. External reproduction is still **0**.

---

# 37 个未覆盖套件的诊断：错在跑法，不在读法

日期 2026-12-04 · 包 `agent-evidence-vectors 0.39.0` · 同操作者自跑

## 这是什么，不是什么

这**不是**新口径。已发布并验证过的读数仍是 **74 套 / 3,708 例 / 1 分歧**（`v2026.12.04-outsider74`）。以下是追查那 21 个分歧套件的结果：我方驱动脚本的三个缺陷，以及修掉两个之后剩下的东西。

## 三个驱动缺陷

1. **入口文件名靠猜。** 一律给 `record.json`，而多个契约写的是 `case.json`——直接导致 16 套每例都错。
2. **用例形状误判。** 当 `vectors[i].path` 指向的是文件（`.../record.json`）时，仍把它当目录再拼入口名，验器收到的是不存在的路径。
3. **`--json` 从未加。** 公开的 `run_case_verifier` 虽有 `use_json=True`，却从不追加 `--json`；只在被要求时才输出 JSON 的验器于是吐出人类文本，被判为"无回答"。

前两个缺陷修在 `run_suites_all3.py`（本目录），第三个也一并处理，并对拒绝该参数的验器做无参重试。

## 落到什么数

| 轮次 | 尝试套件 | 有回答 | 分歧 | 说明 |
|---|---|---|---|---|
| 已发布读数 | 74 | 3,708 / 3,708 | 1 | 手写清单 + 12 套干净的派生 |
| 按契约选入口 | 97 | 4,219 / 4,290 | 180 | 88 套干净；后两个缺陷未修 |
| 文件/目录分明 + `--json` | 96 | 4,184 / 4,286 | 58 | 86 套全干净；**640 → 58** |

## 仍失败的，和原因

- `vectors-agent-registration-classification`（24/24）。它的 `expected` **没有 `decision` 键**，只有 `reason` 与 `registration_credit`；我方比较器固定比 `decision`，所以每例都记错，尽管 `reason` 和信用判定其实都对。要修的是比较器，不是验器。
- `vectors-dns-aid-sig-v01`（33/33）。每例 exit 0 但 stdout 空，调用形状尚未确定。
- `vectors-x402-payment-binding`（21 例中 15 例无回答）。同样 exit 0 或 2、无可解析正文。
- `vectors-agent-audit-record`（1/259）。仍是已知的 CS54/CS55 语料互斥，未变。

另有 3 套明确跳过而非硬猜：`vectors-agent-identity-statement`（契约要 `verifier <suite> <case-dir> --json`）、`vectors-catalog-trust-manifest` 与 `vectors-revocation-list`（本工作区没有对应读法）。

## 诚实状态

修我自己的脚本会把数字改小，但不会自动多出一条已证明的读数。在这三套解决、且整套在本目录之外重新跑干净之前，唯一站得住的口径仍是已发布的 74 套。外部复现依旧为 **0**。
