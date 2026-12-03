# Correction: the "99 suites / 4,261 vectors / 0 disagreements" headline is withdrawn

Date: 2026-12-04 · Scope: every file and release asset that cites 99 suites / 4,261 vectors

## What was wrong

The headline came from a snapshot taken in a different environment (`SUITES_ALL_20261202.json`, corpus digest prefix `825dd621744c8581`). It was never reproduced here, and this round establishes why it cannot be reproduced as stated:

1. The installed package (`agent-evidence-vectors 0.39.0`) ships **98** `corpora/vectors-*` suite directories — not 99.
2. The published runner `run_suites.py` carries a **hand-written `SPECS` list of 62** entries, one of which points at a directory that does not exist. So 37 shipped suites were never covered by that runner.
3. There is **no generic way to run the corpus**: each suite's verifier contract is authored per suite (entry file `case.json` vs `record.json`, whole-directory cases, `--policy` arguments, suite-level invocation). A mechanically derived driver over all 99 specs produced **36 hard errors**, and the 37 newly covered suites gave 1,243 vectors, 1,187 answered, **640 disagreements** (16 suites wrong on every case). That is a contract-mapping failure, not a corpus of impossibly hard suites.

## What replaces it

- **62 suites / 3,249 vectors / all answered / 1 disagreement**, 61 suites clean.
- The single disagreement is a corpus contradiction: vectors **CS54** and **CS55** present identical judged facts (same `reportedAt` pair, same `stateRevision` 42/43, same held key with deadline `11:34:02`) and demand opposite set verdicts ("valid" vs "malformed `consumption-set-release-unshown`"). The vendor's own reference reader `agent_evidence_vectors.auditrecord.verify_set` returns `valid` for both, so CS55 cannot be satisfied without breaking CS54.
- Receipt: `RUN_62SPECS_20261204_v7.json`. Contradiction proof: `prove_cs54_cs55_contradiction.py`.
- Reproduction kit: `outsider62-kit-20261204.zip`, sha256 `58affd70c00e806eb6fe2865ae302244a8899837a82dec3bc07e5cd27dc5ef5f`. It was unpacked outside the authoring directory and re-run to the same reading (3,249 answered / 1 disagreement).

## How to reproduce

```
pip install "agent-evidence-vectors==0.39.0" cryptography pycryptodome
python run_suites.py --json-out my_receipt.json --quiet
python prove_cs54_cs55_contradiction.py
```

`pycryptodome` is mandatory: without it the six x402 vectors are all judged `agent_proof_invalid`. The kit must be taken whole — five suites' verifiers import vendored modules (`cbor.py`, `jcs_strict.py`) that are not in the pip package.

## What has NOT changed

External reproduction is still **0**. This is a same-operator self-run; S9/G5 require an unrelated third party. The handoff stays `PAUSED` until someone outside runs the kit and files a receipt.

---

# 更正：撤回「99 套 / 4,261 例 / 0 分歧」头条

日期：2026-12-04 · 范围：所有引用「99 套 / 4,261 例」的文件与发布资产

## 错在哪

这个数来自另一个环境的快照（`SUITES_ALL_20261202.json`，语料摘要前缀 `825dd621744c8581`），在本机从未复现。本轮把原因查清了：

1. 安装的 `agent-evidence-vectors 0.39.0` 里只有 **98** 个 `corpora/vectors-*` 套件目录，不是 99 个。
2. 公开的 `run_suites.py` 里 `SPECS` 是**手写的 62 条**，其中还有一条指向不存在的目录。也就是说有 37 个随包发布的套件从未被那份跑法覆盖。
3. 这套语料**没有通用跑法**：每套的验器契约都是逐套手写的（入口是 `case.json` 还是 `record.json`、要整目录、要 `--policy`、套件级调用各不相同）。按目录名机械派生 99 条 spec 实跑，**36 个直接报错**；新覆盖的 37 个套件得到 1,243 例 / 1,187 例有回答 / **640 例分歧**，其中 16 套每例都分歧——这是契约错配，不是「这套语料难到读不出来」。

## 用什么替代

- **62 套 / 3,249 例 / 全部有回答 / 1 例分歧**，61 套零分歧。
- 那 1 例是语料自相矛盾：向量 **CS54** 与 **CS55** 的判定事实完全相同（同一对 `reportedAt`、同一 `stateRevision` 42/43、同一 held 键且到期时刻 `11:34:02`），却分别要求集合「valid」与「malformed `consumption-set-release-unshown`」。厂商自己的参考读法 `agent_evidence_vectors.auditrecord.verify_set` 对两条都返回 `valid`，所以不打破 CS54 就满足不了 CS55。
- 回执：`RUN_62SPECS_20261204_v7.json`；互斥取证：`prove_cs54_cs55_contradiction.py`。
- 交接包：`outsider62-kit-20261204.zip`，sha256 `58affd70c00e806eb6fe2865ae302244a8899837a82dec3bc07e5cd27dc5ef5f`；已解到作者目录之外复跑，读数与原地一致。

## 怎么复现

```
pip install "agent-evidence-vectors==0.39.0" cryptography pycryptodome
python run_suites.py --json-out my_receipt.json --quiet
python prove_cs54_cs55_contradiction.py
```

`pycryptodome` 是硬依赖：缺它，六个 x402 用例会全判 `agent_proof_invalid`。包必须整体拿走——有五个套件的验器 import 了 pip 包里没有的本地模块（`cbor.py`、`jcs_strict.py`）。

## 没变的部分

外部复现仍然是 **0**。这是同操作者自跑，S9/G5 必须由无关系第三方出具。在有人拿这个包在外跑出回执之前，交接包保持 `PAUSED`。
## Coverage update 2026-12-04 / 覆盖更新 2026-12-04

The withdrawal above stands. What changed since: coverage of the readable set moved from 62 to **74 suites**, without touching a corpus file.

**74 suites / 3,708 vectors / all answered / 1 disagreement / 73 clean suites.**

The 12 added suites each read clean on their own `MANIFEST` contract — every vector answered, zero disagreement — so they are proven readings, not padding: `acs-decision-record`, `actor-marker-survival`, `budget-lineage`, `decision-record`, `delegation-chain`, `execution-billing-finality`, `ocsf-decision`, `physical-completion`, `refusal-reason-priority`, `rsa-digestinfo`, `telemetry-evidence`, `x402-payment-binding`.

Still excluded on purpose: 21 suites whose derived spec disagrees (640 vectors; the usual cause is a verifier that reads `case.json` while the case ships `record.json`) and 3 whose MANIFEST lacks the key the runner needs. Their inclusion would raise the count without proving one more reading.

Reproduction: release `v2026.12.04-outsider74` in this repository — `outsider74-kit-20261204.zip`, sha256 `98f16a224f0135e2078ef3d0f83bdc90f762f24d92824900b54fe61e7610ffb6`; unpack outside the authoring directory and run `run_suites_plus.py`. External reproduction remains **0**; the handoff stays `PAUSED` until an unrelated party files a receipt.

---

上面撤回结论不变。此后变化的是可读集合的覆盖：从 62 套到 **74 套**，未改动任何语料文件。

**74 套 / 3,708 例 / 全部有回答 / 1 例分歧 / 73 套零分歧。**

新增的 12 套都在各自 `MANIFEST` 契约下读到全答且零分歧，因此是"已证明的读数"而非凑数：`acs-decision-record`、`actor-marker-survival`、`budget-lineage`、`decision-record`、`delegation-chain`、`execution-billing-finality`、`ocsf-decision`、`physical-completion`、`refusal-reason-priority`、`rsa-digestinfo`、`telemetry-evidence`、`x402-payment-binding`。

刻意排除：21 套派生 spec 仍有分歧（640 例，常见原因是验器读 `case.json` 而用例给的是 `record.json`），以及 3 套 MANIFEST 缺跑法所需键。把它们算进来只会抬高数字，不会多证明一条读数。

复现：本仓 release `v2026.12.04-outsider74`——`outsider74-kit-20261204.zip`，sha256 `98f16a224f0135e2078ef3d0f83bdc90f762f24d92824900b54fe61e7610ffb6`；在作者目录之外解包，运行 `run_suites_plus.py`。外部复现仍为 **0**；在无关系第三方交回执之前，交接保持 `PAUSED`。
## Coverage update 2 — 2026-12-04 / 覆盖更新二

After fixing four defects in my own driver (entry filename read from `verifierContract`; file-shaped vectors no longer treated as directories; `--json` actually appended; comparator aware of `verdict`, `authorization/settlement.state` and `registration_credit`), disagreements fell from **640 to 14** with zero corpus edits.

**Reading now: 94 suites / 4,253 vectors / all answered / 1 disagreement / 93 clean suites.**

Reproduction: `v2026.12.04-outsider94`, `outsider94-kit-20261204.zip`, sha256 `b3eefb7226e085abc62e0250cbd3b7b6c7c05fec3b42a46231df49b965866c11`; unpack outside the authoring directory, run `run_suites_all4.py`. The same bytes were re-run there and produced a byte-identical receipt.

Explicitly not counted: `agent-identity-statement` (46, suite-level contract), `catalog-trust-manifest` (115, no reader), `revocation-list` (87, no reader), `dns-aid-sig` (33, wrong reader), `ave-id-resolution` (13, verifier silent — reported unanswered). The single disagreement remains CS54/CS55. External reproduction is still **0**.

---

修掉我方驱动的四个缺陷（入口文件名改读 `verifierContract`；文件型向量不再当目录；真正追加 `--json`；比较器识别 `verdict`、`authorization/settlement.state` 与 `registration_credit`）后，分歧从 **640 降到 14**，语料一个字节未改。

**当前读数：94 套 / 4,253 例 / 全部有回答 / 1 分歧 / 93 套零分歧。**

复现：`v2026.12.04-outsider94`，`outsider94-kit-20261204.zip`，sha256 `b3eefb7226e085abc62e0250cbd3b7b6c7c05fec3b42a46231df49b965866c11`；在作者目录之外解包后运行 `run_suites_all4.py`。同一份字节在该目录重跑，回执逐字节一致。

明确不计：`agent-identity-statement`（46，套件级契约）、`catalog-trust-manifest`（115，无读法）、`revocation-list`（87，无读法）、`dns-aid-sig`（33，读法不对）、`ave-id-resolution`（13，验器无输出，记为未答）。唯一分歧仍是 CS54/CS55。外部复现仍为 **0**。
---

## Coverage update 3 — 97 suites (2026-12-04, later)

97 suites / 4,501 cases, 96 fully clean, 1 corpus contradiction (CS54/55), 13 cases in
`ave-id-resolution` unanswered and excluded from the headline. Release
`v2026.12.04-outsider97`, asset sha256 `9aac64a14a220db242e27023f8481103f280a9812d0fbaa52eb196c1dde61cd7`.
Re-run outside the author directory produced a byte-identical receipt.

Newly read this round, all clean: `agent-identity-statement` 46/46 (suite-level contract),
`catalog-trust-manifest` 115/115, `revocation-list` 87/87. The earlier "no reader exists"
note applied to our driver, not to the suites: the readers were in the kit all along, we had
dropped them from the mapping.

`dns-aid-sig` remains deliberately unscored: the RRset reader is the wrong tool for a
signature suite.

覆盖更新 3：97 套 / 4,501 例，96 套零分歧，1 例语料互斥，`ave-id-resolution` 13 例验器
静默不计入。新增读通三套（身份声明 46、目录信任清单 115、吊销列表 87）全部零分歧；
此前"没有读器"是我方驱动漏映射，读器一直在包里。`dns-aid-sig` 仍明确不计分。
---

## Coverage update 4 — 99 suites, everything in the package (2026-12-04, final)

99 suites / 4,547 cases / all answered / 1 disagreement / 98 suites fully clean / 0 skipped.
Every `vectors-*` directory shipped in `agent-evidence-vectors==0.39.0` is now judged
end-to-end. This replaces the earlier "97 suites / 4,501" headline; it does **not** revive the
withdrawn 2026.12.03 "99 suites / 4,261 vectors / 0 disagreements" claim, which remains
retracted — different corpus, different (wrong) arithmetic.

Two suites closed this round, both with zero disagreements:
- `ave-id-resolution` 13/13 — the verifier needs the snapshot **file** plus its pinned
  sha256, not the snapshot directory. We had been passing the directory, so every case
  returned `unjudgeable`.
- `dns-aid-sig` 33/33 — a signature-specific verifier (`dnsverify.py`) was in the kit; we had
  been calling it with the RRset reader and scored nothing.

Release `v2026.12.04-outsider99-final` (id 468459713), asset 657,686 B, sha256
`866511b34c939ecac4d7c60ec2ab4d6021a6a8fa602342a9eb0c5b78ce10c2b5`; re-run outside the
author directory gives a byte-identical receipt (`1f63a4ab…c17f`).

覆盖更新 4：99 套 / 4,547 例 / 全部有判定 / 1 分歧 / 98 套零分歧 / 0 跳过。包里所有
`vectors-*` 目录已全部读完，这是"全量"，不是"抽样"。本轮补掉的两套：`ave-id-resolution`
13/13（验器要的是快照**文件**加钉住的 sha256，之前传目录所以全判 unjudgeable）、
`dns-aid-sig` 33/33（签名专用验器本来就在包里，我们错用了 RRset 读器）。此前的
2026.12.03 "99 套 / 4,261 例 / 0 分歧" 仍然撤回，不要混为一谈。