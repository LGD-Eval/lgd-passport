# 对手的锚流语料：34 条逐条离线复跑，并定位到一行代码

Tag: `anchors-corpus-20261202`. 件：`anchors_corpus_runner.py`、`ANCHORS_CORPUS_20261202.json`、本篇。

## 1. 跑的是谁的什么

- 被测工具：`aos-standard/catalog` 的 `anchors_verify.py`，**pin 在 tag `anchors-verify-v0.4`、commit `44c40ba`**，单文件 36,625 B，sha256 前缀 `562490bdb8d2b8f2`，标准库、零依赖。
- 语料：`vectors-anchor-stream`，34 条（13 accept / 21 reject），带 vendored 规范文本（`specDigest` `bf7245d2…`）。
- 它验的东西和我们同域：一条只追加的 `ANCHORS.jsonl` + 行级 SHA-256 sidecar + 前缀位置绑定，比对 witness 平台上的字节。

## 2. 怎么能离线跑

它只会去 `raw.githubusercontent.com` 拉 witness，没有注入开关。但语料把"运行期间 witness 平台应当返回的字节"钉在 `witness/<id>.json`（`activeWitness` / `byRef` / `defaultBranch`）。

`anchors_corpus_runner.py` 只替换 `fetch_url`（**从哪拿字节**），判据逻辑一行没动，再逐条喂 `file://` 的 stream 与 sidecar，按 `INDEX.md` 的期望表打分。它的自测先跑过：`--self-test` 全 PASS。

## 3. 结果

| 期望 vs 实得 | 条数 |
| --- | --- |
| 判词一致 | 12 |
| 期望 FAILED、实得 PARTIAL（exit 3） | 19 |
| 期望 PARTIAL、实得 FAILED | 1 |
| 期望 OK、实得 PARTIAL | 1 |

按条件看（`MANIFEST.json` 的 `basis` 与 `adoptedUpstreamAt`）：

| 条件 | 依据 | 上游采纳于 | 一致 / 不符 |
| --- | --- | --- | --- |
| ans-c-1 行摘要覆盖存储字节 | as-vendored | **v0.5** | 1 / 9 |
| ans-c-2 末行终止符是流的一部分 | as-vendored | 未标 | 2 / 2 |
| ans-c-3 sidecar 覆盖每一行 | proposed | 未标 | 1 / 2 |
| ans-c-4 成功结果可达 | proposed | v0.7 | 1 / 1 |
| ans-c-5 witness commit 须在默认分支历史上 | proposed | v0.7 | 1 / 1 |
| ans-c-6 边界事件行不得带记录字段 | proposed | v0.9 | 1 / 1 |
| ans-c-7 未知 rule_version 一律 fail closed | proposed | v0.8 | 2 / 2 |
| ans-c-8 声明为整数的字段拒收 JSON 布尔 | proposed | v0.9 | 2 / 1 |
| ans-c-9 位置绑定必须写明 witness 仓 | proposed | 未标 | 1 / 1 |
| ans-c-10 判词是所 pin 工件的函数 | proposed | 未标 | 1 / 1 |

## 4. 两条分开的结论，别混

**（一）19 条 PARTIAL 不能当作"他们的工具失格"。** 那份 `MANIFEST.json` 自己写着：10 个条件里 8 个是语料**提出的修正**，5 个的采纳点在 v0.5–v0.10，全部**晚于**被 pin 的 v0.4。换句话说，拿这份语料去打 v0.4，本来就会大面积对不上——这是语料的时间位置决定的，不是判词撒谎。谁要是引用"34 条只过 12 条"去证对方不行，那是把语料的定位读错了。

**（二）有一条是我能指到代码行的真问题。** `ans-c-2` 说"末行有没有终止符是两个不同的流"，`basis` 标 `as-vendored`（规范原文已要求）。而 v0.4 的 `bytes_to_lines()`（`anchors_verify.py` 第 77–87 行）对**没有终止符的末行**会补一个 `\n` 再算摘要：

- 成员 `v25a148d9df730b88`：文件末尾确实**没有**换行；
- 它的 sidecar 末条摘要 = `sha256(末行 + "\n")` —— 实测成立，`sha256(末行)` 不成立；
- 于是 v0.4 把"无终止符"的流当成"有终止符"的流，摘要全过，判 PARTIAL。

这不是从判词反推，是遍历行把哈希对出来的。一句 `elif raw.strip(): lines.append(raw + "\n")` 把两种流抹成了一种。

## 5. 对我们自己有用的三点

1. **判词不是证据，停止分支才是。** 这份语料的整个设计就是这句话：一个验器可能从"守卫"而不是"检查"走到正确判词。我们的 `SELF_CHECK_OK` 也该带"走到了哪条分支"，否则同病。
2. **五档判词值得抄。** OK / PARTIAL / UNATTESTED / UNPINNED / FAILED，各自独立 exit code，且明文写"不许把 PARTIAL/UNATTESTED/UNPINNED 当 OK"。我们的 `one_check` 目前是二元（OK / REFUSE），缺"验了但没验全"这一档。
3. **他们的自限写得很硬。** 明写不做签名、不做等价分叉归因、tip 未绑定即不可检测——这三条我们恰好有（检查点、SET 验签、Rekor 包含证明）。这是我们能站住的地方。

## 6. 口径

本机跑，`run_by: same operator`；不增加外部节点与对端实跑计数；不改对方的仓、不提 PR。对 `anchors_verify.py` 的判断仅限 pin 的 v0.4 与这 34 条，不外推到 v0.7/v0.10。
