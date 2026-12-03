# An invitation with a check attached (2026-12-03)

Everything below takes about six minutes on a machine that has Python 3.9+ and network access. It asks you to run one command, and it tells you exactly what we will do with what you send back.

## The claim you would be testing

At commit `c764aa33501071b22b7427e4a1c30de4a959a6d0`, our verifiers answer the 62 conformance suites published in `agent-evidence-vectors==0.36.3` — 2,963 distinct cases, 3,016 answers — and disagree with the corpus author's expected verdict **zero** times. That number was produced by us, on our machines. It is the whole claim, and it is falsifiable.

## What we are asking

```bash
mkdir outsider62 && cd outsider62
curl -sSL -o outsider62_run.sh \
  https://raw.githubusercontent.com/zhaoxinghua09-cell/lgd-passport/62c385348d2e359265785b3e65b7d169143cc20d/zc/review_gates/20261201/outsider62_run.sh
bash outsider62_run.sh
```

On Windows: `Invoke-WebRequest` the same path with `outsider62_run.ps1`, then `pwsh outsider62_run.ps1`.

Download the script from commit `62c38534` (it was published after the run it checks); inside, it pins the commit under test, `c764aa33`. The script does four things and nothing else: installs the pinned corpus package, downloads this repository at that pinned commit, runs `run_suites.py --quiet`, and writes `external62_result.json` containing your host, your Python, the totals, and the SHA-256 of the aggregator you produced. **It sends nothing anywhere.** It contains no telemetry, no callback, and does not read any file of ours outside the public repository.

## What you send back

- `external62_result.json`, with three fields **you** fill: `runner`, `affiliation`, `independent_of_author`. We never fill these.
- Optionally `SUITES_ALL_20261202.json` — the aggregator your run produced. This is what makes the per-member comparison possible; without it, only your summary line can be checked, and we will say so.

## What we do with it

`outsider62_check.py` runs five checks and prints one of three verdicts:

| check | question |
|---|---|
| C1 | are `runner` / `affiliation` filled, and is independence declared? (missing → `INCOMPLETE`, not a pass) |
| C2 | was it run at the pinned commit? |
| C3 | do the totals match — 3,016 / 3,016 / 0, 62 suites? |
| C4 | does every suite's `answered` / `disagreements` match? |
| C5 | if the aggregator is attached: does its digest match, and are all 62 suite blocks deep-equal to ours? |

- **PASS** — you become external node #1. We publish the verdict JSON, and your host fingerprint, next to this page. That single fact changes the claim from "we reproduced it twice" to "someone unrelated reproduced it".
- **FAIL** — we publish the first divergent suite and its key-level diff, and we stop saying the number reproduces. A failure here is more useful to us than a pass.

## The honest limits, stated before you run

1. **C1 is an attestation, not a proof.** We cannot cryptographically prove you are unrelated to us; the field is your word plus a host fingerprint that differs from ours. What it buys is that the claim stops resting only on our own machines.
2. **A pass does not mean you endorse us,** and we will not name you unless you tell us we may.
3. **A pass does not mean the corpus covers an ecosystem.** It means 2,963 published cases were answered the same way on a machine that is not ours. The boundary sentence in the README stays.
4. **A pass does not validate the verifiers' design** — only that their judgments are reproducible from the pinned bytes.

## Disclosure: the kit has been run once, by us

On 2026-12-03 the author ran the kit end to end on a Linux cloud host, Python 3.12.11: 3,016/3,016, 0 disagreements, aggregator 754,827 B `825DD621744C8581`. The check then returned PASS with all five checks green — with `independent_of_author` set true **only to exercise C1**, and with the runner field honestly reading that it was the author. That run is recorded as `OUTSIDER62_DRYRUN_20261203.json` and is **a self-run**: it proves the kit works, not that anyone else has run it. External node count remains **0** until a file arrives that we did not produce.

---

# 一份附带判法的邀请（2026-12-03）

下面全部做完大约六分钟，需要一台有 Python 3.9+ 和联网的机器。它请你跑一条命令，并明确告诉你：你交回来的东西我们会怎么判。

## 你要检验的那句话

在提交 `c764aa33501071b22b7427e4a1c30de4a959a6d0`，我们的验器回答 `agent-evidence-vectors==0.36.3` 发布的 62 套一致性语料 —— 2,963 个不同判例、3,016 个答案 —— 与语料作者给出的期望判词**零分歧**。这个数是我们在自己的机器上跑出来的。它就是全部主张，而且可以被推翻。

## 我们请你做什么

```bash
mkdir outsider62 && cd outsider62
curl -sSL -o outsider62_run.sh \
  https://raw.githubusercontent.com/zhaoxinghua09-cell/lgd-passport/62c385348d2e359265785b3e65b7d169143cc20d/zc/review_gates/20261201/outsider62_run.sh
bash outsider62_run.sh
```

Windows 上把同一路径换成 `outsider62_run.ps1` 下载，再执行 `pwsh outsider62_run.ps1`。

脚本从提交 `62c38534` 取（它发布在它要检验的那次运行之后）；脚本内部钉的是被检验的提交 `c764aa33`。它只做四件事：装钉版语料包、下载本仓钉版提交、跑 `run_suites.py --quiet`、写出 `external62_result.json`（含你的主机、你的 Python、总计、你产出的聚合件 SHA-256）。**它不向任何地方发送数据**：没有遥测、没有回调，除公开仓库外不读我们任何文件。

## 你交回什么

- `external62_result.json`，其中三个字段由**你**填：`runner`、`affiliation`、`independent_of_author`。我们不代填。
- 可选：你跑出来的 `SUITES_ALL_20261202.json`。有它才能逐成员比对；没有它只能核你那行汇总，我们会在判词里写明这一点。

## 我们怎么判

`outsider62_check.py` 跑五项检查，给出三种结论之一：

| 检查 | 问什么 |
|---|---|
| C1 | `runner`/`affiliation` 是否填了、独立性是否声明？缺了就是 `INCOMPLETE`，不算通过 |
| C2 | 是否在钉版提交上跑的 |
| C3 | 总计是否对得上 —— 3,016 / 3,016 / 0、62 套 |
| C4 | 每一套的 `answered`/`disagreements` 是否对得上 |
| C5 | 若附了聚合件：摘要是否一致，62 个套件块是否与我们深度相等 |

- **PASS** —— 你成为外部节点 #1。我们把判词 JSON 和你的主机指纹发在页面旁。这一件事就把口径从「我们自己复现了两次」改成「无关的人复现了」。
- **FAIL** —— 我们公布第一个出现分歧的套件和它的键级差异，并停止说这个数复现。对我们来说，失败比通过更有用。

## 跑之前就把边界讲清楚

1. **C1 是自述，不是证明。** 我们无法用密码学证明你与我们无关；它靠的是你的填写加一个与我们不同的主机指纹。它买到的是：这个主张不再只压在我们自己的机器上。
2. **PASS 不等于你为我们背书**，未经你同意我们不会写你的名字。
3. **PASS 不等于语料覆盖了某个生态。** 它只说明 2,963 个已发布判例在一台不是我们的机器上得到了同样的判词。README 里的边界句不改。
4. **PASS 不校验验器的设计**，只校验它们的判词能从钉住的字节里复现出来。

## 交代：这套包被跑过一次，是我们自己跑的

作者在 Linux 云主机、Python 3.12.11 上把整套跑通：3,016/3,016、0 分歧，聚合件 754,827 B `825DD621744C8581`。随后 `outsider62_check.py` 五项全绿 —— 其中 `independent_of_author` **只是为了走通 C1 才置 true**，runner 字段如实写的是作者本人。这次运行记为 `OUTSIDER62_DRYRUN_20261203.json`，**属于自跑**：它证明这套包能用，不证明有别人跑过。在出现一份不是我们产出的回传之前，外部节点计数仍是 **0**。
