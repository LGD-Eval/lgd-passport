# Replay this kit in ten minutes, and get your name on the record

## Why this exists

Every number in this kit was produced by one operator, on machines that operator
controls. That is a dry run, not a measurement: nothing here can be called
independently reproduced until someone unrelated runs it and reports what they saw.

The expectations are frozen and timestamped before this invitation was published
(`EXPECTATIONS_FROZEN.json`, RFC 3161 token `expectations.tsr`, FreeTSA serial
`0x0B087BF3`). So a replay is not a negotiation: you reproduce the frozen numbers,
or you produce a difference that the freeze has already documented the shape of.

## What to run

Either the workflow, or four commands.

Workflow: fork `zhaoxinghua09-cell/lgd-passport`, enable Actions, run
`kit-replay` (workflow_dispatch). It takes a pinned release asset, checks its
hashes, installs `agent-evidence-vectors==0.39.0`, scores three corpora, and
compares every number to the frozen file. Green or red is the report.

Commands:

```
curl -LO https://github.com/zhaoxinghua09-cell/lgd-passport/releases/download/v2026.12.04-interop-cose/interop-kit-cose-r4.zip
unzip interop-kit-cose-r4.zip && cd interop-kit-cose
sha256sum -c SHA256SUMS
pip install agent-evidence-vectors==0.39.0 -r requirements.txt
bash run.sh                      # or: pwsh run.ps1
python verify_frozen.py --from-reports .
```

## What counts as a result

Three lines, no interpretation needed:

1. `verify_frozen.py` exit status and its one-line verdict;
2. your OS, Python and Node versions;
3. any layer where the numbers differ, with the member ids.

A difference is the interesting outcome. It means either the frozen file is wrong
or the kit does not reproduce across environments, and both are findings I would
rather hear from you than discover later.

## What I will record, and only with your word

If you send the three lines above and say you want to be named, the record reads
exactly: name, date, environment, pinned revisions, and per-layer numbers — nothing
about your employer, your accounts, or anything you did not write. If you prefer to
stay anonymous, the record says "an unrelated operator, anonymous, date, environment".

The one thing I will never do is call my own run independent. Two named external
replays with pinned revisions is the standard this is aiming at, and the current
count is zero.

## Contact

Open an issue on `zhaoxinghua09-cell/lgd-passport` titled `replay: <your name or
anonymous>`, or comment on `probityai/agent-evidence-vectors#821`.

---

# 十分钟复跑这个包，把你的名字写进记录

本包里每一个数字都出自同一个操作者、同一批他控制的机器。那是干跑，不是测量：在无关的人跑过并报告所见之前，这里的任何东西都不能称为"独立复现"。

期望值在本邀请发布之前已冻结并加时间戳（`EXPECTATIONS_FROZEN.json`，RFC 3161 令牌 `expectations.tsr`，FreeTSA 序列号 `0x0B087BF3`）。所以复跑不是议价：你要么复现冻结的数字，要么产出一处冻结文件已经写明形状的差异。

复跑方式两种：fork 仓库跑 `kit-replay` 工作流，或四条命令（见上）。交付就三行：`verify_frozen.py` 的退出码与结论、你的系统与 Python/Node 版本、任何数值不一致的层与成员 id。

差异才是值得看的结果——要么冻结文件错了，要么这个包跨环境不可复现，两种我都宁愿先听你说。

具名只在你同意时记：姓名、日期、环境、钉住的版本、逐层数字，不写你的雇主、账号或任何你没写过的东西；你也可以记成"一位无关操作者，匿名"。

我唯一不会做的事，是把自己跑出来的结果称作独立。目标是两次具名、钉版本的外部复跑，现在的计数是 0。
