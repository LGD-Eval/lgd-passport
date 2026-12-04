# Replay handoff, one page — send, record, close

## Order to send, and why that order

1. **B — the corpus maintainer** (post as a comment on `probityai/agent-evidence-vectors#821`).
   Costs nothing but a comment, asks two one-line questions, and the thread already has six
   of my comments so it reads as continuation rather than solicitation.
2. **A — two or three peer engineers** who already read COSE/SCITT material. They are the
   likely first actual replays: four commands and three lines back.
3. **C — the adjacent author** who has run named external replays before. Highest prestige,
   lowest hit rate; send after A has an answer, so it is not the first thing anyone hears
   from this project.

Do not send all three the same hour. One replay from A makes C's message stronger and gives
A's report a second reader.

## Links

- release (kit r4, frozen expectations, matrix, one-page status):
  https://github.com/zhaoxinghua09-cell/lgd-passport/releases/tag/v2026.12.04-interop-cose
- replay invitation (public, addresses nobody):
  https://github.com/zhaoxinghua09-cell/lgd-passport/issues/4
- status log: https://github.com/zhaoxinghua09-cell/lgd-passport/issues/3
- upstream defect: https://github.com/probityai/agent-evidence-vectors/issues/821
- reader requirements: https://github.com/probityai/agent-evidence-vectors/issues/817
- paste-ready texts: `replay-asks/A-peer-engineer.md`, `B-corpus-maintainer.md`,
  `C-adjacent-author.md`

## Recording a reply — the fields, nothing more

```
date:
named:            yes (as they wrote it)  |  anonymous
environment:      OS, python, node versions
pinned:           asset sha256 + agent-evidence-vectors==0.39.0
verdict:          verify_frozen.py exit status + its one line
divergence:       layer + member ids, or "none"
consent_to_name:  true / false   (their words only; silence is false)
```

Then three places, in this order: append a dated `replays` line to
`STATUS_WEEK_20261204.md`; comment the same block on #4; add `external_replays: 1` to the
receipt with the block attached. Never upgrade the wording to "independently verified"
beyond what their message actually says.

## If a divergence comes back

That is a finding, not a failure of the ask. Reproduce it first in a clean directory with
their exact pinned versions. If it reproduces, the frozen file is wrong: add a correction
entry with the freeze that superseded it. If it does not, it is an environment difference
and belongs in the status log with their versions attached. Either way it is published
before it is explained.

## What is true today, for anything you write next

- external replays: 0; every number in the kit is one operator's dry run;
- breadth: two languages, admission contract only; the CCF profile line has about four;
- the single failing member is a corpus-side sign error filed upstream, not a reader gap;
- conformance mapping to RFC 9942/9943 is not done and not claimed;
- the freeze followed my own runs, so it proves the numbers were not moved after
  publication, not that they were unknown before the first run.

---

# 复跑交班，一页 — 发送、记录、收口

发送顺序与理由：先 B（在 #821 贴评论，代价最小、问的是两件一句话能答的事，且该线程已有我六条评论，读起来是延续不是推销）；再 A（两三位读 COSE 的同侪，最可能成为第一次真实复跑）；最后 C（做过具名复跑的那位，声望最高、命中率最低，等 A 有回音再发）。不要同一小时全发。

回复记录只填六栏：日期、是否具名（按对方原话）、环境、钉住版本、判定行、差异（层 + 成员 id 或 none）、是否同意具名（沉默即否）。随后三处落地：周报加一条带日期的 replays 行、#4 贴同一块、回执把 `external_replays` 加一并附块。措辞不得超出对方原话，不得升级成"独立验证"。

若回来的是差异：先按对方钉住的版本在干净目录复现；能复现即冻结文件错了，写更正条目并注明取代它的新冻结；不能复现则是环境差异，连同版本进状态日志。无论哪种，先发布，再解释。

今天仍是这些事实：外部复跑 0、广度两种语言且仅对准入、唯一失败是语料侧符号错、RFC 9942/9943 符合性未做不声称、冻结在自跑之后。
