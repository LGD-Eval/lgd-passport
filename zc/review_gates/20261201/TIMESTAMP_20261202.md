# External timestamp — submission record (OpenTimestamps)

Date of submission: 2026-12-02, 04:57 UTC.
Stamped file: `mlog_head_20261202d.json`
File sha256: `61eb56f78829addb2b5073058498e3411e73747761bde140b7756f28e344f228`
Tree head inside that file: size 15, root `2e7eb7cb284aac3e5d4d320e739a671f09b464a06431f3565d9bf655f65f7ce1`
Proof file: `mlog_head_20261202d.json.ots` (669 bytes, sha256 `085ec37d47501d5e…`)

## What this is

The hash of the tree head was submitted to four public OpenTimestamps calendars. Each calendar returns a signed promise that this digest existed at or before its own clock time. Once the enclosing Bitcoin block is mined and the proof is upgraded, the timestamp no longer depends on any calendar's honesty — it depends on Bitcoin's chain.

Status right now: **submitted and accepted, pending Bitcoin confirmation.** `ots upgrade` is the step that would make it a completed anchor; it needs a mined block and was not run here.

Calendars that accepted the submission (from `ots info`):

```
Calendar https://alice.btc.calendar.opentimestamps.org: Pending confirmation in Bitcoin blockchain
Calendar https://btc.calendar.catallaxy.com: Pending confirmation in Bitcoin blockchain
Calendar https://finney.calendar.eternitywall.com: Pending confirmation in Bitcoin blockchain
```

## What this does and does not prove

- It proves **I did not choose this head after the fact**: the digest was handed to parties outside this project, and their replies are signed.
- It does **not** prove the contents of the log are true, that the gates pass, or that anyone independent reviewed anything. A timestamp anchors a byte string, not a claim.
- It is **not yet** warp-resistant: while pending, the evidence rests on the calendars' signatures, and a calendar could in principle backdate. That is exactly why the proof needs the Bitcoin upgrade before it would be counted as an external time anchor.
- Because of that, `STATUS_20261202.md` still says **0 external time anchors**. This file is a submission record, not a completed anchor, and I am not going to relabel it.

## How to re-check later

```
python anchor_check.py --dir .                    # hash match + attestation count + status
ots upgrade mlog_head_20261202d.json.ots          # needs network + a mined block
ots verify  mlog_head_20261202d.json.ots          # becomes "Bitcoin block ... " once upgraded
```

---

# 外部时间戳 —— 提交记录（OpenTimestamps）

提交时间：2026-12-02 04:57 UTC。
被提交文件：`mlog_head_20261202d.json`
文件 sha256：`61eb56f78829addb2b5073058498e3411e73747761bde140b7756f28e344f228`
其中树头：15 条，根 `2e7eb7cb284aac3e5d4d320e739a671f09b464a06431f3565d9bf655f65f7ce1`
证明文件：`mlog_head_20261202d.json.ots`（669 B，sha256 `085ec37d47501d5e…`）

## 这是什么

把树头的哈希提交给四家公开的 OpenTimestamps 日历。每家日历会返回一个签名承诺：这个摘要在其时钟时间之前就已经存在。等包住它的比特币区块出块、再把证明升级之后，这件事就不再依赖任何一家日历的诚实，只依赖比特币的链。

现在状态：**已提交并被受理，等待比特币确认。** 让它变成"完成的时间锚"需要跑 `ots upgrade`，那要有出块；这里没跑。

受理的日历（`ots info` 原文）：

```
Calendar https://alice.btc.calendar.opentimestamps.org: Pending confirmation in Bitcoin blockchain
Calendar https://btc.calendar.catallaxy.com: Pending confirmation in Bitcoin blockchain
Calendar https://finney.calendar.eternitywall.com: Pending confirmation in Bitcoin blockchain
```

## 这能证明什么、不能证明什么

- 能证明**这个头不是我事后挑的**：摘要在提交时交给了项目外的第三方，对方的回件带签名。
- 不能证明日志内容为真、不能证明任何一道门通过、也不能证明有任何人独立复核过。时间戳锚定的是一个字节串，不是一个主张。
- 现在**还不算**抗篡改：未确认之前，证据依赖日历的签名，日历理论上可以倒填时间。所以这份证明要等比特币升级后才够格叫外部时间锚。
- 正因为如此，`STATUS_20261202.md` 里的外部时间锚仍然是 **0**。这一页是提交记录，不是完成的锚，我不会改标签。

## 以后怎么复核

```
python anchor_check.py --dir .
ots upgrade mlog_head_20261202d.json.ots
ots verify  mlog_head_20261202d.json.ots
```
