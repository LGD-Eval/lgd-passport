# External timestamp — anchored in Bitcoin block 978436

**English first, 中文在后.**

## What is anchored

`mlog_head_20261202d.json` — the head of the 15-entry transparency log — was stamped into Bitcoin.
File sha256 `61eb56f78829addb2b5073058498e3411e73747761bde140b7756f28e344f228`;
the tree head inside it is size 15, root `2e7eb7cb284aac3e5d4d320e739a671f09b464a06431f3565d9bf655f65f7ce1`.

| item | value |
|---|---|
| Bitcoin block | **978436** |
| Block hash | `000000000000000000016a3ac36f08bebae6b8c9eb26eda3c6591c9456098abd` |
| Block merkle root | `33bd4f6bc3ed96c77279df715d64e7797ffe52a790c138c70cd81d6b3e402f9b` |
| Block time (UTC) | 2026-12-02 05:25:36 |
| Submitted (UTC) | 2026-12-02 04:57 |
| Proof | `mlog_head_20261202d.json.ots`, 1,671 B, sha256 `5cf67f1276b08e06…` |
| Calendars | 4 submitted, 3 signed back (alice.btc, catallaxy, eternitywall) |

The proof is a *complete* OTS sequence: from the file digest, every append/sha256 step
leads to the node whose message equals the block's merkle root byte-for-byte. So "this
exact byte string existed before block 978436" no longer rests on any calendar being honest.

The earlier submission-only proof (669 B, sha256 `085ec37d…`) is superseded; `ots upgrade`
rewrote it in place from the calendar promise to the full chain ending at block 978436.

## How to check it without a Bitcoin node

`python anchor_verify.py --dir .` — seven checks, prints `STATUS ANCHORED` only if all pass:

- V0 head and proof exist;
- V1 proof deserialises as a detached timestamp;
- V2 its root message equals `sha256(head file)`, hash op is SHA256;
- V3 at least one Bitcoin block-header attestation;
- V4 the attested message is 32 bytes;
- V5 the 80-byte header for that height comes from blockstream.info;
- V6 double-SHA256 of the header equals the block hash;
- V7 the merkle root parsed out of the header equals the attested message.

V5–V7 replace a local node: the header comes from a public explorer, the link between
header and proof is recomputed locally. `ots verify` itself still wants Bitcoin Core
(`~/.bitcoin/.cookie`), so it is not the path used here.

## What this proves, and what it does not

Proves: the head's bytes were committed to the Bitcoin chain before block 978436's
timestamp — nobody, including the operator, can backdate it or swap it for another head.

Does not prove: that the log's contents are true, that any review gate passed, or that any
outsider took part. **A timestamp anchors a byte string, not a claim.** The ledger still
reads **0 fully-green rows**, G11 **0/24**, independent witnesses **0**.

## 时间戳已锚定（中文）

`mlog_head_20261202d.json` 这份 15 条透明日志的树头已打进比特币 **区块 978436**，区块时间
2026-12-02 05:25:36 UTC，区块默克尔根 `33bd4f6b…`，与证明里被见证的消息逐字节相同。

证明 `mlog_head_20261202d.json.ots`（1,671 B，sha256 `5cf67f12…`）是**完整序列**：从文件摘要
出发，每一步 append/sha256 都落到那个等于区块默克尔根的节点。此前 669 B 的提交版（`085ec37d…`）
已被 `ots upgrade` 就地改写成这条直通 978436 的完整链。

**不需要比特币节点也能验**：`python anchor_verify.py --dir .` 七条全过才打印 `STATUS ANCHORED`；
其中 V5–V7 用 blockstream.info 取 80 字节区块头，本地双 SHA256 核头部哈希，再把头里解出的默克尔根
与证明里被见证的消息逐字节比对。`ots verify` 要连 Bitcoin Core，所以没有走那条路。

**证明的是**：树头字节在 978436 出块前已进链，任何人（包括操作者）不能倒填、不能换头。

**证明不了的**：日志内容为真、任何一道门通过、有外人参与。**时间戳锚的是一个字节串，不是一个主张**。
判定口径不变：全绿 0 件、G11 0/24、独立见证人 0。
