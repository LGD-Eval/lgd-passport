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

## Second source, different trust root: RFC 3161 (DigiCert)

The same head hash was also submitted to DigiCert's public RFC 3161 timestamping service
(`http://timestamp.digicert.com`). The response is `mlog_head_20261202d.json.tsr`
(6,007 B, sha256 `1a2d1746…`), granted at **2026-12-02 10:12:44 UTC** with messageImprint
`61eb56f7…`, and it verifies with `openssl ts -verify` against the **pinned** root
`DigiCertTrustedRootG4.pem` (sha256 fingerprint `552F7BDC…99 88`, written into the script).

`python rfc3161_stamp.py --check --dir .` runs seven checks: files present, reply parses,
status granted, imprint equals the current head hash, genTime recorded, root fingerprint
matches the pinned value, signature verifies. `STATUS ANCHORED` only if all pass; selftest 5/5
(cut response, swapped root, touched head — all must turn red).

Bitcoin's root is hash-power; this one is a commercial CA's signing chain. Two unrelated roots
pointing at the same digest is stronger than either alone — and still only anchors the bytes.
`openssl ts -verify` needs the CA root and the original `.tsq` (69 B, kept beside the response);
both are in the repo, so this check needs no network.

A second TSA (Sectigo) also granted a timestamp (`mlog_head_20261202d.json.sectigo.tsr`,
6,635 B), but its signature certificate is **not** included in the response, so `openssl ts -verify`
fails with `ess cert id not found`. It is kept as a granted-but-unverified record, not counted.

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

## 第二条源，另一条信任根：RFC 3161（DigiCert）

同一个头哈希也提交给了 DigiCert 的公开 RFC 3161 服务（`http://timestamp.digicert.com`）。应答
`mlog_head_20261202d.json.tsr`（6,007 B，sha256 `1a2d1746…`），授予时间 **2026-12-02 10:12:44 UTC**，
messageImprint `61eb56f7…`，用 `openssl ts -verify` 对**钉住的**根 `DigiCertTrustedRootG4.pem`
（sha256 指纹 `552F7BDC…`，写死在脚本里）校验通过。

`python rfc3161_stamp.py --check --dir .` 七条：文件齐、应答可解、状态授予、摘要等于当前头哈希、
有 genTime、根指纹与钉住值一致、签名验过；全过才打印 `STATUS ANCHORED`。自测 5/5（截断应答、
换根证书、动头文件，都必须判红）。

比特币那条的信任根是算力，这条是商用 CA 的签名链。两条互不相干的根指向同一摘要，比单条硬——
但**仍然只锚字节串**。`openssl ts -verify` 要 CA 根和原始 `.tsq`（69 B，与应答放在一起），
两者都在仓库里，所以这条校验不需要联网。

另一家 TSA（Sectigo）也给了时间戳（`mlog_head_20261202d.json.sectigo.tsr`，6,635 B），但应答里
**没带**签名证书链，`openssl ts -verify` 报 `ess cert id not found`。只记为「已授予、链未验」，
不计入。

**证明的是**：树头字节在 978436 出块前已进链，任何人（包括操作者）不能倒填、不能换头。

**证明不了的**：日志内容为真、任何一道门通过、有外人参与。**时间戳锚的是一个字节串，不是一个主张**。
判定口径不变：全绿 0 件、G11 0/24、独立见证人 0。
