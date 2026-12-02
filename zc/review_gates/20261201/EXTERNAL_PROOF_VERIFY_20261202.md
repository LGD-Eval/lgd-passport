# 第一次拿别人的证明去验：12 份上游样例，9 份对得上链，1 份该拒的拒了

**English abstract.** The proposed next step was: stop only verifying our own proof, take someone
else's `.ots` and run the same seven checks. Done with the twelve examples shipped by
`opentimestamps/opentimestamps-client` (the library's own repo, not a production anchor):
**9 ANCHORED** across seven distinct Bitcoin blocks (129405 → 455605), **1 correctly REFUSED**
(`bad-stamp`, header merkle mismatch), **1 correctly PENDING** (`unknown-notary`, no Bitcoin
attestation), **2 skipped** for missing source files. These are the library's examples, **not an
external node's production evidence**, so the external-node count stays at 2 (UIBC) / 0 (lgd).

## 一、为什么要做这件事

`anchor_verify.py` 只认死自己的头文件，`ots_verify_any.py` 参数化之后，最该做的第一件事不是再验自己一遍——那叫自证——而是**拿别人的证明跑同一套判据**。别人的证明如果只能靠它自己的工具验，我们的判据就还是"自说自话"。

## 二、怎么取的

`https://codeload.github.com/opentimestamps/opentimestamps-client/zip/refs/heads/master`，解出 `examples/` 下 14 份 `.ots`；其中 2 份（`bitcoin.pdf.ots`、`gdp2q25-2nd.pdf.ots`）的原件不在仓里，`bitcoin.org` 与 BEA 今日均 503/404，取不到，因此**不参与**，也不当成失败。

## 三、结果

| 证明 | 判词 | 区块 | 备注 |
|---|---|---|---|
| `hello-world.txt.ots` | ANCHORED | 358391 | 根消息=文件 sha256，头内 merkle 对得上 |
| `empty.ots` | ANCHORED | 129405 | 空文件，最小样本 |
| `incomplete.txt.ots` | ANCHORED | 428648 | 名字叫 incomplete，实际已确认 |
| `merkle1/2/3.txt.ots` | ANCHORED | 429808 | 三份 merkle 操作各一次 |
| `two-calendars.txt.ots` | ANCHORED | 429172 | 双日历路径 |
| `known-and-unknown-notary.txt.ots` | ANCHORED | 431564 | 含未知公证人，仍可回链 |
| `different-blockchains.txt.ots` | ANCHORED | 455605 | 我们取它的比特币分支 |
| `bad-stamp.txt.ots` | **REFUSED** | 358391 | V7 红：被见证消息 ≠ 头内 merkle，**该拒的拒了** |
| `unknown-notary.txt.ots` | **PENDING** | — | V3 红：没有比特币证明，不猜 |

九份确认跨 **七个不同区块**（129405、358391、428648、429172、429808、431564、455605）。这一条比"全过"更有意义：**不是只对我们的头有效**，也不是"看见 OTS 就放行"。

## 四、这算什么、不算什么

- **算**：我们的核验器在别人产物上能跑、能对、能拒。`bad-stamp` 那份如果被放行，才说明判据是摆设；它红了，说明 V7 真的在比字节。
- **不算**：不算外部节点。这些是**上游库自带的样例**，不是某机构的生产锚，也不是别人对我们的复核。外部节点仍是 UIBC 2 / lgd 0，一格没动。
- **不声称**：不声称"我们验过 OTS 官方"，只写"用上游仓的公开样例做了 12 次核验，9 次 ANCHORED"。这两句话差别很大。

顺手修了一处口径错误：`summary` 里原先把头内 merkle 的字节反转值标成 `merkle_root_in_header`，与证明侧的值看起来"不一致"，容易让人误判。现在拆成三个字段：`merkle_root_attested_hex`、`merkle_root_header_le_hex`（头内字节序）、`merkle_root_header_display_hex`（显示序），并写明二者互为字节反转。V7 比的始终是头内字节序，判据没变。

## 五、下一步

12 份里已经出现了"该拒的拒了"。接下来若要做成"外部节点"，只有一条路：找**不属我们、也不属 OTS 库**的一方，让它在自己机器上跑我们的包并回传结果。这一件我替不了。
