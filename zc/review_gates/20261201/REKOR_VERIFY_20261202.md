# 验别人的透明日志证明：Rekor 包含证明 + SET 签名

Tag: `rekor-verify-20261202`. 件：`rekor_verify.py`、`REKOR_VERIFY_20261202.json`、`REKOR_UIBC_ENTRY_20261202.json`。

## 1. 补的是哪个缺口

对标表里我们和 UIBC 都有一条「Rekor 条目只登记、包含证明未验」；上一轮我把 OTS 那边的「验别人证明」做通了（14 份第三方 `.ots`，9 ANCHORED、1 正确 REFUSED、1 正确 PENDING），但 Rekor 这条一直是空的。现在补上，而且不是验自己的，是**验别人的**。

`rekor_verify.py` 只依赖标准库 + `openssl`，不装 SDK、不采信服务端返回的布尔值，三个判项全部自己算：

- **R2 包含证明**：leaf = `SHA256(0x00 ‖ body)`，按 CT 的 fn/sn 折叠加兄弟，得到 root 必须等于条目声明的 `rootHash`；
- **R3 SET 签名**：对 canonical JSON（`body` 的 base64 原串 + `integratedTime` + `logID` + `logIndex`，键排序紧凑）用 `/api/v1/log/publicKey` 做 ECDSA-SHA256 验签；
- **R4 检查点**：只做正文与包含证明的自洽核对，签名没验通的记 **UNVERIFIED**，不看它长得对就算过。

## 2. 实测结果

| 项 | 结果 |
| --- | --- |
| 12 个索引（含 UIBC 自己那条 `3944456508`） | **R2 12/12 PASS，R3 12/12 PASS** |
| 投毒自测 | **5/5 抓到**（干净样本 PASS；改一个兄弟哈希 / 改 body 一个字节 / 改 logIndex → 全部 FAIL，其中改 body 同时把 R3 也打红） |
| R4 检查点签名 | 12 条全 **UNVERIFIED**（`Error verifying data`），正文自洽核对通过 |
| 退出码 | 3（有 UNVERIFIED、无 FAIL）——刻意不返回 0 |

## 3. 一个我自己踩过的坑，写进代码注释

第一版我按 `logIndex` 的比特位直接折叠。12 个索引里 `2 / 1000 / 100000 / 4000000` 全过，`4163000 / 4163430` 报 FAIL。看起来像「服务端的证明是错的」，其实是**我的走法错**：树规模不是 2 的幂、叶子又落在最右侧那棵不完整子树里时，只折 index 位会把层级算少。改成 CT 的 `fn/sn` 双指针（兄弟在左当且仅当 `fn&1` 或 `fn==sn`，折完 `sn` 必须归零，否则判定「证明不足以到达树头」）后，这两条立刻过，12/12 全绿。

我把它写进注释而不是悄悄改掉，因为**这正是 UIBC 那条结论的成因形状**。

## 4. 拿 UIBC 自己的条目验了一遍

他们的 `docs/EXTERNAL-ANCHOR.md` 把这条条目的包含证明记为「not verified / blocked」，理由是：`rekor_log_verifier` 抛 `RootMismatchError`、自算 root `4576ba40…2c5d` 与公布 root 不符，并在测试里断言它保持 false。记录的参数是 **20 个兄弟、tree size 3,822,552,250**。

我用同一条目实跑：

| 项 | UIBC 记录（2026-11-17） | 今天从日志取到并验 |
| --- | --- | --- |
| 兄弟数 | 20 | **32** |
| tree size | 3,822,552,250 | 4,093,057,130（每次请求都在长） |
| 自算 root | `4576ba40…2c5d` ≠ 公布 root | **等于公布 root** |
| R2 / R3 | not verified / verified | **PASS / PASS** |

两点分寸：

1. **不断言他们那天错**。树头每请求都在动，他们那天的数值没法逐字复测；能复测的是这条**条目**，今天它精确重建。
2. **但那个记录对本身站不住**：3.8e9 片叶子的树要走 32 层，20 个兄弟在任何正确的 RFC 6962 实现下都到不了根。所以「20 兄弟 + 那个树规模」不可能是「两份独立实现都失败」的证据，只能是读到的响应不完整、或走法漏层——和我第 3 节踩的坑同型。

## 5. 边界（不写成「已验」的东西）

- 检查点签名**两边都没验通**：`/api/v1/log/publicKey` 那把钥匙在 body、body+换行、body+空行、带前缀四种切法 × SHA-256/384/512 上全拒。所以谁也不该宣称「checkpoint verified」，包括我们。
- 本轮所有运行都是我自己触发，按纪律记 **同操作者干跑**，不进外部节点计数；外部节点仍 0、对端实跑仍 0、全绿门仍 0/24。
- 我们自己的条目还没往 Rekor 递交，所以「我们能验别人」成立，「别人能验我们」仍是空的。

## 6. 这改变了什么

对标表里那一行从「双方都缺」变成「**我们能验、UIBC 按自己文档仍不能验**」，且不是靠自说自话：被判的对象是他们公开文档里的条目号，任何人拿 `rekor_verify.py` 加那个 `logIndex` 都能复跑出同一个 root。

## 7. 补记：我们自己进了同一个日志（2026-12-02 同日）

上面第 5 节写「别人能验我们仍是空的」——当天就补上了这一半。

用本地生成的 ECDSA P-256 密钥对 `mlog_head_20261202d.json` 的摘要签名，向 `rekor.sigstore.dev` 递交了一条 `hashedrekord`：

| 项 | 值 |
| --- | --- |
| uuid | `108e9186e8c5677a93688463dedb74d1a333d244ada7f99dfe0f208459b20e6d19ea9d9c4489623a` |
| log index | `4215689857` |
| log id | `c0d23d6a…91801d`（与 UIBC 那条同一个日志） |
| integrated time | `1796211824` |
| 工件摘要 | `mlog_head_20261202d.json` 的 sha256 |
| 公钥指纹 | 记录在 `REKOR_ENTRY_OURS_20261202.json`（私钥不入库） |

用本仓的 `rekor_verify.py` 按 uuid 验它自己：**R2 PASS（32 层路径）、R3 PASS、R4 UNVERIFIED**；`openssl dgst -sha256 -verify` 对工件再过一遍：**Verified OK**。

能复跑的人只需要一行：`python3 rekor_verify.py --uuid <上面那个 uuid>`。

边界照旧：这条是**我们自己交的、自己验的**，外部节点仍 0；检查点签名仍没验通（这把钥匙对谁都验不通，包括这一条）；一条日志条目只证明「某个摘要在该时刻已存在」，不构成评审结论，全绿门仍 0/24。
