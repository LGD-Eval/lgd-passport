# COSE 承载读器：26/27，剩下 1 例是语料自身的数学错（2026-12-04）

## 做了什么

`scitt-cose` 那 27 例不是"读不懂"，是"另一种承载"。按 `profiles/scitt-cose.md` §6 的八道工序写了一支读器，代码在 `scitt_cose_reader.py`：

1. 解 CBOR tag 18，protected 头必须按 RFC 8949 §4.2.1 确定性编码（重编码比对字节）；
2. 读 crit：列了但不在 protected → 拒；列了 profile 未定义的 label → 拒；`-70001` 在 protected 而 crit 没列 → 拒；
3. 按标识拒 `-8`（deprecated）、按标识拒 `-7`（算法混淆）；
4. kid 解析到受信键，detached payload 重新接上，按 RFC 9052 §4.4 验签；
5. CWT claims 跨两个桶恰好一次、iss+sub 齐备，`sub` 由 payload 的 subject digest 重算比对，`iss` 比对到验签那把键绑定的身份；
6. exp / nbf 对向量声明的 `verificationTime` 求值；
7. 登记条目 = 去掉 label 394 的 Transparent Statement，逐张 receipt 查 vds=1、inclusion proof（-1）、`leaf_index < tree_size`、按 RFC 9162 §2.1.3.2 重算根、对重算出的根验 receipt 签名；
8. 至少 1 张 receipt 走通才接受，最后读 observer position。

Merkle 运算是手写的，没有从语料生成器里 import——共用算术的验证器不可能与它不同意。

## 结果

```
agent-evidence-vectors --corpus vectors-scitt-cose --verifier "python scitt_cose_reader.py"
totals: 27 vectors, 26 pass, 1 fail; conform 26; reasonParityMismatch 0
```

四条 indeterminate 全部对上各自允许的读数：`receipt-carries-no-inclusion-proof-type` → unsupported-proof-type、`registration-time-not-carried` → time-not-required、`two-roots-at-one-tree-size` → verify-any-one、`content-type fork` → typ-sufficient。

## 剩下那一例：语料把 exp 写反了

`vc1d2e16ca13eaeb3`（reject，期望 `invalid` + `statement-expired`）的字节：

- `verificationTime` = `2026-09-09T12:00:00Z` = **1788955200**
- CWT claim 4（exp）= **1789038000** = `2026-09-10T11:00:00Z`

exp 比验证时间晚 **+82,800 秒（23 小时）**。按 RFC 8392 §3.1.4，exp 在过去才过期；这一例的 exp 在未来，任何合规验证器都只能给 `valid`。

同族 `vc8520277aa73cf0a`（期望 `statement-not-yet-valid`）的 nbf = 1820577600 = 验证时间 **+365 天**，方向是对的。所以生成器在过期那一例上把符号写反了，不是我家读器算错。

这条只有独立读器能抓到：语料自己的 checker 复算的是结构与签名，不检 exp 的方向，于是这份语料自带一条自相矛盾的期望。

## 与 AEE 主读器的关系

另写了 `aee_rail_dispatch.py`：一个声明式 rail，输入 `transparentStatement` → COSE 读器；输入 in-toto 语句（含外来 predicateType，按 AEE profile 该拒）→ `uibc_core.aee`；其余 → **exit 2，不输出判词**。同一支 rail 两套跑下来：

| 套件 | 结果 |
|---|---|
| `vectors`（AEE 谓词） | 288/288 |
| `vectors-scitt-cose`（COSE 承载） | 26/27（1 例为语料缺陷） |

in-profile 合计 **337 例，314 过，1 例上游缺陷，22 例（`vectors-admission`）套级拒绝未派发**。

## 复跑

```bash
/tmp/aev39/bin/agent-evidence-vectors --corpus vectors \
  --verifier "/tmp/aev39/bin/python aee_rail_dispatch.py" --report disp_vectors.json
/tmp/aev39/bin/agent-evidence-vectors --corpus vectors-scitt-cose \
  --verifier "/tmp/aev39/bin/python aee_rail_dispatch.py" --report disp_scitt.json
```

依赖：`cbor2`（语料侧固定 6 以下）、`cryptography`（Ed25519）。
