## 第二批：COSE 承载读器落地，in-profile 314/315，并抓到一条语料缺陷

接着上一条分账，这条是**工程结果**不是清单。

**做了什么。** 按 `profiles/scitt-cose.md` §6 的八道工序写了一支 COSE 承载读器（`interop/scitt_cose_reader.py`），覆盖：确定性编码比对、crit 三条拒绝规则、按标识拒 `-8`/`-7`、kid→受信键 + detached payload 重接 + RFC 9052 §4.4 验签、CWT claims 恰好一次且 `sub` 由 payload 的 subject digest 重算、exp/nbf 对向量声明的 `verificationTime` 求值、登记条目去掉 label 394 后按 RFC 9162 §2.1.3.2 重算根并验 receipt 签名。Merkle 运算是手写的，没有 import 语料生成器的树代码。

**结果。**

```
vectors-scitt-cose: 27 vectors, 26 pass, 1 fail; conform 26; reasonParityMismatch 0
```

四条 indeterminate 全部落在允许读数内。再加一支声明式分发（`interop/aee_rail_dispatch.py`：`transparentStatement` → COSE 读器；in-toto 语句 → AEE 主读器；其余 exit 2 不出判词），同一支 rail 两套跑下来：

- `vectors`（AEE 谓词）288/288
- `vectors-scitt-cose`（COSE 承载）26/27

**in-profile 合计 337 例：314 过，1 例是上游语料缺陷，22 例（`vectors-admission`）套级拒绝未派发。**

**那 1 例不是我们算错。** `vc1d2e16ca13eaeb3` 期望 `statement-expired`，但它的 `verificationTime` = 1788955200（`2026-09-09T12:00:00Z`），protected 里 claim 4（exp）= 1789038000（`2026-09-10T11:00:00Z`），**exp 比验证时间晚 82,800 秒**。RFC 8392 §3.1.4 下它没有过期，任何对 claim 4 求值的验证器只能给 `valid`。同族 `vc8520277aa73cf0a` 的 `nbf` 是验证时间 +365 天（方向正确），所以生成器只在这一例把符号写反了。语料自己的 checker 复算结构、签名与 Merkle 根，不检 claim 的符号，于是这条成员在 `expected` 里说一件事、在字节里编码另一件事。

已作为独立 issue 提交，附复跑命令与两条请求（重生成或改期望；给 checker 加 exp/nbf 方向断言）：[#821](https://github.com/probityai/agent-evidence-vectors/issues/821)。

**代码与数据都在仓里。** `interop/scitt_cose_reader.py`、`interop/aee_rail_dispatch.py`、`interop/COSE_CARRIAGE_READER_20261204.md`、`interop/matrix99_v2.csv`（sha256 `d6ca96d9…894e`）。复跑：

```
agent-evidence-vectors --corpus vectors-scitt-cose \
  --verifier "python interop/scitt_cose_reader.py" --report out.json
```

外部复现仍为 0：这套数是同操作者干跑，不是第三方实测。
