# 28 reader styles: why one calling convention does not exist in this corpus

English first, 中文在后. Applies to `agent-evidence-vectors==0.39.0`, 98 `vectors-*` directories,
4,547 judged cases.

## The finding

A conformance corpus normally ships a runner. This one ships cases plus a `MANIFEST.json` and,
for some suites, a `verifierContract`. It does not ship one verdict shape. Measured over the
whole package, our driver dispatches **28 distinct comparison rules** across 98 suites:

| reader | suites | what it must compare |
|---|---|---|
| simple | 29 | one `expected.decision` / `verdict` per case |
| donecheck | 5 | done-receipt / probes / tampering: multi-observation, set-level |
| binding | 2 | binding target digest, not just a verdict |
| w3c | 2 | covered / not-covered set comparison |
| others (23 single-suite readers) | 23 | see the per-suite table below |

Per-suite readers, one each unless noted: `mcpowasp`, `acs`, `donecontract`, `scitt`, `a2a`
(JCS canonicalisation), `receipt`, `firing`, `recorded`, `audit` (set verdict), `decision`,
`contract`, `restart`, `containment`, `refund`, `dlist`, `observed`, `aee`, `admission`, `aci`,
`aia`, `mrp`, `ietf`, `anchors`, `aigen`.

Some suites publish their result somewhere other than `decision`: `authorization/settlement.state`
(x402-payment-binding), `registration_credit` only (registration-classification),
`verdict` without `decision` (dns and others), suite-level aggregation
(agent-identity-statement). Reading only `expected.decision` scores them as failures that are
not failures.

## The experiment that makes this concrete

`gen_contracts.py` derives, from each `MANIFEST.json`, the invocation as pure data
(`CONTRACTS.json`: 98 suites, 4,206 vectors, 0 unresolved, modes `file | case_dir | dir | suite |
snapshot`). A generic runner then judges every case from that data alone, with no hand-written
suite list.

```
SUITES 3076/4206 answered, 1248 disagreements, 98 suites (48 fully clean)
```

versus the shipped driver:

```
SUITES 4547/4547 answered, 1 disagreements, 99 suites (98 fully clean)
```

The gap is not corpus drift; it is the 28 comparison rules, which are code, not data, and cannot
be inferred from a manifest. So reproduction requires **the kit's comparators**. A generic loop
over MANIFESTs cannot reproduce the numbers, and a claim that it can would be false.

## What this means for a standards reader

If a corpus is meant to be normative, the comparison rule is part of the norm and has to ship
with the cases. Otherwise two honest implementers reading the same MANIFEST get different totals
and both can be "right". The public record for this run: release
`v2026.12.04-outsider99-final`, asset sha256
`866511b34c939ecac4d7c60ec2ab4d6021a6a8fa602342a9eb0c5b78ce10c2b5`, receipt
`1f63a4ab…c17f` reproduced byte-identically outside the author directory.

## 中文

这包语料没带统一判定形状。98 套里，我方驱动要分派 **28 种比较规则**：29 套是 simple（逐例
比 `decision`/`verdict`），5 套 donecheck 要多观察、集合级判，2 套 binding 要比目标摘要，
2 套 w3c 比覆盖集合，其余 23 套各有专用读器。有的套件不把结论放 `decision`（如
`authorization/settlement.state`、只有 `registration_credit`、只有 `verdict`、套件级聚合），
只比 `decision` 会把它们误判成失败。

我把"怎么调"完全变成数据后（98 套、4,206 条、0 未解）用通用跑器复现，只有 3,076/4,206
有判定、1,248 分歧；包里驱动是 4,547/4,547、1 分歧。差的不是语料，是那 28 种读法——它们
是代码不是数据，读 MANIFEST 推不出来。所以：复现必须用包里那套比较器，声称通用循环能复现
就是假的。

对标准读者的含义：语料若要当规范用，比较规则本身是规范的一部分，必须随案例一起发；否则
两个诚实的实现者读同一份 MANIFEST 会得到两个都"正确"的总数。
