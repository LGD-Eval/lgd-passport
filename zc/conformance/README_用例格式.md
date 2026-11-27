# conformance 用例集 · 格式与判定口径

**状态：内部生成、未发布。** 对外粒度（全公开 / 只公开输入输出）未定，发布前需单独批准。

用途：把"我方判据"变成别人能**照着自己实现去跑**的一组数据。跑出来的结论必须与 `expect` 一致——这是互认的唯一入口。

## 文件

| 文件 | 家族 | 条数 |
|---|---|---|
| `cases_state.json` | state（R0–R6 判定记录） | 8 |
| `cases_graph.json` | graph（`zc/graph-v4` 跨陈述图） | 12 |
| `cases_composite.json` | composite（`zc/composite-v1` 容器 V1–V8） | 16 |
| `cases_checkpoint.json` | checkpoint（`zc/ckpt-v1` 检查点策略 C1–C6） | 8 |
| `cases_binding.json` | binding（`zc/bind-v1` 绑定 / 新鲜度 / 授权 B1–B5） | 8 |
| `cases_time.json` | time（`zc/time-v1` 时间承诺与外部锚） | 6 |
| `cases_canon.json` | canon（`zc/canon-v1` 规范 JSON 严格性） | 8 |

合计 **66 条**，Python 与 Node 两套实现均 **66/66** 且逐条一致（`out/conformance_run_20261127.json`、`out/conformance_js_20261127.json`）。规格见 `../spec/`。

## 每条用例的形状

```json
{"id": "graph-silent-supersede",
 "family": "graph",
 "input": { …被判定对象… },
 "expect": {"aggregate": "Incomplete"}}
```

`expect` 随家族不同：

| 家族 | expect 字段 | 含义 |
|---|---|---|
| state | `contains: ["R1", "R6"]` | 每条 token 至少命中一条问题描述；空数组＝必须零问题 |
| graph | `aggregate: "Passed"/"Failed"/"Incomplete"/"Conflicted"/"Error"` | 图聚合结论 |
| composite | `accepted: bool` + `failing_step: "V2 身份"` | 接受与否；拒收时**第一个失败步骤名**必须一致 |
| checkpoint | `accepted: bool` + `rule_id: "C2-ROLLBACK"` | 最后一次 offer 的结论与拒收编码 |

## 三条硬要求（做不到就别声称互认）

1. **用例只含数据，不含实现**。哈希与签名在生成时算好写入，外人不必跑我方代码即可核对期望值。
2. **拒收必须给编码**。只说"拒了"不算——`C2-ROLLBACK` / `V2 身份` / `R1` 这些编码是互认的语言；编码不一致意味着两套实现的心智模型不同。
3. **同一输入两次必须同结论**。任何需要时钟才能复现的字段都不许进 `expect`（这也是我方 `chain_sha256` 把 `ts` 排除在外的同一口径）。

## 变成互认的判据

- 外人跑 `cases_*` 全绿 → 与我方**在已覆盖范围内**互认
- 有一条红 → 差异点即是分歧点，必须定位到规则编号，不许"大概通过"
- 用例集**不是**规格书：规格书说 must，用例说 must 到什么程度。两者都要有

## 尚未做的

- 第二套独立实现（Node，`conformance_js/verify.mjs`）已跑完 **66/66 且逐条一致**（2026-11-27）；但两套共享同一份规范文字，消除的是"实现自身 bug"，**不消除"规则想错"**，所以对外仍只叫"实现自洽"，不叫"可互认"。
- 无第三方回执：至今零份外人实跑结果。
- 用例只覆盖到判据层与三层结构层，未覆盖字段级派生映射、外部日志视图。
- 规模与对手基线（Bailey 80 条 canonical 向量）差 14 条；扩集需要新的签名素材，未开工。
