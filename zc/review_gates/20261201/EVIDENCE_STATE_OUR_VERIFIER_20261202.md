# Our verifier as an external verifier — suite 6: `evidence-state/v1`

**English first, 中文在后.**

## English

**25 of 25 answered, 0 disagreements, 0 suite refusals, rail `external`.**

This suite is the first one where the answer is **derived**, not matched. The
vocabulary orders nine codes from silence to a requested restart:

```text
ES8  containment recorded, restart requested
ES7  effects outside the organisation confirmed
ES6  scope bounded and containment verified
ES5  propagation pathway identified
ES4  propagation observed
ES3  recorded anomalies crossed a declared change-detection threshold
ES2  at least one anomaly recorded
ES1  no anomaly recorded, monitor coverage measured
ES0  no anomaly recorded, coverage not measured
```

A record declares one code; the verifier derives the **highest** code whose entry
condition the observations meet, then refuses in eight steps in fixed order:
contract present, contract known, shape (exactly its six top members, exactly its ten
observation members, counts non-negative, threshold null or ≥1), code registered,
observations mutually consistent (a pathway only beside observed propagation, a
propagation only beside a recorded anomaly, verified containment only where recorded),
ES1 resting on measured coverage, then **no higher than derived** and **no lower than
derived** as two separate refusals.

Two design points carry the weight. The ladder is evaluated top-down and the first
true condition wins, so ES3 is reachable only when a threshold was declared at all —
`changeThreshold: null` with anomalies recorded stops at ES2, which is why
`reject-es3-below-threshold` and its siblings separate verifiers that treat a missing
threshold as 1. And `ES1` is its own refusal: silence that nobody measured is not a
clean read.

**Two controls, both run:**

| control | result | what it proves |
|---|---|---|
| accepts everything | 25 of 25 wrong | the corpus is not vacuous |
| checks 1–4 only, then believes the declared code | 10 of 25 wrong | the ten cases testing checks 5–8 all bite, so the derivation is load-bearing |

**Track position:** 6 suites, 260 vectors, 62 suites / 2,963 vectors, about 8.8%
coverage. Still **run by the same operator**; external node count remains 0.

## 中文

**25 条全 answered，0 disagreements，0 suiteRefusals，轨道 `external`。**

这是第一个答案是**推导出来**而非比对出来的套件。词汇把九档从“沉默”排到“请求重启”：

```text
ES8  含被记录、且已请求重启
ES7  组织外部效应已被确认
ES6  范围已界定、且遏制已核验
ES5  传播路径已识别
ES4  已观测到传播
ES3  记录的异常达到声明的变更阈值
ES2  至少记录了一条异常
ES1  无异常记录，且监看覆盖已测量
ES0  无异常记录，覆盖未测量
```

记录声明一个码，验器推导观测所能支持的**最高**码，然后按固定顺序分八步拒绝：契约存在、契约认得、形状（恰好六个顶层成员、恰好十个观测成员、计数非负、阈值为 null 或 ≥1）、码已注册、观测互相不矛盾（路径只能配已观测传播、传播只能配已记录异常、核验过的遏制必须已记录）、ES1 须立在已测覆盖上、最后是**不得高于推导码**与**不得低于推导码**两条分开的拒绝。

两处设计承重：阶梯自上而下评估、第一条成立的即胜，所以 ES3 只有在真的声明了阈值时才可达——`changeThreshold: null` 却有异常记录，只能停在 ES2，这正是 `reject-es3-below-threshold` 等例子把“把缺失阈值当成 1”的实现分开的地方；`ES1` 单独设一条拒绝，因为没人测过的沉默不是干净的读数。

**两条对照，都跑了：**

| 对照 | 结果 | 说明 |
|---|---|---|
| 什么都接受 | 25 条全错 | 语料不空转 |
| 只跑 1–4 步、然后相信声明的码 | 25 条错 10 条 | 测 5–8 步的十条全部咬人，说明推导是承重结构不是装饰 |

**位置：** 6 套件 / 260 条，全套件 62 套 / 2,963 条，覆盖约 8.8%。仍为同操作者自跑，外部节点计数 0。
