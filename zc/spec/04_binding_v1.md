# `zc/bind-v1`：对象绑定、新鲜度与签发者授权

补齐三条此前只做了"共识/结构"、没做"实体"的判据。来源：`draft-nobuo-scitt-composite-evidence-verification-00` §10、§19 列出的风险清单。

## 输入

```json
{"profile": "zc/bind-v1", "now": "<ISO8601>",
 "profile_spec": {"required_types": ["sbom"],
                  "freshness_seconds": {"sbom": 86400},
                  "default_window_seconds": 86400,
                  "freshness_advisory": false,
                  "relation_asserters": {"describes": ["manufacturer"]}},
 "object": {"object_id": "dev:1", "bytes_sha256": "<64 hex>"},
 "statements": [{"id":"s1","type":"sbom","issuer":"manufacturer","object_id":"dev:1",
                 "object_sha256":"<64 hex>","issued_at":"<ISO8601>"}],
 "edges": [{"from":"s1","to":"s2","relation":"describes","asserted_by":"manufacturer"}]}
```

## 五条判据

| 判据 | 判什么 | 原因码 | 归入 |
|---|---|---|---|
| B1 | 全部 statement 的 `object_id` 与包内对象一致 | `OBJECT_MIX` | **Failed** |
| B2 | 每条 `object_sha256` 等于包内承诺的字节哈希（**不许"声明即成立"**） | `OBJECT_UNBOUND` | **Failed** |
| B3 | `now − issued_at` 不超过该类型的窗口 | `STALE` / `STALE-WARN` | Failed / Incomplete |
| B4 | 关系只能由 profile 授权者断言 | `ISSUER_UNAUTHORIZED` | **Failed** |
| B5 | `profile` 必须是 `zc/bind-v1`；`required_types` 必须齐 | `PROFILE_UNKNOWN` / `MISSING_TYPE` | Unsupported / Incomplete |

`freshness_advisory=true` 时过期只降为 `Incomplete`（原因 `STALE-WARN`），**不得**降成 Passed。

## 为什么不引入 `warning` / `stale` 独立状态

同类草案给了一张 8 词结果表：`pass / fail / warning / unknown / missing / stale / conflict / not-applicable`。本规格**只用五词封闭集**：

| 他们的词 | 我方 |
|---|---|
| `pass` | `Passed` |
| `fail` | `Failed` |
| `missing` | `Incomplete`（缺=聚合态，不是状态） |
| `stale` | `Failed` + 原因 `STALE` |
| `conflict` | `Conflicted` |
| `unknown` | `Unestablished` + 原因 |
| `warning` | **不设**：只有 `freshness_advisory` 这一种情形降为 `Incomplete` |
| `not-applicable` | `Unsupported` |

理由：8 词表里 `warning` 与 `unknown` 在**聚合**时没有明确去向，最容易变成"看着没失败就放行"。本规格把每一个"没通过"都落到**可聚合的封闭状态 + 具名原因**，代价是状态词少、原因码多。**宁可多给原因码，不多给状态词。**

## 输出

```json
{"profile":"zc/bind-v1","aggregate":"Failed","reasons":["STALE"],
 "problems":["B3 s2 超期 14400s > 3600s"],"binding_sha256":"<64 hex>"}
```

`binding_sha256` 只覆盖 `problems` 与 `reasons`，**不含 `now`**，同输入同哈希。

## 已知不覆盖

HTTP 绑定、异步验证、证据包格式、隐私（选择性披露）——对方草案有，本规格没有；这几项不属于判据，不冒充。
