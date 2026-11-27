# `zc/graph-v4`：跨陈述关系与合成

## 输入

```json
{"statements": [{"id": "s1", "subject": "gate/G1", "aggregate": "Passed", "...": "…"}],
 "edges":      [{"from": "s1", "to": "s2", "type": "requires", "...": "…"}]}
```

- `id` MUST 唯一；`aggregate` MUST 取自单条状态封闭集，缺 `aggregate` 视为"未给结论"
- `subject` 可选；用于同主题冲突检测

## 六类边（封闭集，出现其它 `type` 一律不合法）

| type | 语义 | MUST reject / 降级条件 |
|---|---|---|
| `requires` | 依赖 | `to` 不存在 → 缺边；`from=Passed` 而 `to≠Passed` → 依赖未满足 |
| `references` | 引用 | `to` 缺失**不得判红**（引用对象可以不在图内） |
| `supersedes` | 替换 | `to` 退出有效集；若 `to=Failed` 且 `from≠Failed` → **不许掩埋**（`silent_supersede`） |
| `derived-from` | 派生 | 无 `derivation` 声明 → `derivation_undeclared`；声明复算不过或**缺源** → `derivation_unverifiable`；`from=Passed` 而 `to≠Passed` → 无据派生 |
| `contradicts` | 相抵 | 两端皆 `Passed` → `Conflicted` |
| `attenuation` | 权限衰减 | 见下 |

### `derived-from` 的 `derivation` 声明

MUST 含 `domain`、`encoding` ∈ `{utf8-canonical-json, utf8-nfc, raw-bytes}`、`derived_subject`、`derived_sha256`、`source_subject`、`source_sha256`。

复算口径：
- `utf8-canonical-json`：`H(canonical({domain, subject}))`
- `utf8-nfc`：`H(domain ‖ U+001F ‖ NFC(subject))`
- `raw-bytes`：`H(UTF-8(subject))`

**缺 `source_subject` 时结论只能 `Unestablished`，不得 `Passed`**（"合规"不等于"映射成立"）。

### `attenuation` 的四个义务

1. 边 MUST 带 `comparator_profile`；缺 → `comparator_ambiguous`（口径不明视为权限放大风险）
2. 两端 statement MUST 各带 64-hex `authority_sha256`；缺 → `lineage_uncommitted`（"只点名父"不构成衰减证明）
3. statement 自带 `comparator_profile` 且与边声明不一致 → `comparator_mismatch`
4. `from=Passed` 而 `to≠Passed` → `attenuation_unestablished`

## 聚合优先级（从高到低，命中即停）

1. 无 statements 或全无 `aggregate` → **`Error`**
2. 有 `Conflicted`（同 subject 异聚合 / `contradicts` 双 Passed）→ **`Conflicted`**
3. `silent_supersede` → **`Incomplete`**
4. `derivation_undeclared` / `derivation_unverifiable` / 无据派生 → **`Incomplete`**
5. `attenuation` 任一条不过 → **`Incomplete`**
6. 缺边 / 依赖未满足 → **`Incomplete`**
7. 有效集含 `Failed` → **`Failed`**（fail-closed：多数 Passed 不升格）
8. 有效集含非 `Passed` 状态 → **`Incomplete`**
9. 出现未登记边类型 → **`Incomplete`**（语义未定不得判通过）
10. 以上皆无 → **`Passed`**

## 输出

```json
{"profile": "zc/graph-v4", "aggregate": "Incomplete",
 "combination_sha256": "<64 hex>", "report": {"conflicts": [], "missing": [], "unmet": [],
 "silent_supersede": [], "unbacked_derivation": [], "attenuation": [], "unknown_edges": [],
 "retired": [], "per_statement": [], "edges": 0, "statements": 0}}
```

`combination_sha256 = H(canonical(report))`，**不含时间**，同输入必须同哈希。
