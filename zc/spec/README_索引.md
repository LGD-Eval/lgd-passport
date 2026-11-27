# zc.* 规格（内部稿，未发布）

七份规格对应七套判据。**规格、实现、conformance 用例三者必须一致**——任何一处不一致，互认就从这里裂开。合计 **66 条用例**，Python 与 Node 两套实现均 **66/66**。

| 文件 | profile | 判什么 | 用例 |
|---|---|---|---|
| `01_graph_v4.md` | `zc/graph-v4` | 跨陈述关系与合成 | `conformance/cases_graph.json`（12） |
| `02_composite_v1.md` | `zc/composite-v1` | 复合对象容器与验证顺序 | `conformance/cases_composite.json`（16） |
| `03_ckpt_v1.md` | `zc/ckpt-v1` | 检查点序列与注册策略 | `conformance/cases_checkpoint.json`（8） |
| `04_binding_v1.md` | `zc/bind-v1` | 对象绑定 / 新鲜度 / 签发者授权 | `conformance/cases_binding.json`（7） |
| `05_time_v1.md` | `zc/time-v1` | 时间承诺与外部锚 | `conformance/cases_time.json`（5） |
| `06_canon_v1.md` | `zc/canon-v1` | 规范 JSON 严格性 | `conformance/cases_canon.json`（8） |
| `07_ct_interop_v1.md` | `zc/ct-crosscheck-v1` | 与 RFC 6962 实现的证明互换 | `crosscheck_ct.py`（820 例双向） |
| — | 判定记录 R0–R6 | 见 `判定记录字段规范_内部_20261126.md` | `conformance/cases_state.json`（5） |

## 全局约定（五份共用）

**规范 JSON（canonical JSON）**：UTF-8 字节；对象键按 Unicode 码点升序；分隔符为 `,` 与 `:`（无空格）；字符串只转义 `"`、`\` 与控制字符，**非 ASCII 原样输出**；整数不带小数点与指数。

`H(x) = SHA-256(x)`，十六进制一律 **64 位小写**；出现大写、长度不符、非 hex，按"不合法"处理，不做宽容归一。

**单条状态封闭集**：`Passed | Failed | Unestablished | NotEvaluated | Unsupported`。聚合词 `Incomplete | Conflicted | Error` 只允许出现在聚合位。

**拒收必须给编码**：任何 `MUST reject` 都要落到一个具名编码（`V2 身份`、`C2-ROLLBACK`、`X4-INCLUSION` 等）。只拒不给码＝不合规。

**禁止"空值即通过"**：缺字段、缺证明、取不到值，一律落"未通过"，不得当作已满足。

## 状态

内部稿。对外发布与粒度未定，发布前需单独批准。

## 08 / 09（2026-11-27 新增）

- `spec/08_completeness_v1.md` —— 完整性：抽样 S1–S8 + 链 C1–C7（8 条用例，双侧独立实现）。
- `spec/09_display_v1.md` —— 展示面：四态（current / altered / superseded / unrecognized）+ 跨字段矛盾（6 条用例）。
