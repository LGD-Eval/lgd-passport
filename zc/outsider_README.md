# 外人复跑包（outsider kit）

**两个 profile，别混读**：

| profile | 判几项 | 用来干什么 |
|---|---|---|
| `v1`（封存包里的样例 `outsider_bundle_20261127.json` 就是这一档） | X1–X7 | 只核"这一份证据内部自洽 + 落在两棵树头之间" |
| `v2`（样例另置 `out/outsider_bundle_v2_20261126.json`，包内写 `"profile": "zc/outsider-bundle-v2"`） | X0 + X1–X10 | 另加**回滚/截断**（X8）、**规范化声明**（X9）、**签名集合头**（X10）三个方向 |

**用法（两条，别混）**：

```bash
# 封存包内样例（v1）：判 X1–X7，X8–X10 记 NOT_APPLICABLE，ACCEPT
python outsider_verify.py --bundle outsider_bundle_20261127.json

# v2 样例：判 X0–X9，X10 记 NOT_APPLICABLE，ACCEPT
# 发布策略请带 --require-profile v2，否则删一个 profile 字段就能退回 v1
python outsider_verify.py --bundle out/outsider_bundle_v2_20261126.json --require-profile v2
```

**为什么必须带 `--require-profile v2`**：不带时判器只按包内 `profile` 自述决定跑不跑 X8/X9/X10，**删掉 profile 字段即可自降级**（X0 就是专门抓这一手的）。带 `--require-profile v2` 时，v1 包会被 X0 判红。

**期望**：

- v1 样例：`ACCEPT`；X1–X7 全 `PASS`；X8/X9/X10 记 `NOT_APPLICABLE`（**N/A 不是"已覆盖"**）；`aggregate=Incomplete`。
- v2 样例：`ACCEPT`；X0–X9 全 `PASS`；X10 `NOT_APPLICABLE`（样例不声明完整，故不要求集合头）。
- 改任一字节，对应那一项必红。

**依赖**：Python 3.10+ 与 `cryptography`（仅用于 Ed25519 验签）。其余实现全在 `outsider_verify.py` 单文件内——Merkle 根、包含证明、一致性证明、`S<L` 严格验签，都不依赖我方工具链。

**输入（v2）**：在 v1 的四个字段之外再加四个。

| 字段 | 内容 |
|---|---|
| `composite` | 待核的复合对象（statements + receipts + 声明结论 + 公钥 + 每条包含证明） |
| `old_sth` / `new_sth` | 旧/新树头（size / root / ts / signature） |
| `consistency_proof` | 旧→新的一致性证明 |
| `profile` | 必须字面等于 `zc/outsider-bundle-v2`，否则按 v1 跑（见 X0） |
| `high_water` | 之前见过的最新树头（`tree_size` / `root` / `seen_at`）——用于判回滚与截断 |
| `canonicalization_id` | 只接受 `jcs` |
| `set_head` | 可选。**只有声明完整（`claims_complete=true`）时才必须带**：日志签过的一句"这 n 条就是全部 n 叶"（`tree_size` / `root`=sha256(canon({"ids":排序后的 id 列表})) / `ts` / `signature`） |

**输出**：`ACCEPT` / `REJECT` + 编码 + 逐项状态（`PASS`/`FAIL`/`INDETERMINATE`/`NOT_APPLICABLE`）+ `report_sha256`（只覆盖步骤名与状态，**不含时间**，可复算）。

## 判定项与编码

| 编码 | 判什么 |
|---|---|
| `X0-PROFILE-DOWNGRADE` | （仅 `--require-profile v2` 时）包上必须有 v2 profile，删字段退回 v1 视为攻击 |
| `X1-STH-SIG` | 两棵树头的 Ed25519 签名可验 |
| `X2-MALLEABLE` | `S < L`，签名不可延展 |
| `X3-COMPOSITE-ID` | `composite_id` 可复算一致 |
| `X4-INCLUSION` | 每条 statement 的包含证明可验，且落在新树头内 |
| `X5-CONSISTENCY` | 只凭两棵树头 + 证明，新树是旧树的追加 |
| `X6-AGGREGATE` | 声明结论与逐条复算一致；`log_view=false` 时不得声称完整 |
| `X7-WIRE-BINDING` | 发布的标识能从"收到的原始字节"复现（缺 `composite_wire` 一律红） |
| `X8-HIGH-WATER` | 树头只能往前；同尺寸不许换根；缺高水位 → `INDETERMINATE`（判拒，但不判红） |
| `X9-CANON-ID` | 规范化声明只认 `jcs`；缺失/未知/已撤回的 `jcs-n`、`cde-n` 一律红 |
| `X10-SET-HEAD` | 声明"完整"时，必须有一份日志签名的集合头，且该集合恰好等于包里这些 receipt、数量等于树头大小；没签名的"这是全部"判红 |

## 判词三态（重要）

- `PASS`：这一项做了，且成立。
- `FAIL`：这一项做了，且不成立 → 判红。
- `INDETERMINATE`：**输入不足以判**（例如缺 `high_water`）→ 也判拒，**但编码带 `-INDETERMINATE` 后缀**，不混进"判否"。
- `NOT_APPLICABLE`：这份包没启用这个 profile，这道检查不适用。**N/A 不是"已覆盖"**。

## 已实测

- v1 正例（`outsider_bundle_20261127.json`）：`ACCEPT`，X1–X7 全 `PASS`，X8/X9/X10 记 `NOT_APPLICABLE`
- v1 反例 5 条全拒且编码正确（X4 / X6 / X1+X2+X5 / X5 / X6）
- v1 对抗变异 20 条：**20/20 被拒，20/20 拒在预期那一项**
- v2 正例（`out/outsider_bundle_v2_20261126.json` + `--require-profile v2`）：`ACCEPT`，X0–X9 全 `PASS`，X10 记 `NOT_APPLICABLE`（样例不声明完整，故不需要集合头）
- v2 定向攻击 7 条：**7/7 被拒，7/7 拒在预期那一项**（回滚、同尺寸换根、撤回算法、缺算法、缺高水位、自降级、尾部截断补声明）
- v2 自测 **13/13**：另含"声明完整却缺集合头""集合头只覆盖一条""集合头 root 被换""集合头签名被改"四条 X10 用例
- 把 v1 包直接丢给 `--require-profile v2`：**必 `REJECT`，编码 `X0-PROFILE-DOWNGRADE`**——这是故意的，不是缺陷；拿 v1 包冒充 v2 会被抓。

## 能证明什么、不能证明什么

**能**：这一份证据内部自洽（签名、身份、包含、结论）；它确实落在两棵树头之间且新树是旧树的追加；v2 下还包括"树头没倒退、同尺寸没换根、规范化算法是当前有效的那个"；**声明完整时**，日志确实为"这 n 条是全部 n 叶"签过名。

**不能**：不核内容真假；不证明该树之外不存在其他判定（`log_view=false` 永久成立）；集合头证明的是"日志签过这句话"，**不证明日志没说谎**；不替代第三方见证；**v1 包不查回滚/截断、不查集合完整性**（记 N/A，别读成已覆盖）。

## 对外发布状态

**未发布**。与 conformance 用例集同一前提：对外粒度待批。

两档样例的去处不同，别混（**拿到本包的读者请只跑 v1**，本包只带 v1；v2 演示件需向作者索取）：`outsider_bundle_20261127.json`（v1）在 79 件冻结集内；`out/outsider_bundle_v2_20261126.json`（v2）是**冻结集外的候选样例**，用来演示 X8/X9 怎么跑，**不随封存包发布**。
