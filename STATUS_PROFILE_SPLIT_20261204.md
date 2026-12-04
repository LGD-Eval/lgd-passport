## 读数重新按 profile 分账：in-profile 337 例 288 过，49 例是我方真缺口

2026-12-04 更正。此前公开的"99 套 / 4,547 例 / 1 分歧"这个头条，分母不对：它把不归我方判的案例算进了分子与分母。现按 profile 重算，并同步撤回"只剩 1 处分歧"的表述。

**口径。** `MANIFEST.json` 的 `predicateType` 等于我方唯一实现的 `https://in-toto.io/attestation/adversarial-execution-evidence/v0.7` 的套件，才算 in-profile，其判词由我方负责；其余为 out-of-profile，我方判词不进入分母。

**结果（99 套 / 4,494 例）。**

| 分层 | 套数 | 例数 |
|---|---|---|
| in-profile 全通 `vectors` | 1 | 288（288/288） |
| in-profile 未过 `vectors-scitt-cose` | 1 | 27 |
| in-profile 未过 `vectors-admission`（套级拒绝，未取到案例） | 1 | 22 |
| out-of-profile：无该 profile 读器 | — | 1,811 |
| out-of-profile：旧记法里的 259"词表分歧" | — | 259 |
| out-of-profile：报告只给计数 | — | 216 |
| out-of-profile：多结论契约未实现 | — | 21 |
| 上游未给出可比判词（harness 拒跑 / 套级拒绝） | — | 1,850 |

合计 4,494，与包内回执 4,547 差 53：回执按 harness 实际派发成员计数，manifest 按声明条目计数。

**真正的缺口在 in-profile。** `vectors-scitt-cose`（27 例）测的是同一个 AEE 谓词的 COSE_Sign1 承载（CWT 声明 + RFC 9942 receipt），我方 rail 只吃 JSON，于是给出 `statement-type-unsupported / predicate-type-unsupported / statement-malformed` 一串兜底码；其中 17 例判词与期望一致、但理由不一致。这是"补一个承载层读器就能变绿"的唯一一处，已列为下一项工程。

**另一条给上游的实证。** 99 套里 77 套的 `MANIFEST.json` 不带 `predicateType`，覆盖 1,742 例，harness 只能凭 contract URL 猜路由。已作为第 4 条请求写入上游 #817 的最新评论。

**两条撤回。** 一是"改判词映射最便宜"（259 例 `invalid/statement-malformed` 实为 AEE profile 对外来谓词的规定动作）；二是"让 rail 读不懂就拒判"的补丁（实测把自家套件从 288/288 打成 287/288，并让 exit 2 在 harness 里记成 fail，零收益）。证据在 `拒判补丁_为何撤回_20261204.md`。

数据：`matrix99_v2.csv`，99 行，sha256 `d6ca96d9be73fa7bd9570713deb43a67205a88856d90fe60a2c1a276c6c8894e`。外部复现仍为 0。
