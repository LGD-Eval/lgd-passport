# Our verifier as an external verifier — suite 3: `signature-coverage/v1`

**English first, 中文在后.**

## English

**Result: 37 of 37 vectors answered, 0 disagreements, 0 suite refusals.** The rail is
`external`: the corpus package drives the verifier as a black box through
`sigcov_verify.py <record.json> --json`, and nothing in the verifier imports
corpus code.

The suite's rule is one sentence, and it is the one this verifier implements:
*the signature input must determine everything a reader can read — if two records
read differently, they may not share a signature input.* Eight checks run in the
order the corpus README fixes, and the first one that fires is the answer:

| # | check | refuses |
|---|---|---|
| 1 | `contract_id_missing` | a record naming no contract |
| 2 | `contract_id_unknown` | a record naming another contract |
| 3 | `signature_invalid` | a signature that does not verify over the payload bytes exactly as carried |
| 4 | `payload_repeated_member` | signed bytes repeating a member at any depth, on decoded names (`"\u0064ecision"` counts as `decision`) |
| 5 | `number_not_interoperable` | an integer past ±(2^53−1), in the payload or in the source |
| 6 | `source_repeated_key` | a source repeating a key at any depth, values equal or not, under an excluded key or not |
| 7 | `reading_differs_from_signed` | outside the declared exclusions, a source and payload that differ — by value, by type (`true` against `1`), by member set, or by key folding |
| 8 | `consumer_reads_unsigned` | a consumer relying on a key the signer declared outside the signature |

Two deliberate distinctions make the hard cases work. Numbers compare by value but
across types only for numbers (`1.0` against `1` passes, `true` against `1` does
not), and keys compare on their decoded names byte for byte, so `Decision` and
`decision`, or `résumé` in NFC and NFD, are two members and not one.

**Both crypto paths were run.** With `cryptography 45.0.7`: 37/37. With the package
hidden from the interpreter so the binary fallback takes over (`openssl 3.0.2`,
SPKI PEM built locally): 37/37. Neither path is decorative.

**The corpus is not vacuous.** A control verifier that only checks the signature
gets 26 of the 28 deny cases wrong — it reads every row as `signature_covers_reading`.
That is the failure this suite exists to catch, and our verifier does not fall into it.

**Where this leaves the external-suite track:** 3 suites, 161 vectors, 62 suites and
2,963 vectors offered — about 5.4% coverage. Still **run by the same operator**; no
third party has returned a result, so no external-node count moves.

## 中文

**结果：37 条全 answered，0 disagreements，0 suiteRefusals。** 轨道是 `external`：
套件以黑盒方式驱动 `sigcov_verify.py <record.json> --json`，验器内部不 import 套件任何代码。

该套件只有一句规则，也是本验器实现的规则：**签名输入必须决定读者能读到的一切——两条记录若读法不同，就不该共用一个签名输入。** 八项检查按套件 README 定的顺序跑，先命中即判词：

1. `contract_id_missing` —— 记录没写契约；
2. `contract_id_unknown` —— 写的是别的契约；
3. `signature_invalid` —— 签名在“按原样携带的载荷字节”上验不过；
4. `payload_repeated_member` —— 签名字节在任意深度重复成员，按**解码后**的键名判定（`"\u0064ecision"` 就是 `decision`）；
5. `number_not_interoperable` —— 载荷或源里出现超出 ±(2^53−1) 的整数；
6. `source_repeated_key` —— 源在任意深度重复键，值相同与否、是否在被声明排除的键下都不影响判定；
7. `reading_differs_from_signed` —— 在声明排除的键之外，源与载荷不一致：值不同、类型不同（`true` 对 `1`）、成员集合不同、键被折叠；
8. `consumer_reads_unsigned` —— 消费方读了签名方声明在签名之外的键。

两处刻意的分寸让难例成立：数字按值比较，但只有数字之间可以跨类型（`1.0` 对 `1` 通过，`true` 对 `1` 不通过）；键按解码后的名字逐字节比较，所以 `Decision` 与 `decision`、NFC 与 NFD 的 `résumé` 是两条成员，不是一条。

**两条密码路径都跑了。** `cryptography 45.0.7`：37/37；把该包从解释器里藏起来让二进制兜底接管（`openssl 3.0.2`，本地拼 SPKI PEM）：同样 37/37。两条都是真的。

**语料不是空转。** 一个只验签名的对照验器，在 28 条 deny 里错 26 条——它把每条都读成 `signature_covers_reading`。这正是这套语料要抓的失败，本验器没有掉进去。

**外部套件这条线现在的位置：** 3 套件、161 条，全套件 62 套件 / 2,963 条，覆盖约 5.4%。仍为**同操作者自跑**，无第三方回传，外部节点计数不动。
