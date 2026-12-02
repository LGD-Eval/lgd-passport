# 竞品能力矩阵（12 项）

生成时间 2026-12-02｜出处 `lgd-passport zc/review_gates/20261201 @ main`｜结论 **REFUSE**

| # | 能力 | 我们的产物与读数 | 竞品依据（当日实测可达） | 判词 |
|---|---|---|---|---|
| C1 | Append-only Merkle log with inclusion proof | mlog verify 15/15；树头 size=15，root 2e7eb7cb…；自测 17/17；第二实现（mlog_cross --all）四代 39 条证明 39 个前缀根全对；规模基准 1,000 至 1,000,000 条：建树 3.75 s、包含证明 5/5 成立、n/2→n 一致性成立 | [RFC 9162 (CT v2)](https://www.rfc-editor.org/rfc/rfc9162.html)<br>[Google Trillian](https://github.com/google/trillian) | aligned |
| C2 | Merkle consistency proof between two tree sizes | 8→12、12→15 两段一致性证明各节点逐层校验 True；自测含 fr==旧根 负向投毒 | [RFC 9162 §2.1.4](https://www.rfc-editor.org/rfc/rfc9162.html) | aligned |
| C3 | Public tree head, readable without credentials | 头文件 444 B，落在公开仓，匿名 raw 可取 | [Rekor log API](https://rekor.sigstore.dev/api/v1/log) | partial |
| C4 | Witness cosigning of tree heads | Ed25519 自测 7/7（含五条投毒）；拿错头验签 FAIL exit 1（负向） | [Sigsum](https://www.sigsum.org/)<br>[witness.dev](https://witness.dev/docs/) | partial |
| C5 | External time anchoring of the head | 树头打进比特币区块 978436（2026-12-02 05:25:36 UTC，merkle root 33bd4f6b…）；anchor_verify.py 七条：证明可解、根=文件 sha256、被见证消息 32 B、区块头取自 blockstream、头部 dSHA256=区块哈希、头内根=被见证消息；不依赖本地比特币节点；anchor_check.py 五条防记录被改口径（自测 5/5，含两处投毒）；另加 RFC 3161：DigiCert 应答 6,007 B（2026-12-02 10:12:44 UTC），摘要与头部一致，用钉住的 DigiCert Trusted Root G4 验签 OK；rfc3161_stamp.py 七条 + 自测 5/5。两条互不相干的信任根（算力 / 商用 CA）指向同一摘要。 | [OpenTimestamps](https://opentimestamps.org/)<br>[FreeTSA (RFC 3161)](https://freetsa.org/)<br>[RFC 3161 TSP](https://datatracker.ietf.org/doc/html/rfc3161) | aligned |
| C6 | One-command reproducible audit | run_all 离线 18/18、带网 19/19 PASS；缺脚本记 FAIL 不跳过；GitHub 托管 Ubuntu 干净检出跑同一条命令；云主机按线上文件逐件补齐后同结果 | [in-toto-verify CLI](https://in-toto.readthedocs.io/en/latest/command-line-tools/in-toto-verify.html)<br>[slsa-verifier](https://github.com/slsa-framework/slsa-verifier) | aligned |
| C7 | Poison/negative testing of one's own checks | 判器 58/58、看板 15/15+5/5、README 6/6+5/5、日志 17/17、见证 7/7；核验器随机破坏 200 次：判红 200、放过 0、崩溃 0 | [OpenID conformance programme](https://openid.net/openid4vp-and-openid4vci-conformance-tests-are-complete-and-open-for-self-certification/)<br>[W3C VC API issuer test suite](https://w3c-ccg.github.io/vc-api-issuer-test-suite/) | aligned |
| C8 | Reproduction by an unrelated party | 跨机 6 次全绿，但每次都是同一操作者 | [OpenSSF Scorecard viewer](https://scorecard.dev/viewer/) | gap |
| C9 | Independent human sign-off | 判据 11/11，但真实签字 0 份（G11 0/24） | [OpenID certification](https://openid.net/certification/) | gap |
| C10 | Public machine-readable registry + independent verifier | verify_registry 7/7；registry 24 件、items 逐条可复算 | [bestpractices.dev projects](https://www.bestpractices.dev/en/projects) | aligned |
| C11 | Gated sample-size denominators (no invented denominators) | universe 对齐自测 10/10；G10 仍 3/24 —— 分母是真跑出来的，不是补的 | [bestpractices.dev projects.json](https://www.bestpractices.dev/en/projects.json) | partial |
| C12 | Algorithm-agnostic re-derivation of published hashes | 四代 8/10/12/15：根全对、39 条包含证明逐元素相同且可还原、39 个前缀根全对；自测 6/6（五条投毒） | [RFC 9162 (CT v2)](https://www.rfc-editor.org/rfc/rfc9162.html)<br>[Google Trillian](https://github.com/google/trillian) | aligned |

## 判词口径

- `aligned`：有产物、有可复算读数、机制形态与竞品同类
- `partial`：产物在，但缺关键一环（如无外部监视方）
- `gap`：没有产物，或产物存在但证据等级不成立

## 结论

mandatory 三项 C5 / C8 / C9 中 C5 已 aligned（比特币区块 978436），C8、C9 仍为 gap：无无关系第三方复现、无真人签字。时间锚只证明树头何时存在，不证明任何门通过。

全绿件数 0、G11 0/24、见证人 0、时间锚 0 —— 矩阵不改变验收结论。
