# The evidence bar in this field, and where we stand

2026-12-04. Written to answer one question honestly: among the parties doing SCITT receipts and
agent-evidence conformance, what does the *best* publish as checkable evidence, and does our
output clear that bar?

Short answer: on artifacts we now match or lead nearly everywhere. On the one axis that decides
whether anyone believes us — a named outsider running the kit — the best in this field has two
and we have zero.

## What each party actually publishes

| party | implementation breadth | corpus | frozen before run | neutral-machine replay | **named external replay** | negative controls |
| --- | --- | --- | --- | --- | --- | --- |
| CCF profile (`draft-ietf-scitt-receipts-ccf-profile`) | C++ signer; C++ and Python verifiers; Go (`microsoft/cosesign1go`); internal C# — about four languages | conformance-oriented, not a published corpus count | not published as frozen file | not published | none | not published |
| Azure SDK (`CcfReceipt`) | reference types in one SDK | — | — | — | none | — |
| OIDF conformance suite | suite is public, per-implementation certification results are listed | test suite published | suite versioned | certification labs run it | institutional certification, not a named peer | suite-internal |
| WEXP (IETF 127 hackathon) | two appraisers | 124 spec-derived cases | **yes, expectations frozen before the run** | yes | **two, named: Laurent Lemonnier (89/89 and 35/35), Songbo Bu (37 unit tests + two suites)** | partial |
| continuity-receipt line | Python, Rust, JS | 80 fixtures + public conformance referee | referee is public | yes | not named publicly | referee-embedded |
| **ours (this repo)** | Python, Node, Go, Rust — **four, all first-party** | 288 + 27 + 22, plus 99-suite table split by profile | **yes**, RFC 3161-stamped | **yes**, ubuntu + windows runners, and now offline | **none. 0.** | **10 mutations × 4 languages, each tied to an exact code set** |

## Where we are ahead, and by how much

- **Defect discovery in someone else's corpus.** We found and published two upstream problems with
  reproduction: an `exp` claim placed 82,800 s after its own `verificationTime` (contradicting the
  member's expected verdict), and 77 of 99 `MANIFEST.json` files carrying no `predicateType`
  (1,742 cases). Neither CCF nor WEXP publishes a comparable finding against another party's
  assumptions. This is the clearest lead we hold, and it is a lead in *criticism*, which is cheap
  to dismiss unless the reproduction is airtight — which is why the kit matters.
- **Negative controls.** Ten mutations of an admitted member, each required to surface a named
  rejection reason in an exact code set, run across four languages. Nothing comparable is
  published by the others. A reader can verify our harness fails when it should, not only that it
  passes.
- **Declared profiles.** Three profiles routed by a declared dispatcher, with exit 2 and no verdict
  line for anything unrecognised. CCF's profile is narrower (receipts); WEXP tests appraisers.
- **Replay friction.** The kit now needs no network and no prior install: `./run.sh` on CPython
  3.12, linux x86_64 or win amd64, from bare metal.

## Where we trail

- **Named external replay: 2 versus 0.** WEXP got Laurent Lemonnier and Songbo Bu to run its
  cases and put their names next to the numbers. That is the whole difference between "they say it
  works" and "someone else says it works". Everything else in this table is a supporting act.
- **Blindness.** WEXP froze expectations before running. Our freeze is stamped after our own run,
  so it proves the artifact was not edited later, not that the numbers were committed before they
  were seen. The distinction is stated in `KIT_PORTABILITY_20261204.md` and in `_honest_scope`.
- **Institutional weight.** OIDF certifications are run by accredited labs and listed. A single
  engineer's kit is not that, and no amount of engineering makes it that.
- **Breadth of *product*.** CCF has a working signer inside an actual confidential-computing
  stack; we have readers and no signer. Four languages of verification do not add up to one
  deployed issuer.

## What "best" would look like, concretely

1. A named outsider runs `interop-kit-cose-r9.zip`, gets 288/288, 26/27, 22/22, 22/22, and signs
   the six-field receipt. One is enough to end the 0.
2. A second, separate corpus the author has never read — then a freeze stamped before the run
   means something.
3. An issuer side: receipts we generate, not only receipts we check.

Until (1) happens, the honest sentence about this work is: **breadth at parity with the field,
defect-finding and negative controls ahead of it, third-party reproduction absent.** That sentence
is what this repo publishes; the rest is instrumentation.

## 中文摘要

本文把这一领域各方真正公开的可核验证物并排列出：CCF 四语言但无公开语料/无具名复跑；Azure 仅参考实现；OIDF 有机构认证而非同伴复跑；WEXP（IETF 127）有两次具名外部复跑（Laurent Lemonnier 89/89 与 35/35；Songbo Bu 37 单测 + 两组套件）且在跑前冻结期望；continuity-receipt 有公开 referee。我们四语言、冻结加时间戳、负控 10×4、能离线复跑，并在**发现别人语料缺陷**上领先；但**具名外部复跑 2 : 0** 是决定性差距，且我们的冻结在自跑之后，不等于盲测。结论口径：广度与领域最好并齐，缺陷发现与负控领先，第三方复跑缺席——只有第 1 条（一位具名外人跑一次并签回执）能把这个 0 变成 1。
