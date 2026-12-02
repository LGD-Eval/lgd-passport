# Seven external suites, our verifier on the other side — 2026-12-02

A third party publishes `agent-evidence-vectors` 0.36.3: 62 suites, 2,963 cases, each case carrying an `expected` verdict and a reason. The usual move is to run **their** code and report "pass". The move taken here is the reverse: **our** verifiers answer, in our own verdict vocabulary, and we count how often we disagree with their expectation.

Result: **287 of 287 answered, 0 disagreements, across 7 of 62 suites.** `main` = `84ea683b`; CI green on all seven commits.

| # | Suite | Cases | Our verifier | Checks | Commit | CI |
|---|---|---|---|---|---|---|
| 1 | `anchored-record-chain/v1` | 14/14 | `anchoredchain_verify.py` | JCS + Ed25519 | `650bd552` | [46899837053](https://github.com/zhaoxinghua09-cell/lgd-passport/actions/runs/46899837053) |
| 2 | `a2a-agent-card-canonicalization` | 110/110 (57 + 53) | `jcs_verify.py` | RFC 8785 canonicalization | `1455a315` | [46900755514](https://github.com/zhaoxinghua09-cell/lgd-passport/actions/runs/46900755514) |
| 3 | `signature-coverage/v1` | 37/37 | `sigcov_verify.py` | 8 | `87c0622e` | [46901902409](https://github.com/zhaoxinghua09-cell/lgd-passport/actions/runs/46901902409) |
| 4 | `agent-card-receipt/v1` | 44/44 | `cardreceipt_verify.py` | 11 | `a605eb47` | [46903003668](https://github.com/zhaoxinghua09-cell/lgd-passport/actions/runs/46903003668) |
| 5 | `credential-release/v1` | 30/30 | `cardreceipt_verify.py` | 18 | `1860fa74` | [46903799659](https://github.com/zhaoxinghua09-cell/lgd-passport/actions/runs/46903799659) |
| 6 | `evidence-state/v1` | 25/25 | `evidencestate_verify.py` | 9 | `e5305865` | [46904725295](https://github.com/zhaoxinghua09-cell/lgd-passport/actions/runs/46904725295) |
| 7 | `trace-registry-anchor/v1` | 27/27 | `traceanchor_verify.py` | 9 | `84ea683b` | [46905438197](https://github.com/zhaoxinghua09-cell/lgd-passport/actions/runs/46905438197) |

Machine-readable: `SEVEN_SUITES_20261202.json`. Per-suite evidence: `AEE_OUR_VERIFIER_20261202.json`, `AEE_OUR_VERIFIER_ROUND2_20261202.json`, `SIGCOV_OUR_VERIFIER_20261202.json`, `CARD_RECEIPT_OUR_VERIFIER_20261202.json`, `CREDENTIAL_RELEASE_OUR_VERIFIER_20261202.json`, `EVIDENCE_STATE_OUR_VERIFIER_20261202.json`, `TRACE_ANCHOR_OUR_VERIFIER_20261202.json`.

## What "no import" means here

None of the verifiers imports the suite's reference implementation. The reference modules (`anchoredchain.py`, `a2ajcs.py`, `cardreceipt.py`, `evidencestate.py`, `traceanchor.py`, `signaturecoverage.py`) were read as **rule text**, then the rules were re-implemented: RFC 8785 locally, Ed25519 through `cryptography` (with an `openssl` fallback), Merkle folding by hand. If either side had a bug the two would agree only by coincidence, and the 0-disagreement count would not be evidence.

Four contract shapes had to be met, because the suites do not agree on how to call a verifier:

- `<verifier> <case-dir>/record.json --json` — signature-coverage, evidence-state
- `<verifier> <suite> <case-dir> --json` — agent-card-receipt, credential-release
- `<verifier> <case-dir>/case.json --json` — trace-registry-anchor
- `<verifier> <target> <input.json>` — the two A2A JCS rails

## The part that matters more than the pass count

Each suite was paired with a **naive verifier** of the same cases, to show what the suite is actually for:

| Suite | Naive verifier | What it gets wrong |
|---|---|---|
| `evidence-state/v1` | trusts the case's declared status code, checks steps 1–4 only | **10 of 25** |
| `trace-registry-anchor/v1` | accepts everything | 27 of 27 |
| `trace-registry-anchor/v1` | replays the proof against the root the **receipt itself** supplies | **4 of 27**: `self-anchored-with-real-entry`, `receipt-root-lies`, `receipt-subtree-root`, `receipt-count-lies` |

That second row is the whole point of trace-spec PR #533: a receipt that carries its own root can always prove itself. A verifier that does not insist on folding to a root it did not receive from the receipt agrees with a lie. The four cases are exactly the ones that catch it, and they are exactly the ones a same-root replay passes.

Two smaller findings carried into the verifiers:

- `cardreceipt_verify.py` answers two suites with one implementation. Before `credential-release` it checked 11 things; it now checks 18, and the receipt suite still returns 44/44 afterwards — the change did not buy the new suite at the old suite's expense.
- `releasedAt` is the only clock in `credential-release/v1`, and a credential is not allowed to outlive the receipt that released it. Both are derived, not asserted.

## What this does not claim

- **Same operator.** I ran these. It is a self-run, recorded as a self-run. It is not a third-party validation, and `run_by` in any receipt stays `same operator` until someone else actually runs it.
- **7 of 62 is 9.7% of the published corpus**, not coverage of the ecosystem. 287 of 2,963 cases.
- Several suites were deliberately **not** attempted: `vectors-agent-audit-record` (217 cases, 17 required predicates where rule order is itself the criterion) and `vectors-done-receipt` (227). Attempting them badly would inflate a count and prove less than attempting nothing.
- Passing a suite says our reading of a published rule matches the publisher's expected verdict on their cases. It does not say the rule is right, and it does not say anyone adopted it.

## Reproduce

```bash
pip install agent-evidence-vectors==0.36.3
python -m agent_evidence_vectors.run_vectors --vectors <corpus-dir> \
  --verifier "python3 traceanchor_verify.py {case}/case.json --json" \
  --report out.json
```

The runner prints `answered N of M cases, X disagreements`. `{case}` is substituted per case. Any verifier that exits non-zero on a rejection still counts as answered — the verdict comes from the JSON, not the exit code.
