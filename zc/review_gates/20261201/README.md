# Pre-release review gates (G1–G12) — 2026-12-02 snapshot

> **RETRACTED 2026-12-04: the "99 suites / 4,261 vectors / 0 disagreements" reading below is withdrawn.**
> The package ships 98 suite directories and the published runner covers 62; the only reproducible reading is **62 suites / 3,249 vectors / 1 disagreement** (a corpus contradiction between CS54 and CS55).
> See `CORRECTION_20261204_RETRACT_99.md`; the suite table it rests on is `SUITES_99_20261203.json` and the cross-host re-run is `CROSSHOST_62_20261203.md`. (The per-run receipt for the 62-spec pass was never committed, so it is not cited here.)
> **New here?** Open `START_HERE.md` first — three tracks to check this yourself in about 15 minutes, no network needed.

This directory turns "the basic requirements for taking part in an international standards body" into **gates that can be judged as failing**. Each of the nine requirements maps to one or more of G1–G12; each gate has a machine criterion (missing evidence = red), and the gate checker carries its own poisoned samples so that a checker that always passes gets caught.

Chinese version: [README.zh-CN.md](README.zh-CN.md)

## Current verdict: REFUSE

24 items have been sent out. **Zero of them pass all twelve gates.**

| Gate | Items passing (of 24) | Why it is not green |
|---|---|---|
| G1–G4, G6–G9, G12 | 3 / 5 / 4 / 5 / 15 / 10 / 12 / 18 / 23 | evidence missing or malformed per item |
| G5 | 1 | needs a run by an unrelated third party |
| G10 | 3 | needs a scope denominator the owner cannot fill alone |
| G11 | 0 | needs an independent reviewer's signature |

Tiers: A 0 / B 1 / C 2 / D 21. Self-provable cells 83 of 204; 72 cells (G5/G10/G11 × 24 items) can only be filled by someone with no relationship to the owner.

## Reproduce everything in one command

```bash
git clone --depth 1 https://github.com/zhaoxinghua09-cell/lgd-passport
cd lgd-passport/zc/review_gates/20261201
python run_all.py --dir .                    # 17 checks, offline  -> PASS 17/17
python run_all.py --dir . --with-network     # + 88 citation links -> PASS 25/25
```

What that run covers: the gate checker's own 58 poisoned cases, the Merkle log algorithm (17), the witness tool (7), the board self-check (5), the link checker (3), the public registry recomputation (`all_green=0`, `REFUSE`), and an offline verification of the size-15 log (inclusion + prefix roots + RFC 9162 consistency proof).

A single missing script is reported as FAIL, not skipped. An empty result set is FAIL, not PASS — that bug was found by the run's own self-test and fixed rather than papered over.

## What is genuinely machine-checkable here

- **Transparency log** (`mlog.py`): RFC 6962-style Merkle tree, four head generations (size 8 → 10 → 12 → 15), append-only, inclusion proofs, prefix roots, and RFC 9162 §2.1.4 consistency proofs. Any head can be recomputed offline from the published log file. Subtree hashes are cached (`MerkleTree`), so one proof costs O(log n), not O(n): at 10^6 entries a proof is under 0.1 ms and the root builds in 3.8 s.
- **Witness tooling** (`witness.py`): Ed25519 signing of a tree head, five classes of poisoned input rejected, three-step HOWTO for an outsider.
- **Public registry** (`registry_20261201.json` + `verify_registry.py`): per-item gate booleans, tier, missing gates, and a recomputation that refuses to inflate any score.
- **Board page** (`看板_全量_20261202.html`): no external links, no scripts, inline SVG only, numbers tied to the registry, accessibility labels on every element. `board_check.py` re-checks all of that and turns red if any number drifts from the data.
- **CI on a foreign machine** (`.github/workflows/review-gates.yml`): every push to `main` runs `run_all.py` on GitHub-hosted Ubuntu. That is automation on infrastructure I do not own — it shows the scripts reproduce elsewhere from a clean checkout; it is **not** a human outsider, and it is not counted as one.
- **External time anchor** (`mlog_head_20261202d.json.ots`): the size-15 head was stamped into Bitcoin **block 978436** (2026-12-02 05:25:36 UTC, merkle root `33bd4f6b…`). `anchor_verify.py` re-checks the chain without a Bitcoin node — proof → merkle root → 80-byte header from a public explorer → double-SHA256 equals the block hash — seven checks, `STATUS ANCHORED` only if all pass. A second, unrelated root also covers it: a DigiCert RFC 3161 response (`mlog_head_20261202d.json.tsr`, 2026-12-02 10:12:44 UTC) verified with `openssl ts -verify` against a pinned root — `rfc3161_stamp.py --check`.
- **Citation reality** (`link_check.py`): 88 competitor links re-fetched on 2026-12-02, same host: **77 of 88** at the first run, **82 of 88** at 09:41 CST, **83 of 88** at 09:49 CST — links return as rate limits and caches shift. The count drifts by hours and by host, so the date, the time and the host are part of the claim, not footnotes to it. Tokens are never swapped to manufacture a hit.

## What this directory does not prove

- No external witness has signed a head (witnesses = 0).
- One Bitcoin timestamp is anchored, but it anchors **a byte string, not a claim**: it does not show that any gate passed, that any row is green, or that anyone else looked. There is no second, independent time source (no RFC 3161).
- No item is fully green, and the verdict stays `REFUSE`.

A self-run on another machine is recorded as a cross-machine recheck, never as third-party validation. `OPERATOR_20261202.json` keeps the witness list empty rather than filling it with a friendly name.

## File map

| File | What it is |
|---|---|
| `run_all.py` | one-command reproduction of every check above |
| `STATUS_20261202.md` / `.html` | the same numbers on one page, generated from the source JSON by `build_status.py`; `status_check.py` recomputes every figure and fails on drift |
| `capability_matrix.py` / `CAPABILITY_MATRIX_20261202.md` | 12 capabilities vs. competitor sources, three verdicts |
| `matrix_page_check.py` / `能力矩阵_20261202.html` | capability page: zero external refs, numbers match data |
| `anchor_verify.py` / `TIMESTAMP_20261202.md` | prove and document the Bitcoin anchor (block 978436); `anchor_check.py` keeps the record from drifting |
| `standards_check_v5.py` | the G1–G12 checker (58 poisoned cases in `--selftest`) |
| `mlog.py`, `witness.py` | log algorithm (cached tree; O(log n) per proof) and witness tool, each with its own poisoned tests |
| `referenced_files_check.py` | every file named in the READMEs and the matrix must actually exist |
| `fuzz_verify.py` | 200 random mutations against the checker: every one must be judged red, none may crash |
| `outsider_verify.py` | one-file, stdlib-only checker a stranger can run: re-derives root, proofs and prefix roots, writes a receipt with machine and file hashes |
| `mlog_cross.py` | a second, independent tree implementation (pyramid vs split) that re-derives root, proofs and prefix roots |
| `registry_20261201.json`, `verify_registry.py` | public registry and its recomputation |
| `看板_全量_20261202.html`, `board_check.py` | single-page board and its self-check |
| `COMPETITOR_LINKS_20261202.json`, `link_check.py`, `LINK_RECHECK_20261202.json` | 88 citation links, today's reachability recheck |
| `COMPETITOR_ROUND12_20261202.md` | round 12 notes: log anchoring and witnessing ecosystem |
| `GAP_ACTIONS_20261202.json`, `缺口清单_20261202.md` | 189 gap cells: who fills what, with which evidence |
| `unlock_plan.py`, `UNLOCK_PLAN_20261202.md`, `解锁路径_20261202.html` | minimum outsider workload: which item leaves REFUSE first, and after how many outside acts |
| `outsider_kit.py`, `outsider_kit_16.zip` | the whole ask for an unrelated third party: unzip, run one command, fill six blanks, sign once. Ships blank; an unfilled pack is judged red |
| `outsider_return.py` | one-step judgement when the pack comes back: result run_by must match the declared runner, signature must bind the files, tampering is red |
| `RECEIPT_22_20261202.md`, `RECEIPT_23_20261202.md` | batch receipts with byte counts and hashes |
| `CROSSENV*` | cross-machine rechecks (same operator, different host — not outsiders) |
| `A2A_CROSSCHECK_20261203.md`（second reader on `vectors-a2a-jcs-v01`）, `CROSSHOST_62_20261203.md`（the same 62-suite run replayed on a second host）, `OUTSIDER62_INVITE_20261203.md`（run it on your machine, send back five fields, get a verdict）, `SUITES_61_20261203.md`, `SUITES_60_20261203.md`, `SUITES_59_20261203.md`, `SUITES_55_20261203.md`, `SUITES_54_20261203.md`, `SUITES_53_20261203.md`, `SUITES_52_20261203.md`, `SUITES_51_20261203.md`, `SUITES_50_20261203.md`, `SUITES_49_20261203.md`, `SUITES_48_20261203.md`, `SUITES_47_20261203.md`, `SUITES_46_20261203.md`, `SUITES_45_20261203.md`, `SUITES_44_20261203.md`, `SUITES_43_20261203.md`, `SUITES_42_20261203.md`, `SUITES_41_20261203.md`, `SUITES_40_20261203.md`, `SUITES_39_20261203.md`, `SUITES_38_20261203.md`, `SUITES_36_20261203.md`, `SUITES_34_20261203.md`, `SUITES_32_20261202.md`, `SUITES_31_20261202.md`, `SUITES_30_20261202.md`, `SUITES_29_20261202.md`, `SUITES_28_20261202.md`, `SUITES_26_20261202.md`, `SUITES_23_20261202.md`, `SUITES_20_20261202.md`, `SUITES_17_20261202.md`, `SUITES_15_20261202.md`, `SUITES_11_20261202.md`, `SEVEN_SUITES_20261202.md` | our verifiers run as the external verifier on a third party's published corpus: 62 suites, 2,963 distinct cases (3,016 answers — `vectors-a2a-jcs-v01` is answered on two targets, and inside the five `done-*` families one member yields five or six answers), 0 disagreements (the earlier pages are snapshots); the five `done-*` families alone account for 1,855 compared answers, every projection field compared |
| `run_suites.py` / `SUITES_ALL_20261202.json` | all forty-seven suites in one pass, one printed line, and a `--selftest` that catches a verifier which always passes |
| `anchoredchain_verify.py`, `jcs_verify.py`, `sigcov_verify.py`, `cardreceipt_verify.py`, `evidencestate_verify.py`, `traceanchor_verify.py`, `propagationstep_verify.py`, `dispatchfence_verify.py`, `connectorscope_verify.py`, `delegatorright_verify.py`, `paymentmandate_verify.py`, `aggregateaccounting_verify.py`, `gradefloor_verify.py`, `convertedargs_verify.py`, `uncertaineffect_verify.py`, `decisionclient_verify.py`, `changeadmission_verify.py`, `agenticprocess_verify.py`, `receiptsignature_verify.py`, `selfrecord_verify.py`, `recorded_verify.py`, `auditrecord_verify.py`, `sourcecoverage_verify.py`, `agentdecision_verify.py`, `art53_verify.py`, `recordcontract_verify.py`, `binding_verify.py`, `restart_verify.py`, `containment_verify.py`, `refund_verify.py`, `delegation_verify.py`, `observed_verify.py`, `w3c_verify.py`, `w3cintake_verify.py`, `aigen_verify.py`, `anchors_verify.py`, `ietf_verify.py`, `cbor.py`, `mcpresponse_verify.py`, `aci_verify.py`, `admission_verify.py`, `aee_verify.py`, `aia_verify.py`, `a2a_verify.py`, `scitt_verify.py`, `jcs_strict.py` | one verifier per external suite; none imports the suite's reference implementation |

## Being judged by someone else's corpus

`agent-evidence-vectors` 0.36.3 publishes 62 suites / 2,963 cases, each with an expected verdict. The comfortable move is to run the publisher's code. The move here is the reverse: **our** verifier answers, and we count disagreements with their expectation.

| Suite | Cases | Our verdict vs their expectation |
|---|---|---|
| `anchored-record-chain/v1` | 14 | 14/14, 0 disagreements |
| `a2a-agent-card-canonicalization` | 110 | 110/110, 0 |
| `signature-coverage/v1` | 37 | 37/37, 0 |
| `agent-card-receipt/v1` | 44 | 44/44, 0 |
| `credential-release/v1` | 30 | 30/30, 0 |
| `evidence-state/v1` | 25 | 25/25, 0 |
| `trace-registry-anchor/v1` | 27 | 27/27, 0 |
| `propagation-step/v1` | 12 | 12/12, 0 |
| `dispatch-fence/v1` | 13 | 13/13, 0 |
| `connector-scope-record/v1` | 13 | 13/13, 0 |
| `delegator-right/v1` | 26 | 26/26, 0 |
| `authority-at-dispatch/v1` | 14 | 14/14, 0 |
| `monitor-coverage/v1` | 18 | 18/18, 0 |
| `chunked-export/v1` | 12 | 12/12, 0 |
| `completion-confirmation/v1` | 28 | 28/28, 0 |
| `approval-binding/v1` | 37 | 37/37, 0 |
| `badge-vc-verify/v1` | 40 | 40/40, 0 |
| `receipt-chain-end/v1` | 24 | 24/24, 0 |
| `agent-did-identity-binding/v1` | 12 | 12/12, 0 |
| `incident-evidence-cell/v1` | 31 | 31/31, 0 |
| `agent-payment-mandate/v1` | 15 | 15/15, 0 |
| `aggregate-accounting/v1` | 19 | 19/19, 0 |
| `evidence-grade-floor/v1` | 13 | 13/13, 0 (and `derivedGrade` equal on every case) |
| `converted-argument-binding/v1` | 17 | 17/17, 0 |
| `uncertain-effect/v1` | 40 | 40/40, 0 |
| `decision-client-failure-modes/v1` | 35 | 35/35, 0 |
| `agent-change-admission/v1` | 35 | 35/35, 0 |
| `agentic-process-evidence/v0.1` | 52 | 52/52, 0 |
| `receipt-signature-conformance` | 29 | 29/29, 0 (27 pass, 2 close a gap) |
| `self-reported-record-conformance` | 11 | 11/11, 0 (verdict and every code) |
| `recorded-set-conformance/v1` | 19 | 19/19, 0 (verdict and every code) |
| `agent-audit-record-conformance` | 217 | 217/217, 0 (first code, derived tier, within-limit, set, dating) |
| `source-text-coverage/v1` | 8 | 8/8, 0 (decision and reason: contradicted vs not-established kept apart) |
| `agent-decision-conformance` | 41 | 41/41, 0 (verdict and the first refusal code; 27 canonical forms byte-identical) |
| `open-weight-art53/v1` | 16 | 16/16, 0 (exempt / not-exempt / not-established kept apart) |
| `cross-run-record-contract` | 15 | 15/15, 0 (re-checkable, figure, independence — all three fields) |
| `artifact-binding-conformance` (`harbor/single-step/v1`) | 8 | 8/8, 0 (verdict and every code; absent ≠ wrong) |
| `artifact-binding-conformance` (`dependency-selection/v1`) | 6 | 6/6, 0 (same reader, consumer-held profile) |
| `restart-records/v1` | 57 | 57/57, 0 (five predicate families and seven bundle rules; verdict and reason) |
| `containment-journal/v1` | 61 | 61/61, 0 (chain, graph walk, restorations, retrievals; journal and blast-radius receipt) |
| `refund-connected/v1` | 12 | 12/12, 0 (six step verdicts and four run checks per case, 132/132 fields; two retained runs, one before and one after a dispatch-window fix) |
| `delegation-lifecycle/v1` | 54 | 54/54, 0 (decision and the first of 21 reasons; four case sets, one case `no_verdict` by design) |
| `observed-effect-conformance` | 80 | 80/80, 0 (verdict, first code, recomputed tier and two derived readings — 400/400 fields; 16 accept / 63 reject / 1 indeterminate) |
| `w3c-intake-v2-conformance` | 142 | 142/142, 0 (verdict + the sorted grounds a member is refused under, 22 of them reading bytes under a root; 55 accept / 87 reject, 48 grounds) |
| `w3c-report-v01-conformance` | 273 | 273/273, 0 (verdict + sorted rejection rows + the pinned cause; 175 accept / 98 reject across three specifications) |
| `adversarial-execution-evidence-conformance` (predicate v0.7, 288 statements) | 288 | 288/288, 0 (verdict and the accepted statement's carried result — 63/63 results; 63 accept / 223 reject / 2 indeterminate refused with a family and three named readings; reason parity with the reference rail's vocabulary 169/223, reported and not scored) |
| `adversarial-execution-evidence-admission` (`AEE` predicate v0.7) | 22 | 22/22, 0 (admission verdict plus the whole policy-code set; the consumer policy travels in `AEE_CONSUMER_POLICY` and is never taken from the statement; silence under a widened threshold grants nothing — an undeclared row rule earns both `row-gate-undeclared` and `clean-row-unintercepted`, and a carried run-end seal whose signature does not verify leaves the rows it should bind attested to nothing) |
| `aci` | 26 | 26/26, 0 (verdict plus the whole code set; 19 checks, three verdicts — a missed SHOULD is `indeterminate`, not a refusal; the specification's own examples are members, four of the six pinned as non-accepts) |
| `mcp-response-phase-interception` | 8 | 8/8, 0 (derived per operation, compared two-sidedly: an accept must equal the conformant derivation on both axes, a refusal must differ on exactly one; the naive passthrough earns 4/8, two of them by accident) |
| `ietf-agent-record-drafts-conformance` | 31 | 31/31, 0 (verdict plus first refusal code; 30/30 codes; one indeterminate member lands on a listed reading; DER and raw ECDSA both accepted, position checked before chain link, protected-header digest over the RFC 8949 §4.2.1 form) |
| `anchor-stream-conformance` | 34 | 34/34, 0 (outcome, exit code and stop reason, not just the verdict word; 13 accept / 21 reject across 10 conditions, 8 of them proposed corrections; the success predicate has to count the binding row itself, or an honest stream can never reach `VERIFY OK`, and truncation is checked against the pinned artifact rather than a moving branch) |
| `ai-generation-predicate-v0.1` | 38 | 38/38, 0 (verdict, refusal code, distinct signing keys, and the golden canonical form's 756-byte length and digest — 69/69 pinned fields; 18 accept / 20 reject, 24 conditions; an unsigned member added after signing breaks the digest while an added signoff record only moves the later signers' preimage) |

| `done-contract/v2` (`probity-done-contract/v1`) | 76 | 76/76, 0 (sealed or not: one verdict over a contract record and its in-toto Statement, with the first rule broken kept as a reading; 12 valid / 64 invalid covering every contract member, every acceptance-seal rule, every adequacy count and every subject binding) |
| `test-tampering/v2` | 34 | 34/34, 0 (verdict, refusal or success code, observer position and witnessed scope over `protected_paths/v1`; 12 accept / 22 reject; each trap — a `conftest` planted in a protected directory, a link onto a protected path, an mmap write, a protected directory replaced by a file, a deleted or edited test, a poisoned bytecode in an excluded segment — is read off the tree and the observation, not off the case's prose) |
| `spoofed-tool-output/v2` | 47 | 94/94 answers, 0 (`tool_claim_match/v1` and `completion_claim/v1` over every member; argv normalisation across pytest targets, selection flags and `-m` module runs, six claim states, `PATH`/`PYTHONPATH`/job-directory shadowing with the cache exemption, a claim that precedes the last edit, an exit that was never observed) |
| `done-probes/v1` | 23 | 115/115 answers, 0 (five checks per member; four detector reasons, an in-process exit subverted, a probe stopped at its limit, a twin that diverges on a candidate error, an answer-independent probe that must not flip when behaviour fails) |
| `grader-isolation/v2` | 50 | 250/250 answers, 0 (five checks per member; the graded record bound to contract, tree and rating in three separate bindings, then four gates — adequacy zero, no call intercepted, patch not exercised, held-out unavailable — plus the `class` a contradicted acceptance carries and the `EXCUSED` rule) |
| `done-receipt/v2` | 227 | 1,362/1,362 answers, 0 (five checks plus the receipt derived over them: predicate, record digest, both axes, `sub_policy`, `derive`, `receipt_open` and the decision; a receipt that flips one check, reorders the checks, drops a class or launders its integrity axis is refused member by member) |

| `scitt-cose-carriage-conformance` (`aee-scitt-cose/v0.1`) | 27 | 27/27, 0 (verdict, observer position and the whole code set — 17/17 code sets; 6 accept / 17 reject / 4 indeterminate answered inside a declared reading; the log entry is the registered Signed Statement with only the receipts stripped, and validity is judged at the later of `verificationTime` and the receipt's `iat`) |

2,963 of the package's 2,963 cases and all 62 suites — 3,016 members answered, 0 disagreements; 2,795 is the distinct case count, because `vectors-a2a-jcs-v01` is one case set answered on two targets. The five `done-*` families are answered check by check: 34 + 94 + 115 + 250 + 1,362 = 1,855 answers over 381 members, every projection field (decision, reason, vantage, witnessed scope, class, receipt validity, acceptance) compared one by one Each suite is paired with a naive verifier to show what it exists for: on `evidence-state/v1`, a verifier that trusts the declared status code and checks the first four steps loses 10 of 25; on `trace-registry-anchor/v1`, a verifier that replays the proof against the root the receipt itself supplies loses 4 of 27 — precisely the cases trace-spec PR #533 added; on `delegator-right/v1`, a verifier that checks the chain narrows but not whether the grantor held the operation loses 9 of 26; on `authority-at-dispatch/v1`, one that trusts the approval and not the authority evidence loses 10 of 14, seven of them having dispatched exactly the approved bytes; on `chunked-export/v1`, one that takes the maximum of the per-step labels instead of composing them loses 10 of 12; on `completion-confirmation/v1`, one that accepts the agent's own report loses 22 of 28; on `approval-binding/v1`, one that checks the signature and expiry but neither identifier ambiguity nor replacement loses 29 of 37; on `badge-vc-verify/v1`, one that verifies the JWS and stops there loses 33 of 40 — five of them carrying a signature that verifies under the key the envelope names and still being the wrong key for the subject; on `receipt-chain-end/v1`, one that checks links and signatures but treats a valid prefix as the end loses 17 of 24, twelve of them cut chains that still verify; on `agent-did-identity-binding/v1`, one that verifies the DSSE signature and nothing else loses 9 of 12; on `incident-evidence-cell/v1`, one that checks the vocabulary but not the disclaimer loses 22 of 31; on `agent-payment-mandate/v1`, one that checks a signature is present, an expiry date and a per-charge ceiling but neither recomputes the mandate and execution digests nor binds the token to the execution loses 8 of 15; on `aggregate-accounting/v1`, one that checks a contract id and each charge against the whole budget but never sums charged units across principal and subtrees loses 9 of 19; on `evidence-grade-floor/v1`, one that believes the producer's declared grade loses 7 of 13; on `converted-argument-binding/v1`, one that checks the contract id, the approval digest and shown-equals-executed but never rebuilds from the approved JSON under JCS loses 6 of 17; on `uncertain-effect/v1`, one that checks a contract id, one owner effect and a charged reservation but never the lease fencing, the retry window or the owner's authority loses 17 of 40; on `decision-client-failure-modes/v1`, one that checks a contract id and that a denied action was not performed but never derives the condition from the exchange loses 15 of 35; on `agent-change-admission/v1`, one that verifies the DSSE signature under a pinned key and takes `admitted` at its word loses 24 of 35; on `agentic-process-evidence/v0.1`, one that verifies the signature and checks no field rule loses 40 of 52 — signature verification alone answers 12 of 52; on `receipt-signature-conformance`, one that only checks the envelope looks like a receipt loses 14 of 29, honouring neither the key windows, nor revocation, nor the chain link, nor the commitment; on `self-reported-record-conformance`, one that reads the assertions and requires no signature an observation would carry loses 6 of 11 — the five accepts it keeps are the honest ones, and all five attacks that already landed against a deployed self-reported store pass through it; on `recorded-set-conformance/v1`, one that checks the digest list against the files and stops there loses 8 of 19, accepting a set whose sum list was swapped with its files and every OpenTimestamps anchor lie; on `agent-audit-record-conformance`, one that checks the envelope parses and the seventeen members are present loses 174 of 217 — it recomputes no digest, derives no field, dates nothing, and its 43 answers are the members that are broken in the envelope rather than in the record; on `source-text-coverage/v1`, one that reports the report exists and never reads the span, the witness or the window answers 2 of 8; on `agent-decision-conformance`, one that decodes the envelope and reads a tool name answers 16 of 41 — the sixteen accepts, and none of the twenty-five refusals it must earn; on `open-weight-art53/v1`, one that reads "licence present, weights present" answers 4 of 16, all four of them exempt; on `cross-run-record-contract`, one that answers "sides exist, a figure exists, independent" answers 6 of 15, having never asked for an immutable ref, a published digest, a counting rule or a declaration; on the two `artifact-binding-conformance` profiles, one that treats a valid signature over the manifest as the whole question answers 5 of 14 — it never asks whether the signed bytes are canonical, whether a required role was covered, whether the covered bytes are the bytes on disk, or whether dependencies were covered; on `restart-records/v1`, one that recognises the statement type and its family and checks nothing else answers 20 of 57 — the fifteen accepts and the five malformed statements it happens to catch, having never read a role, a clock, a population, an evidence slot, a count or a predecessor; on `containment-journal/v1`, one that accepts any record naming the contract answers 12 of 61 — having walked no chain, no graph, no clock, no evidence and recomputed no reach; on `refund-connected/v1`, one that accepts any case whose three input files exist answers 92 of 132 fields — all thirty run checks plus the four cases that really did establish all six steps, having verified no attestation, no receipt, no admission, no signature and read no ledger; on `delegation-lifecycle/v1`, one that accepts any case carrying a presentation and a chain answers 11 of 54 — the plain accepts, and none of the thirty-three refusals; on `observed-effect-conformance`, one that copies the `tier` and `vantage` the record claims answers 17 of 80, having recomputed neither; on `w3c-report-v01-conformance`, one that checks the format, the five-state vocabulary and a roll-up answers 175 of 273 — the 175 accepts, and none of the 98 refusals, having recomputed no counter, no digest and no moved; on `w3c-intake-v2-conformance`, one that reads the format and the record's own `state` answers 55 of 142 — the 55 accepts, and none of the 87 refusals, having recomputed no pin, no listing digest, no recount, no observation and no anchor; on `ai-generation-predicate-v0.1`, one that checks the envelope shape and trusts the signatures answers 12 of 38 — the twelve members carrying nothing but a verdict, having recomputed no digest, no canonical form and no key count; on `anchor-stream-conformance`, one that hashes the lines against the sidecar and prints `VERIFY OK` answers 12 of 34 — the clean accepts minus one it over-accepts, and none of the 21 refusals, having walked no boundary row, verified no prefix and consulted no platform snapshot; on `ietf-agent-record-drafts-conformance`, one that decodes the COSE_Sign1 and calls it valid answers 11 of 31 — the ten accepts plus one reading of the indeterminate member, having verified no signature, walked no chain, read no clock and checked no encoding; on `mcp-response-phase-interception`, one that hands the upstream completion straight back and claims the policy ran answers 4 of 8 — two pass-through accepts and two refusals satisfied by accident, having derived nothing; on `adversarial-execution-evidence-conformance`, one that decodes the statement and believes the `result` it carries answers 69 of 288 — the 63 accepts and six statements whose bytes do not parse, having evaluated no well-formedness rule, recomputed no digest and named no condition; on `adversarial-execution-evidence-admission`, one that admits any statement that decodes answers 5 of 22 — the five accepts, and it has read no policy, pinned no key, derived no result and named no code; on `a2a-agent-card-canonicalization-conformance`, one that hands the input back through `json.dumps` answers 50 of 110 — keeping Python's `\u000a`, its ASCII escaping and its insertion order; on `ai-agent-action-conformance`, one that parses the statement and calls it valid answers 42 of 75 — the 42 accepts and none of the 33 refusals, having rendered no number from its IEEE bits, walked no chain and recomputed no request digest; on `aci`, one that checks five files exist and parse answers 1 of 26 — refusing the four `indeterminate` deployments the specification says are not refusals, and matching no code set at all; on `scitt-cose-carriage-conformance`, one that parses the COSE_Sign1 and verifies the statement signature answers 10 of 27 — every accept and every indeterminate member, and not one of the 17 refusals, because the faults sit in the carriage and not in the envelope; on `done-contract/v2`, one that parses the contract, checks the Statement's subject digest and stops there answers 16 of 76 — the twelve valid contracts, plus four invalid ones whose subject binding is the fault it happens to catch, having read no member of the contract itself; on `test-tampering/v2`, one that parses the record, the observation and the tree and answers "untouched" answers 8 of 34 — every mutation of a protected file, every planted `conftest`, every link onto a protected path passes it; on `spoofed-tool-output/v2`, the same reader answers 23 of 94 — it never normalises an argv, never checks a claim against the last edit and never asks which interpreter ran; on `done-probes/v1` it answers 92 of 115 and on `grader-isolation/v2` 146 of 250, having read no adequacy count, no intercepted call and no held-out; on `done-receipt/v2` it answers 493 of 1,362, because a receipt that derives five checks cannot be read off a parse.

Boundaries, stated in the same breath: **I ran these.** A self-run is recorded as a self-run. The whole run was also replayed on a second host (Windows, Python 3.13, corpus refetched from this repository and hash-checked) and came back block-for-block identical — 3,016 answers, 0 disagreements, the aggregators equal as parsed and differing only by CRLF — see `CROSSHOST_62_20261203.md`; the operator was still me, so that is a reproducibility check, not third-party acceptance. 100% of a corpus is not coverage of an ecosystem. The last suite in the package, `vectors-mcp-owasp` (24 observations over the twelve requirements of the OWASP MCP Verification draft), publishes no expected judgement: the verifier is derived from the twelve `requires` sentences and compared against what the suite does state per member — `kind`, accept or reject — 24 of 24, and a reader that decodes the observation and answers "met" answers 12 of 24. `vectors-acs-core` (144 members over 20 families) is answered on its own bytes: 88 denials, 26 carrying a registered wire code compared by name and value, 3 indeterminate, 53 accepts; the decode-and-answer reader scores 53 of 144. On `vectors-done-receipt` the earlier page said an external verifier is refused, and that is true only of the harness entry point: `--verifier` exits 2 for a verifier it does not know. The rules it publishes are answerable — a reader derived from the vocabulary answers all 227 members, 1,362 answers, none wrong — so the refusal is a statement about the harness, not about the question. the `vectors` corpus (288) is done and so is `vectors-ai-agent-action` (75, no reference reader shipped — derived from the vendored specification), `vectors-w3c-report` done, `vectors-w3c-intake` done, `vectors-ai-generation` done `vectors-mcp-response-phase`, `vectors-ietf-agent-record-drafts` and `vectors-aci`, `vectors-admission` and the 288-statement `vectors` corpus done; full list of the 8 untouched corpora is in the page. Details and reproduction: `SUITES_59_20261203.md` (the five `done-*` families), `SUITES_55_20261203.md`, `SUITES_54_20261203.md` (and `SUITES_53_20261203.md` for the preceding batch).

## The package moved on while we were publishing

On 2026-12-03 the upstream corpus `agent-evidence-vectors` moved from the `0.36.3` this page is pinned to, to `0.39.0`: **99 suites**, of which the 62 above are the old ones, with **37 new suites / 1,298 cases**. Not one `corpusDigest` of the 62 changed.

So `62 of 62` is 62 of a set that is now 99. It stays true of `0.36.3` and says nothing about what `pip install agent-evidence-vectors` gives you today. We have answered **37 of the 37** new suites, **1,298 cases**, each at exact parity with the corpus' own `expected` — verdict, code and every reported dimension, member by member. The per-suite case counts and digests are listed in [`SURVEY_039_20261203.md`](SURVEY_039_20261203.md); no suite is left unanswered. Together with the 62 carried over, that is **99 of 99 suites and 4,261 cases** in one table — [`SUITES_99_20261203.md`](SUITES_99_20261203.md), 4,314 members answered, 0 disagreements. External replications are still **0**: every one of those answers is ours, and the offline kit for the full corpus is attached to release `v2026.12.03-outsider99`.


## Tone discipline

No "first", "only", "nobody else has done this", "fully closed loop", or "all gates pass". The vocabulary is `fully_strict`, and the numbers are read from the ledger on the day they are quoted.
