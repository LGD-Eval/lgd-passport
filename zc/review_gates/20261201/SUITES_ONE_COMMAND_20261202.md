# One command for the suites, and the scoring bug it caught — 2026-12-02

`run_suites.py` runs all seven adopted suites in one pass and prints one line:

```
SUITES 287/287 answered, 0 disagreements, 7 suites
```

Previously that number was assembled from seven separate driver runs, each with its
own report shape. Seven shapes is seven ways for a count to drift. Now it is computed
once, by one program, from the installed corpus — and the program has to prove it
would notice a wrong answer (`--selftest`).

## What it checks, per suite

| Suite | Case entry | How our verifier is called |
|---|---|---|
| `anchored-record-chain/v1` | `case.json` | `anchoredchain_verify.py <case> --json` |
| `a2a-agent-card-canonicalization` | `input` / `input_raw` | `jcs_verify.py <target> <input.json>` |
| `signature-coverage/v1` | `record.json` | `sigcov_verify.py <record> --json` |
| `agent-card-receipt/v1` | case dir | `cardreceipt_verify.py agent-card-receipt/v1 <dir> --json` |
| `credential-release/v1` | case dir | `cardreceipt_verify.py credential-release/v1 <dir> --json` |
| `evidence-state/v1` | `record.json` | `evidencestate_verify.py <record> --json` |
| `trace-registry-anchor/v1` | `case.json` | `traceanchor_verify.py <case> --json` |

## The bug this caught on the way in

The first run reported **230/238 answered, 6 disagreements**. Nothing was wrong with
the verifiers. The *scorer* was wrong, in two places, and both had been invisible
while each suite had its own hand-written driver:

1. **Target ownership.** I ran the four `a2-signatures-exclusion` cards on the
   `rfc8785` rail too. The corpus does not: `owns(rfc8785)` requires an
   `RFC8785-*` clause, and the exclusion clause belongs to `card-signing-input`
   only. RFC 8785 by itself has nothing to say about dropping `signatures`, so
   scoring those cards as rfc8785 failures invents a disagreement.
2. **What a rejection looks like on that rail.** For `a2-signatures-exclusion`
   cards marked `MUST-REJECT`, the expected answer is not "refuse with exit 1".
   It is *produce signing bytes and those bytes must not be the input you were
   handed* — i.e. the claimed canonical output must not still carry `signatures`.
   Scoring them as "should have exited 1" invented two more.

After both fixes: 110/110 on the two A2A rails (53 rfc8785 + 57 card-signing),
287/287 overall, 0 disagreements. The count did not change by one case; only the
claim behind it became true.

A third correction is quieter but matters for reading the number: **a refusal
counts as answered.** "Answered 271 of 287" was the count of cases where our
verifier emitted bytes. On every deny case the honest answer is a refusal, so that
counting method under-reports by exactly the number of cases the suite exists to
catch. `answered` now means "the verifier produced an answer, bytes or refusal",
which is what the suite means by it.

## The self-test, because a green runner proves nothing

```
$ python3 run_suites.py --selftest
PASS our verifier (baseline)   27/ 27 answered, disagreements=0
PASS always-anchored stub      27/ 27 answered, disagreements=20
PASS always-refuse stub        27/ 27 answered, disagreements=27
SELFTEST OK 3/3
```

The baseline is our own `traceanchor_verify.py`. The two stubs are deliberately
worthless — one always says `anchored`, one always exits 1. Both are caught, with
the exact disagreement counts. A runner that cannot fail is not measuring anything.

## Wired into the one-command check

`one_check.py` v3 adds `suites` as its seventh step, so the five-tier verdict now
reads the 287 cases directly:

```
registry  OK   STATUS AGG_OK
anchor    OK   STATUS ANCHORED
rfc3161   OK   STATUS ANCHORED
interop   OK   STATUS SHAPE_OK
matrix    OK   RESULT PASS 3/3
readme    OK   RESULT PASS 6/6
suites    OK   SUITES 287/287 answered, 0 disagreements, 7 suites
VERDICT OK | 两源皆验、信任根已钉
```

`--offline` still yields `UNATTESTED` (exit 2), `--no-pin` still yields `UNPINNED`
(exit 4), and `--selftest` is now 7/7 with `suites RED` folded in as a `FAILED`
case. `run_all.py` is unaffected: 23/23 offline.

## Boundary, unchanged

Same operator, self-run. 287 of 2,963 cases, 7 of 62 suites. The verifiers do not
import the suite's reference implementation; `SUITES_ALL_20261202.json` carries
`operator: "same operator (self-run)"` on its own first line so that stripping the
caveat requires editing the evidence.
