# Replay kit portability: r4–r6 were broken, r7 is the first honest artifact

2026-12-04. Written after the first real execution of `kit-replay.yml` on GitHub-hosted runners.

## What was claimed, and what was tested

The kit was advertised in issue #4 as something an outsider could download and run. Until today it had only ever run on the author's machine. `kit-replay.yml` had been committed but never dispatched — the 356 prior runs in this repo are all `publish` and `review-gates`.

Four dispatches later, the claim was falsified three times before it held.

| run | kit | ubuntu | windows | what it proved |
|---|---|---|---|---|
| 47343775299 | r4 | fail, 288 vectors → 0 | fail | kit was not self-contained |
| 47346142442 | r5 | success | fail | vendoring fixed one cause, the harness path quoting broke the other |
| 47347086102 | r6 | success | layers all pass, step red | design exit 1 inherited by the step |
| 47348029615 | r7 | success | success | — |

## The four defects

1. **Private import.** `aee_rail_dispatch.py` did `from uibc_core import aee`. `uibc_core` lives only in the author's site-packages; it is not on PyPI. On a clean runner every vector scores 0. Fix: vendor `aee.py` (63,940 B), `merkle.py` (329 lines) and `canonical.py` (283 lines) verbatim into `aee_core/` — they depend only on each other via relative imports and on the standard library — and import from there.
2. **Cross-drive relpath.** The upstream harness computes `os.path.relpath(suite_dir, report_base)`. On Windows, corpus on `C:` and checkout on `D:` raises `ValueError: path is on mount 'D:', start on mount 'C:'`. Fix: `run.ps1` copies the kit to a directory under `$env:TEMP` so both sides share a drive.
3. **Backslash in `--verifier`.** The harness splits the verifier command on spaces and does not unescape Windows paths, so `C:\...\kit\aee_rail_dispatch.py` was reassembled as one run-together token and never found. Fix: pass forward slashes.
4. **Expected failure inherited.** `check_exp_direction.py` exits 1 on purpose — the contradiction it prints is the correct answer about the upstream corpus. `run.ps1` let that code escape, so a green run looked red. Fix: print `assertion exit=$LASTEXITCODE (1 = expected answer)` and `exit 0`, after copying reports back to the invocation directory.

## Consequence for the artifacts

- `DEPRECATED-interop-kit-cose-r4.zip` (56103 B, asset 830600509)
- `DEPRECATED-interop-kit-cose-r5.zip` (91653 B, asset 832330999)
- `DEPRECATED-interop-kit-cose-r6.zip` (74298 B, asset 832353499)

Renamed rather than deleted, so the failure is on record and nobody downloads one by mistake.

- `interop-kit-cose-r7.zip` — 74,515 B, asset **832376289**, sha256 `ccc994c2918d52d4c6125a3be61f30c2e05a69b2f66c0413e1ee0f2c7946171c`, 24 files in `SHA256SUMS` all `OK`.

Re-freezing r7 meant recomputing every `kit_files` digest in `EXPECTATIONS_FROZEN.json`, re-issuing the RFC 3161 query, and re-stamping. FreeTSA (`https://freetsa.org/tsr`) began returning a 259-byte HTML error page to this host today after six retries; the stamp is from `http://timestamp.sectigo.com`. DigiCert rejected the request (91 B). The README no longer contains the TSA serial literally — it prints the command to read it — because a serial written into a file that is itself hashed into the frozen set creates a fixpoint loop.

## What r7 does and does not establish

Does: the kit is self-contained (no private dependency), portable across Linux and Windows runners, and its numbers match the frozen expectations on a machine that is not the author's — 288/288, 26/27, 22/22, 22/22, `verify_frozen.py` exit 0.

Does not: constitute a third-party replay. The workflow, its credentials and its dispatch authority are all the author's. A GitHub-hosted runner is a neutral *machine*, not a neutral *operator*. `external_replay` remains 0.

Also does not: establish predictive blindness. The freeze is stamped after the author's own run, so it attests "unchanged since publication", not "committed before results were seen". A genuine blind test needs corpus the author has not read.

## Residual risks

- The vendored `aee_core` is a copy; when `uibc_core` moves, the kit silently diverges until someone re-vendors. There is no automated drift check, only the frozen suite numbers, which would catch a behavioural change but not a commented-out one.
- `run.ps1` now exits 0 unconditionally at the end. If a *future* suite genuinely fails, the verdict still comes from `verify_frozen.py`, not from the script's exit code. That is by design but worth stating: the assertion exit is deliberately not the gate.
- Windows layer timings are ~3× ubuntu's; nothing asserts a time bound, so a hung verifier would be caught only by the workflow's own timeout.
