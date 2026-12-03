# Independent replay of all 62 conformance suites: 2,963 cases, 3,016 answers, 0 disagreements

*This is the exact text that would be posted as an issue on the corpus project, in a repository that publishes third-party conformance corpora. Nothing else would be attached.*

## Who is writing, and about what

We build verifiers for review gates: programs that read an evidence record and decide whether it satisfies the rule it claims to satisfy. `agent-evidence-vectors` (version 0.36.3) is a pip package that publishes 62 **conformance suites** — collections of test cases with an expected answer, in the sense a test vector file is a case with an expected output.

In such a suite a **member** is one case: a directory of input files plus the judgment the corpus author expects for it. To **answer** a member means: read those input files, and emit a judgment — accept, reject with a code, or "cannot determine, and here is why" — which is then compared with the expected one. To **replay** the corpus means: run our answers over all members of all suites and count where we differ from the expected judgments.

Each suite carries a `MANIFEST.json` whose `corpusDigest` field is a hash over that suite's members, so a replay can show it read the same bytes the publisher froze. The package itself is how those directories are shipped; our driver uses it only to locate them.

## What was run

Our 61 per-suite verifier scripts (`*_verify.py`, one per suite plus a few split readers) answer those members. They are not the publisher's code: none of them imports the package `agent_evidence_vectors` or mentions it. On a checkout of the repository this claim can be checked with `grep -R "agent_evidence_vectors" --include='*_verify.py' .`, which returns no lines. That shows we did not read the publisher's reference code. It does not by itself show our reading is right — only the comparison with expected judgments does that.

## What came out

- 62 of 62 suites answered.
- **2,963 distinct cases**, answered **3,016 times**. The difference has two causes and is not an arithmetic error: one case set (`vectors-a2a-jcs-v01`) is answered against two different targets, and inside the five `done-*` suites (`done-receipt`, `done-probes`, `test-tampering`, `spoofed-tool-output`, `grader-isolation`) a single member produces five or six answers, because one receipt carries five checks that each have to be judged on their own. Those five suites alone account for 34 + 94 + 115 + 250 + 1,362 = 1,855 answers.
- **0 disagreements** with the expected judgment published by each suite.

The aggregate file `SUITES_ALL_20261202.json` lists, for every suite, each member's expected judgment next to our answer, so a reader can compare them without trusting either side. After downloading it, its SHA-256 should read `825dd621744c85813ddb04311f3318708d3a9b500735bb2949b7e6a0505858e7`; if it does not, the aggregate is not the one this post describes.

We also ship, next to each full verifier, a deliberately shallow one in `naive/`: a reader that decodes the envelope and accepts it, to show which judgments cannot be reached that way. On `vectors-acs-core` that shallow reader gets 53 of 144; on `done-receipt` 493 of 1,362; on `w3c-report` 175 of 273. Those numbers show the shallow reader is poor. They do not show the corpora are hard, and we do not claim they are.

One suite is different. `vectors-mcp-owasp` publishes no expected judgment at all: each member states only a `kind`, either `accept` or `reject` — whether the observation shows the requirement met or unmet, with no code and no reasoning attached. (`kind` is therefore not a synonym for our three-way verdict; it is a two-way label the suite itself defines.) Our verifier for it is derived from the twelve `requires` sentences in the OWASP MCP Verification draft, one function per requirement, and matches all 24 observations on `kind`. We record that basis explicitly in the aggregate (`expectationBasis`) rather than implying a verdict basis the suite does not state.

The same run was repeated once on a second machine — Windows, Python 3.13, corpus re-fetched from PyPI and hash-checked before running — and produced identical results block for block; the only byte difference was CRLF line endings from Windows text mode. Two machines, one of them not the one the numbers first came from, is what that replay supports; it is not a claim of platform independence in general.

## What this does and does not show

It shows that an independently written reader lands where the publisher's expected judgments land, on every member of every suite, and that the outcome repeated on a second machine.

It does **not** show that anyone else has reproduced it. Every answer so far was produced by the same operator, on machines we control. We count external replications separately and that count is currently **zero** — which is the reason for the next section, not a rhetorical flourish.

It does **not** show ecosystem coverage: answering 100% of one corpus is 100% of that corpus.

## The kit, so the number can be refuted

In an empty directory, download `outsider62_run.sh` (or `outsider62_run.ps1` on Windows) and run it. It installs the pinned package, downloads the repository at the pinned commit, runs all 62 suites, and writes `external62_result.json` with your host, your Python version, the totals, and the SHA-256 of the aggregate you produced. It sends nothing anywhere.

You then fill three fields in that file yourself — `runner`, `affiliation`, `independent_of_author` — and send it back. The checker `outsider62_check.py` in the same repository judges it on five checks: those three fields, the pinned commit, the totals, every suite's answer count, and — if you attach your aggregate — its digest and a member-by-member comparison with ours. It returns PASS, FAIL, or INCOMPLETE; a file without those three fields returns INCOMPLETE, never PASS.

Two cases are worth stating precisely. The checker has a self-test that runs a clean record, a tampered record and an unsigned record; the clean one must pass, the tampered one must fail, and the unsigned one must come back INCOMPLETE — an INCOMPLETE in that self-test is the expected outcome for the unsigned case, not a defect. And when the checker is pointed at our own dry-run record, which carries our name rather than a stranger's, it also returns INCOMPLETE: we cannot satisfy our own gate.

If it returns FAIL, we publish the first divergent suite, the member, and the field that differs, and we withdraw the number above. If it returns PASS, you become the first external node and we will say so — naming you only if you agree.

Repository: `https://github.com/zhaoxinghua09-cell/lgd-passport`, path `zc/review_gates/20261201/` (invite `OUTSIDER62_INVITE_20261203.md`, checker `outsider62_check.py`, replay scripts `outsider62_run.sh` / `outsider62_run.ps1`).
