# Third reading, 2026-12-03 — the two suites that had no reference now do

Until today, `dns-aid-sig-binding/v1` and `ocsf-decision/v1` were the only two of the 99 suites in `agent-evidence-vectors==0.39.0` that shipped no Python reference reader (a checker that judges each member against `MANIFEST.json` — here called a reference reader, not a reference to anything else). We answered both from the rule text and the published `expected` codes, and said so in writing, because a reading with nothing to measure against is the weakest reading in the set.

At 12:09 on 2026-12-03 the upstream repository pushed reference readers onto `main`: `corpora/vectors-dns-aid-sig-v01/check_vectors.py` and `corpora/vectors-ocsf-decision/check_vectors.py`, with `digest.py` alongside each. The 0.39.0 package on PyPI still does not contain them — the readers exist only on `main`, after the release. So the sentence in our first draft was true when written and false by the time we checked it. That is the whole reason the letter was withdrawn and redrafted before anything was sent.

## What we ran, and where

- Corpus: `agent-evidence-vectors==0.39.0` from PyPI, both suite directories as shipped.
- Their readers: the two `check_vectors.py` files taken from `main`, byte for byte, with their sibling `digest.py`.
- Their dependency: `agent-evidence-verify` from PyPI (the `ocsf_decision` module is the judge their `check_vectors.py` imports); `cryptography` for the DNS suite's ES256 verification.
- Their own command, unmodified: `check_vectors.py` with no arguments, which judges every member and compares against `MANIFEST.json`.

## Result

| suite | members | their reader | our reader | corpus `expected` |
| --- | --- | --- | --- | --- |
| `dns-aid-sig-binding/v1` | 33 | 33/33, exit 0 — "33 of 33 members behave as MANIFEST.json declares" | 33/33 | 33/33 |
| `ocsf-decision/v1` | 33 | 33/33, exit 0 — "33 members, 0 failures" | 33/33 | 33/33 |

Three readings now agree on all 66 members: theirs, ours, and the corpus' own declared answers. Before today there were two; the missing leg was the one we could not supply because it is not ours to write.

## What this does and does not change

It changes one sentence: those two suites no longer rest on our reading alone. At least one reading that is not ours — the upstream maintainers' own judge — lands on the same 66 answers, and it does so from their implementation, not from our kit.

It does not change the boundary line. Their judge is their implementation checking their corpus; two parties agreeing is still two parties, and it is not a third-party replication of our numbers. **Independent third-party replications of our results remain 0** — a reader that is theirs is not a reader that is unrelated to us. What is now recorded is that the last two "no reference" gaps are closed, on their side, by them.

## Reproduce

```
python3 -m venv v && v/bin/pip install agent-evidence-vectors==0.39.0 agent-evidence-verify cryptography
C=v/lib/python3.*/site-packages/agent_evidence_vectors/corpora
cp -r $C/vectors-dns-aid-sig-v01 w && cd w
curl -O https://raw.githubusercontent.com/probityai/agent-evidence-vectors/main/corpora/vectors-dns-aid-sig-v01/check_vectors.py
curl -O https://raw.githubusercontent.com/probityai/agent-evidence-vectors/main/corpora/vectors-dns-aid-sig-v01/digest.py
../v/bin/python check_vectors.py     # 33 of 33 members behave as MANIFEST.json declares
```

Same shape for `vectors-ocsf-decision`; it prints `33 members, 0 failures`.

Run by the same operator as the rest of this work — this is a reproduction of their reference, not an outsider's test of ours.