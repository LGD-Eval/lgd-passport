# outsider kit — 99 suites, 4,261 cases

This kit is for someone who is not us. It answers the whole published corpus of
`agent-evidence-vectors==0.39.0`: 62 suites carried over from `0.36.3` and 37 added in `0.39.0`.

## What you need

Python 3.10+. Two suites verify ES256 signatures; if `cryptography` is installed those paths use it,
otherwise `ocsfverify.py` and `dnsverify.py` carry their own arithmetic. Nothing here imports the corpus
package or calls its reference reader.

```
pip install agent-evidence-vectors==0.39.0
```

## What to run

```
python - <<'PY'
import agent_evidence_vectors, os
print(os.path.dirname(agent_evidence_vectors.__file__))
PY
```

That prints the package directory; its `corpora/` holds one directory per suite, each with a
`MANIFEST.json` listing `suite`, `corpusDigest`, and `vectors[]` (`path` or `file`, plus `expected`).

Then, for each suite in `SUITES_99_20261203.json`, run the named verifier over each member and compare
its answer to `expected`: verdict first, then the code or reason the suite publishes, then every
`dimensions` entry it reports. `dns-aid-sig-binding/v1` and `ocsf-decision/v1` have no reference
implementation upstream; their rows say so.

`SUITES_ALL_20261202.json` is the same thing for the 62 older suites, with every member's own row.

## What to send back

For each suite: cases, answered, disagreements, and any member where your reading differs — with the
member id, your verdict, and the corpus' expected. A single suite answered independently is worth
more than a whole-corpus endorsement: it is the first outside answer this repository would have.

## What this kit is not

It is not a claim that 99 suites cover the field, and it is not evidence that we reproduced anything.
It is the material for you to say so, or to say where we are wrong.
