#!/usr/bin/env bash
# outsider62_run.sh — run the 62-suite comparison on YOUR machine, from scratch.
#
# What it does, in order:
#   1. installs the pinned corpus package (agent-evidence-vectors==0.36.3)
#   2. downloads this repository at the pinned commit (codeload zip)
#   3. runs our verifiers against the corpus: python run_suites.py --quiet
#   4. writes external62_result.json: your host, your python, the totals,
#      and the sha256 of the aggregator you produced
#
# It never trusts, and never needs, any file from our side except the public
# repository at a pinned commit. You do not have to send us your aggregator
# unless you want the per-member comparison; the totals + digest are enough
# for us to say whether we reproduce.
#
# Fill the two empty fields (runner / affiliation) yourself. We do not fill them.
#
# usage:  bash outsider62_run.sh            (in a fresh empty directory)
set -euo pipefail

COMMIT="c764aa33501071b22b7427e4a1c30de4a959a6d0"
PKG="agent-evidence-vectors==0.36.3"
REPO="zhaoxinghua09-cell/lgd-passport"
OUT="external62_result.json"

echo "[1/4] python: $(python3 -V 2>&1 || python -V 2>&1)"
PY=$(command -v python3 || command -v python)
"$PY" -m pip install --quiet "$PKG"

echo "[2/4] fetching repository at $COMMIT"
curl -sSL --retry 5 --retry-all-errors -o repo.zip \
  "https://codeload.github.com/$REPO/zip/$COMMIT"
rm -rf repo && mkdir repo && (cd repo && unzip -q ../repo.zip)
GATES="$(find repo -type d -name 20261201 | head -1)"
test -n "$GATES" || { echo "gate directory not found"; exit 2; }

echo "[3/4] running 62 suites in $GATES"
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
(cd "$GATES" && PYTHONUTF8=1 PYTHONIOENCODING=utf-8 "$PY" run_suites.py --quiet)
END=$(date -u +%Y-%m-%dT%H:%M:%SZ)

echo "[4/4] writing $OUT"
AGG="$GATES/SUITES_ALL_20261202.json"
test -f "$AGG" || { echo "aggregator not produced"; exit 3; }
"$PY" - "$AGG" "$OUT" "$COMMIT" "$PKG" "$START" "$END" <<'PY'
import sys, json, hashlib, platform
agg, out, commit, pkg, start, end = sys.argv[1:7]
raw = open(agg, "rb").read()
d = json.loads(raw)
rec = {
    "what": "62-suite replay, produced on a machine that is not ours",
    "repo": "zhaoxinghua09-cell/lgd-passport",
    "commit": commit,
    "corpus_package": pkg,
    "started_utc": start,
    "finished_utc": end,
    "host": {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "python_implementation": platform.python_implementation(),
    },
    "aggregator_sha256": hashlib.sha256(raw).hexdigest(),
    "aggregator_bytes": len(raw),
    "totals": d.get("totals"),
    "suites_run": d.get("suites_run"),
    "suites_total_in_package": d.get("suites_total_in_package"),
    "vectors_total_in_package": d.get("vectors_total_in_package"),
    "per_suite": [{"suite": s.get("suite"), "answered": s.get("answered"),
                   "disagreements": s.get("disagreements")} for s in d.get("results", [])],
    "runner": "",
    "affiliation": "",
    "independent_of_author": None,
}
json.dump(rec, open(out, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
print("wrote", out)
PY

echo
echo "Done. Now:"
echo "  1. open $OUT and fill \"runner\", \"affiliation\", \"independent_of_author\": true"
echo "  2. send back $OUT (and SUITES_ALL_20261202.json if you are willing — it is what makes"
echo "     the per-member comparison possible; the totals alone only prove the summary line)"
echo "  3. we run outsider62_check.py on what you sent and publish the verdict, pass or fail"
