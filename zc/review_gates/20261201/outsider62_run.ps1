# outsider62_run.ps1 — the same three steps on Windows PowerShell.
#
#  1. installs agent-evidence-vectors==0.36.3
#  2. downloads the repository at a pinned commit
#  3. runs the 62 suites and writes external62_result.json
#
# You fill "runner", "affiliation", "independent_of_author" yourself.
#
# usage:  pwsh outsider62_run.ps1     (run inside a fresh empty directory)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$COMMIT = "c764aa33501071b22b7427e4a1c30de4a959a6d0"
$PKG    = "agent-evidence-vectors==0.36.3"
$REPO   = "zhaoxinghua09-cell/lgd-passport"
$OUT    = "external62_result.json"

Write-Host "[1/4] python: $(python -V 2>&1)"
python -m pip install --quiet $PKG

Write-Host "[2/4] fetching repository at $COMMIT"
curl.exe -sSL --retry 5 --retry-all-errors -o repo.zip "https://codeload.github.com/$REPO/zip/$COMMIT"
if (Test-Path repo) { Remove-Item repo -Recurse -Force }
Expand-Archive -Path repo.zip -DestinationPath repo -Force
$GATES = Get-ChildItem repo -Recurse -Directory -Filter 20261201 | Select-Object -First 1
if (-not $GATES) { throw "gate directory not found" }

Write-Host "[3/4] running 62 suites in $($GATES.FullName)"
$START = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
Push-Location $GATES.FullName
$env:PYTHONUTF8 = "1"; $env:PYTHONIOENCODING = "utf-8"
python run_suites.py --quiet
Pop-Location
$END = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

Write-Host "[4/4] writing $OUT"
$AGG = Join-Path $GATES.FullName "SUITES_ALL_20261202.json"
if (-not (Test-Path $AGG)) { throw "aggregator not produced" }

python - $AGG $OUT $COMMIT $PKG $START $END @'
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
    "host": {"platform": platform.platform(), "machine": platform.machine(),
             "python": platform.python_version(),
             "python_implementation": platform.python_implementation()},
    "aggregator_sha256": hashlib.sha256(raw).hexdigest(),
    "aggregator_bytes": len(raw),
    "totals": d.get("totals"),
    "suites_run": d.get("suites_run"),
    "suites_total_in_package": d.get("suites_total_in_package"),
    "vectors_total_in_package": d.get("vectors_total_in_package"),
    "per_suite": [{"suite": s.get("suite"), "answered": s.get("answered"),
                   "disagreements": s.get("disagreements")} for s in d.get("results", [])],
    "runner": "", "affiliation": "", "independent_of_author": None,
}
json.dump(rec, open(out, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
print("wrote", out)
'@

Write-Host ""
Write-Host "Done. Fill runner / affiliation / independent_of_author, then send the file back."
