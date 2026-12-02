#!/usr/bin/env python3
"""anchors_corpus_runner.py — 用对手 pin 的 v0.4 验器跑他们自己的 34 条锚流语料（离线、witness 包喂数据）。

为什么这样做：
  `anchors_verify.py` 不提供注入 witness 的开关，它只会去 raw.githubusercontent.com 拉。
  语料把"这次运行期间 witness 平台应当返回的字节"钉在 witness/<id>.json 里，
  所以把 fetch_url 换成一个按 (repo, commit|ref) 查包的实现，就能在不联网取上游的前提下复现判词。
  这不是改他的判据：patch 只替换"从哪拿字节"，判据逻辑一行没动。

用法：
  python3 anchors_corpus_runner.py --corpus <corpora/vectors-anchor-stream> --verifier <anchors_verify.py> --out <json>
"""
import argparse
import base64
import contextlib
import importlib.util
import io
import json
import os
import re
import sys

EXIT_MEANING = {0: "VERIFY OK", 3: "VERIFY PARTIAL", 2: "VERIFY UNATTESTED", 4: "VERIFY UNPINNED", 1: "VERIFY FAILED"}


def load_verifier(path):
    spec = importlib.util.spec_from_file_location("anchors_verify_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parse_index(index_md):
    """从 INDEX.md 的成员表里取 期望结果/退出码/停止原因。"""
    rows = {}
    for line in index_md.splitlines():
        if not line.startswith("| `v"):
            continue
        cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        if len(cells) < 6:
            continue
        vid, kind, conds, outcome, exit_code = cells[0], cells[1], cells[2], cells[3], cells[4]
        reason = cells[5]
        rows[vid] = {
            "kind": kind,
            "conditions": [c for c in re.split(r"[,\s]+", conds) if c],
            "expectedOutcome": outcome,
            "expectedExit": int(exit_code),
            "expectedStopReason": None if reason.lower() == "none" else reason,
        }
    return rows


def make_fetcher(mod, bundle):
    """返回一个替换 mod.fetch_url 的实现：按 witness 包里钉的字节回应 witness 平台查询。"""
    by_ref = {}
    aw = bundle.get("activeWitness") or {}
    if aw:
        by_ref[(aw.get("repo"), aw.get("commit"))] = aw.get("bytesBase64")
    for e in bundle.get("byRef") or []:
        by_ref[(e.get("repo"), e.get("commit"))] = e.get("bytesBase64")
    db = bundle.get("defaultBranch") or {}
    if db:
        by_ref[(db.get("repo"), db.get("ref"))] = db.get("bytesBase64")

    original = mod.fetch_url

    def fetch(url, *, timeout=60.0):
        if url.startswith("file://"):
            return original(url, timeout=timeout)
        m = re.match(r"^https://raw\.githubusercontent\.com/([^/]+/[^/]+)/([^/]+)/(.+)$", url)
        if m:
            repo, ref, path = m.group(1), m.group(2), m.group(3)
            if path == "ANCHORS.jsonl" and (repo, ref) in by_ref:
                return base64.b64decode(by_ref[(repo, ref)])
            if (repo, ref) in by_ref:
                raise RuntimeError(f"witness bundle has no bytes for {repo}@{ref} path {path}")
            raise RuntimeError(f"witness bundle does not pin {repo}@{ref} (url {url})")
        return original(url, timeout=timeout)

    return fetch


def classify(exc_text):
    t = exc_text.lower()
    for key, pat in [
        ("digest-mismatch", r"digest"),
        ("truncation", r"truncat|shorter|missing sidecar|no sidecar"),
        ("witness-unreachable", r"unreachable|not reachable|does not pin|fetch"),
        ("trust-anchor", r"trust anchor|expect-witness|witness repo"),
        ("boundary", r"boundary|introduced"),
    ]:
        if re.search(pat, t):
            return key
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--verifier", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    idx = parse_index(open(os.path.join(args.corpus, "INDEX.md")).read())
    members = sorted(os.listdir(os.path.join(args.corpus, "streams")))
    rows, counts = [], {"reproduced": 0, "outcomeMismatch": 0, "stopReasonMismatch": 0, "crash": 0}

    for fn in members:
        vid = fn[:-len(".jsonl")]
        exp = idx.get(vid)
        bundle = json.load(open(os.path.join(args.corpus, "witness", f"{vid}.json")))
        mod = load_verifier(args.verifier)
        mod.fetch_url = make_fetcher(mod, bundle)

        stream = "file://" + os.path.abspath(os.path.join(args.corpus, "streams", fn))
        sidecar = "file://" + os.path.abspath(os.path.join(args.corpus, "sidecars", f"{vid}.json"))
        rec = {"id": vid, "expected": exp}
        err = ""
        rc = None
        buf_out, buf_err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                try:
                    rc = mod.main(["--anchors-url", stream, "--digests-url", sidecar,
                                   "--expect-witness-repo", "aos-standard/catalog"])
                except SystemExit as e:
                    rc = e.code if isinstance(e.code, int) else 1
        except Exception as e:  # 验器自己抛异常，也算一次未执行成功
            rc, err = -1, f"{type(e).__name__}: {e}"
            counts["crash"] += 1
        rec["exit"] = rc
        rec["outcome"] = EXIT_MEANING.get(rc, "ERROR" if rc is not None and rc >= 0 else "CRASH")
        rec["stderrFirstLine"] = (buf_err.getvalue().strip().splitlines() or [""])[0][:400]
        rec["stopReasonObserved"] = classify(buf_err.getvalue()) if buf_err.getvalue() else None
        rec["error"] = err or None
        if exp:
            ok_out = rec["outcome"] == exp["expectedOutcome"] and rc == exp["expectedExit"]
            ok_reason = (rec["stopReasonObserved"] == exp["expectedStopReason"])
            rec["outcomeMatches"] = ok_out
            rec["stopReasonMatches"] = ok_reason if exp["expectedStopReason"] else None
            if ok_out and (ok_reason or not exp["expectedStopReason"]):
                counts["reproduced"] += 1
            if not ok_out:
                counts["outcomeMismatch"] += 1
            elif not ok_reason:
                counts["stopReasonMismatch"] += 1
        rows.append(rec)

    doc = {
        "tool": "anchors_corpus_runner.py",
        "what": "run the pinned v0.4 verifier against its own 34-member ANCHORS-stream corpus, offline, with witness bytes taken from the corpus bundle",
        "verifierSha256_16": __import__("hashlib").sha256(open(args.verifier, "rb").read()).hexdigest()[:16],
        "corpus": "vectors-anchor-stream",
        "members": len(rows),
        "totals": counts,
        "run_by": "same operator",
        "note": "reproducing another project's corpus is not a conformance claim about our own verifier",
        "rows": rows,
    }
    json.dump(doc, open(args.out, "w"), indent=2, ensure_ascii=False)
    print(json.dumps({"members": len(rows), **counts}, ensure_ascii=False))
    for r in rows:
        if r.get("outcomeMatches") is False or r.get("stopReasonMatches") is False:
            print(f"  {r['id']}: exp {r['expected']['expectedOutcome']}/{r['expected']['expectedStopReason']} "
                  f"got {r['outcome']}/{r['stopReasonObserved']} exit={r['exit']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
