#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""outsider62_check.py — 判断「第三方在自己机器上复跑 62 套」的回传是否成立。

思路：不靠自觉，靠比对。回传只是一个 JSON，加上（可选）他跑出来的聚合件。
我们把他给的每一层与仓内已发布的那一份对上：总计、逐套计数、逐成员判词。

判据（任一不过即 FAIL，缺件是 INCOMPLETE，不冒充 PASS）：
  C1 回传字段齐：runner、affiliation 非空，independent_of_author 为 true
     —— 这三项由回传人自己填，我们不代填。填不出来就说明「谁跑的」没有着落。
  C2 commit 与钉版一致（否则他跑的不是这一版，判词没有可比性）
  C3 totals 与已发布一致，且 suites_run = 62
  C4 per_suite 的每一套 answers / disagreements 与已发布一致
  C5 若附了聚合件：sha256 与回传里记的一致，且 results 与已发布深度相等
     （只比内容，不比字节：Windows 会写 CRLF，那是序列化差异）

用法：
  python outsider62_check.py --result external62_result.json
        [--aggregator SUITES_ALL_20261202.json] [--expected SUITES_ALL_20261202.json]
        [--out verdict.json]
  python outsider62_check.py --selftest
"""
import argparse, json, hashlib, sys, os, tempfile

PIN_COMMIT = "c764aa33501071b22b7427e4a1c30de4a959a6d0"
HERE = os.path.dirname(os.path.abspath(__file__))
DEF_EXPECTED = os.path.join(HERE, "SUITES_ALL_20261202.json")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def check(result_path, expected_path, agg_path=None):
    rs = {"checks": [], "status": None, "notes": []}

    def add(name, ok, detail=""):
        rs["checks"].append({"check": name, "ok": bool(ok), "detail": detail})

    if not os.path.isfile(result_path):
        add("C1 present", False, "result file missing")
        rs["status"] = "FAIL"
        return rs
    rec = json.load(open(result_path, encoding="utf-8"))

    # C1
    runner = (rec.get("runner") or "").strip()
    affil = (rec.get("affiliation") or "").strip()
    indep = rec.get("independent_of_author") is True
    if not (runner and affil and indep):
        add("C1 provenance", False,
            "runner=%r affiliation=%r independent=%r — filled by the sender, not by us"
            % (runner[:60], affil[:60], rec.get("independent_of_author")))
        rs["status"] = "INCOMPLETE"
        return rs
    add("C1 provenance", True, "runner=%s, affiliation=%s" % (runner[:60], affil[:60]))

    # C2
    add("C2 commit", rec.get("commit") == PIN_COMMIT, "got %s" % rec.get("commit"))

    exp = json.load(open(expected_path, encoding="utf-8"))

    # C3
    got_tot = rec.get("totals") or {}
    want_tot = exp.get("totals") or {}
    ok3 = all(got_tot.get(k) == want_tot.get(k) for k in ("vectors", "answered", "disagreements"))
    ok3 = ok3 and rec.get("suites_run") == exp.get("suites_run")
    add("C3 totals", ok3, "got %s suites=%s / want %s suites=%s"
        % (json.dumps(got_tot), rec.get("suites_run"), json.dumps(want_tot), exp.get("suites_run")))

    # C4
    want = {s["suite"]: s for s in exp.get("results", [])}
    got = {s.get("suite"): s for s in (rec.get("per_suite") or [])}
    diffs = []
    for sid in sorted(set(want) | set(got)):
        w, g = want.get(sid), got.get(sid)
        if w is None:
            diffs.append("%s only in returned" % sid)
        elif g is None:
            diffs.append("%s missing from returned" % sid)
        elif (w.get("answered"), w.get("disagreements")) != (g.get("answered"), g.get("disagreements")):
            diffs.append("%s answers %s/%s want %s/%s"
                         % (sid, g.get("answered"), g.get("disagreements"),
                            w.get("answered"), w.get("disagreements")))
    add("C4 per-suite", not diffs, "; ".join(diffs[:5]) or "62 suites match")

    # C5
    if agg_path:
        if not os.path.isfile(agg_path):
            add("C5 aggregator", False, "aggregator file missing")
        else:
            h = sha256_file(agg_path)
            size = os.path.getsize(agg_path)
            same_digest = h == rec.get("aggregator_sha256")
            add("C5a aggregator digest", same_digest,
                "sent %s, on disk %s" % ((rec.get("aggregator_sha256") or "")[:16], h[:16]))
            raw = open(agg_path, "rb").read()
            d = json.loads(raw)
            deep = d.get("results") == exp.get("results")
            add("C5b per-member verdicts", deep,
                "results deep-equal" if deep else "results differ")
            if not deep:
                for i, (a, b) in enumerate(zip(d.get("results", []), exp.get("results", []))):
                    if a != b:
                        keys = [k for k in set(a) | set(b) if a.get(k) != b.get(k)]
                        rs["notes"].append("first divergent suite #%d %s keys=%s"
                                           % (i, a.get("suite"), keys))
                        break
            if deep and size != rec.get("aggregator_bytes"):
                rs["notes"].append("bytes %d vs reported %s — CRLF or formatting only"
                                   % (size, rec.get("aggregator_bytes")))
    else:
        rs["notes"].append("no aggregator attached: C5 skipped, so only the summary line is proven")

    failed = [c for c in rs["checks"] if not c["ok"]]
    rs["status"] = "PASS" if not failed else "FAIL"
    return rs


def selftest():
    exp = json.load(open(DEF_EXPECTED, encoding="utf-8"))
    rec = {
        "commit": PIN_COMMIT,
        "totals": exp["totals"], "suites_run": exp["suites_run"],
        "per_suite": [{"suite": s["suite"], "answered": s.get("answered"),
                       "disagreements": s.get("disagreements")} for s in exp["results"]],
        "aggregator_sha256": sha256_file(DEF_EXPECTED),
        "aggregator_bytes": os.path.getsize(DEF_EXPECTED),
        "runner": "selftest", "affiliation": "selftest",
        "independent_of_author": True,
    }
    td = tempfile.mkdtemp(prefix="outs62_selftest_")
    p = os.path.join(td, "selftest_result.json")
    json.dump(rec, open(p, "w", encoding="utf-8"))
    ok1 = check(p, DEF_EXPECTED, DEF_EXPECTED)["status"] == "PASS"

    rec2 = dict(rec)
    rec2["per_suite"] = [dict(x) for x in rec["per_suite"]]
    rec2["per_suite"][0]["answered"] += 1
    p2 = os.path.join(td, "selftest_tampered.json")
    json.dump(rec2, open(p2, "w", encoding="utf-8"))
    ok2 = check(p2, DEF_EXPECTED)["status"] == "FAIL"

    rec3 = dict(rec)
    rec3["runner"] = ""
    p3 = os.path.join(td, "selftest_norunner.json")
    json.dump(rec3, open(p3, "w", encoding="utf-8"))
    ok3 = check(p3, DEF_EXPECTED)["status"] == "INCOMPLETE"

    for f in (p, p2, p3):
        os.remove(f)
    os.rmdir(td)
    print("selftest: pass-on-clean=%s fail-on-tamper=%s incomplete-on-anonymous=%s"
          % (ok1, ok2, ok3))
    return 0 if (ok1 and ok2 and ok3) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--result")
    ap.add_argument("--aggregator")
    ap.add_argument("--expected", default=DEF_EXPECTED)
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    if not a.result:
        ap.error("--result or --selftest")
    rs = check(a.result, a.expected, a.aggregator)
    js = json.dumps(rs, indent=2, ensure_ascii=False)
    if a.out:
        open(a.out, "w", encoding="utf-8").write(js + "\n")
    print(js)
    sys.exit(0 if rs["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
