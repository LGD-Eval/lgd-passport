# -*- coding: utf-8 -*-
"""link_check.py —— 竞品引用链接的当日直达复核（只读，不改任何记录）

读 COMPETITOR_LINKS_20261202.json，逐条 GET，检查：
  1 HTTP 状态是否仍为 200
  2 事前登记的 token 是否仍出现在正文（大小写不敏感）
  3 字节数与登记值的差异（仅记录，不判红——页面会变）

输出三类：still_ok / changed(200 但 token 未命中) / unreachable(非 200 或异常)
不改原 JSON，只写复核报告；任何「今天没命中」都照实记，不换 token。

自测：python link_check.py --selftest（3 条合成样本，含 1 条应判 red）
用法：python link_check.py --links COMPETITOR_LINKS_20261202.json --out LINK_RECHECK_20261202.json
"""
import json, sys, argparse, urllib.request, concurrent.futures as cf

UA = {"User-Agent": "Mozilla/5.0 (compatible; link-check/1.0)"}


def fetch(url, token, timeout=25):
    try:
        req = urllib.request.Request(url, headers=UA, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
            code = r.getcode()
        txt = body.decode("utf-8", "ignore")
        hit = token.lower() in txt.lower() if token else True
        return {"status": code, "bytes": len(body), "matched": hit, "err": ""}
    except Exception as e:
        return {"status": 0, "bytes": 0, "matched": False, "err": str(e)[:80]}


def classify(rec, got):
    if got["status"] != 200:
        return "unreachable"
    if rec.get("content_matched") and not got["matched"]:
        return "changed"
    if not rec.get("content_matched") and got["matched"]:
        return "now_hit"
    return "still_ok"


def run(links, out, workers=8):
    rows = []
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fetch, r["url"], r.get("token")): r for r in links}
        for f in cf.as_completed(futs):
            r = futs[f]
            got = f.result()
            rows.append({"url": r["url"], "token": r.get("token"),
                         "round": r.get("round"), "was": r["status"],
                         "was_matched": bool(r.get("content_matched")),
                         "now": got["status"], "now_bytes": got["bytes"],
                         "now_matched": got["matched"],
                         "class": classify(r, got), "err": got["err"]})
    rows.sort(key=lambda x: (x["url"]))
    cnt = {}
    for x in rows:
        cnt[x["class"]] = cnt.get(x["class"], 0) + 1
    res = {"total": len(rows), "counts": cnt, "rows": rows,
           "note": "只复核「今天能不能直达、token 还在不在」；字节数变化属正常，不作为判红依据。"}
    if out:
        with open(out, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=2)
    print("total=%d %s" % (len(rows), cnt))
    bad = [x for x in rows if x["class"] in ("changed", "unreachable")]
    for x in bad:
        print("  %-14s %s now=%s err=%s" % (x["class"], x["url"][:70], x["now"], x["err"][:40]))
    return res


def selftest():
    good = 0
    cases = [
        ({"status": 200, "content_matched": True}, {"status": 200, "matched": True, "err": ""}, "still_ok"),
        ({"status": 200, "content_matched": True}, {"status": 200, "matched": False, "err": ""}, "changed"),
        ({"status": 200, "content_matched": True}, {"status": 0, "matched": False, "err": "timeout"}, "unreachable"),
    ]
    for rec, got, want in cases:
        got_cls = classify(rec, got)
        ok = got_cls == want
        good += 1 if ok else 0
        print("%-12s want=%-12s got=%s %s" % ("case", want, got_cls, "OK" if ok else "FAIL"))
    print("SELFTEST %d/%d" % (good, len(cases)))
    return 0 if good == len(cases) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--links")
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    links = json.load(open(a.links, encoding="utf-8"))
    if a.limit:
        links = links[:a.limit]
    run(links, a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
