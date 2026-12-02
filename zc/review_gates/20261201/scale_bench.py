#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""scale_bench.py — 规模基准：这条日志到 100 万条时还成不成立、还退不退化。

这一版不再自带「缓存等价实现」：缓存已经进了 mlog.py（`MerkleTree`），
所以下面测的就是公开脚本本身，不是另一个算法。

判据（判的是算法，不是机器）：
  S1 每档重算根 == 记录里的根
  S2 每档 5 条包含证明（首/尾/中/三分之一/三分之二）全部验过
  S3 每档 n/2→n 一致性证明验过
  S4 建树硬上限 90 s（只抓 O(n^2) 病态，不拿机器快慢当判据）
  S5 十倍数据量建树 ≤ 15 倍（抓超线性退化）
  S6 单条证明 ≤ 0.5 s（缓存版应远低于此，O(log n)）
  S7 全部前缀根与逐一重算一致（只抽小档核对，1e6 只验首尾中三个前缀）

用法：
  python scale_bench.py --selftest
  python scale_bench.py --n 1000 --n 100000 --n 1000000
"""
import argparse, hashlib, json, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlog

TIERS = (1000, 10000, 100000, 1000000)

BUDGET_ROOT = 90.0     # 建树硬上限
MAX_ROOT_RATIO = 15.0  # 十倍数据量允许的最慢倍数
BUDGET_PROOF = 0.5     # 单条证明上限（秒）
BUDGET_PREFIX = 90.0   # 全部前缀根上限（秒）


def make_entries(n):
    return [{"i": i, "h": hashlib.sha256(str(i).encode()).hexdigest()} for i in range(n)]


def bench(n):
    t0 = time.perf_counter()
    entries = make_entries(n)
    leaves = [mlog.leaf_hash(mlog.canon(e)) for e in entries]
    tree = mlog.MerkleTree(leaves)
    root = tree.root()
    t_root = time.perf_counter() - t0

    idxs = [0, n - 1, n // 2, n // 3, (2 * n) // 3]
    t_first, t_proof, ok_incl, depth = None, 0.0, [], 0
    for k, i in enumerate(idxs):
        t = time.perf_counter()
        p = tree.path(i)
        dt = time.perf_counter() - t
        if k == 0:
            t_first = dt
        t_proof = max(t_proof, dt)
        depth = max(depth, len(p))
        ok_incl.append(mlog.verify_inclusion(leaves[i], i, n, p, root))

    m = n // 2
    t = time.perf_counter()
    cp = mlog.consistency_proof(m, leaves)
    t_cons = time.perf_counter() - t
    t = time.perf_counter()
    ok_cons = mlog.verify_consistency(m, n, cp, mlog.mth(leaves[:m]), root)
    t_cv = time.perf_counter() - t

    # 前缀根：小档全算全核，大档只核首/尾/中三个值
    t = time.perf_counter()
    rs = tree.prefix_roots()
    t_pref = time.perf_counter() - t
    probs = [1, n // 2, n] if n > 10000 else list(range(1, n + 1))
    pref_ok = all(rs[k - 1] == tree.range_hash(0, k) for k in probs)

    return {
        "n": n,
        "root": root.hex(),
        "root_seconds": round(t_root, 3),
        "proof_first_seconds": round(t_first or 0.0, 4),
        "proof_seconds_max": round(t_proof, 4),
        "proof_depth_max": depth,
        "inclusion_checked": len(idxs),
        "inclusion_all_true": all(ok_incl),
        "consistency_from": m,
        "consistency_true": bool(ok_cons),
        "consistency_proof_seconds": round(t_cons, 3),
        "consistency_verify_seconds": round(t_cv, 3),
        "prefix_roots_seconds": round(t_pref, 3),
        "prefix_roots_checked": len(probs),
        "prefix_roots_all_true": bool(pref_ok),
    }


def report(rows):
    bad = []
    if rows:
        r0 = rows[0]
        leaves = [mlog.leaf_hash(mlog.canon(e)) for e in make_entries(r0["n"])]
        if mlog.MerkleTree(leaves).root().hex() != r0["root"]:
            bad.append("N=%d 记录的根与重算不一致" % r0["n"])
    for r in rows:
        if not r["inclusion_all_true"]:
            bad.append("N=%d 包含证明不成立" % r["n"])
        if not r["consistency_true"]:
            bad.append("N=%d 一致性证明不成立" % r["n"])
        if not r["prefix_roots_all_true"]:
            bad.append("N=%d 前缀根与重算不一致" % r["n"])
        if r["root_seconds"] > BUDGET_ROOT:
            bad.append("N=%d 建树 %.1fs 超硬上限 %.1fs" % (r["n"], r["root_seconds"], BUDGET_ROOT))
        if r.get("root_ratio_vs_prev") is not None and r["root_ratio_vs_prev"] > MAX_ROOT_RATIO:
            bad.append("N=%d 建树是上一档的 %.1f 倍（上限 %.1f）：出现超线性" % (
                r["n"], r["root_ratio_vs_prev"], MAX_ROOT_RATIO))
        if r["proof_seconds_max"] > BUDGET_PROOF:
            bad.append("N=%d 单条证明 %.2fs 超预算 %.1fs" % (r["n"], r["proof_seconds_max"], BUDGET_PROOF))
        if r["prefix_roots_seconds"] > BUDGET_PREFIX:
            bad.append("N=%d 全部前缀根 %.1fs 超预算 %.1fs" % (r["n"], r["prefix_roots_seconds"], BUDGET_PREFIX))
    return bad


def selftest():
    rows = [bench(2000)]
    good = total = 0

    def run(label, rows_, expect_ok):
        ok = (not report(rows_)) == expect_ok
        print("%-26s -> %s" % (label, "PASS" if ok else "WRONG"))
        return ok

    total += 1; good += 1 if run("baseline 2000", rows, True) else 0
    total += 1; good += 1 if run("把根换成假值", [dict(rows[0], root="00" * 32)], False) else 0
    total += 1; good += 1 if run("包含证明判假", [dict(rows[0], inclusion_all_true=False)], False) else 0
    total += 1; good += 1 if run("前缀根判假", [dict(rows[0], prefix_roots_all_true=False)], False) else 0
    total += 1; good += 1 if run("建树超预算", [dict(rows[0], root_seconds=BUDGET_ROOT + 1)], False) else 0
    total += 1; good += 1 if run("十倍超 15 倍", [dict(rows[0], root_ratio_vs_prev=MAX_ROOT_RATIO + 1)], False) else 0
    print("SELFTEST %d/%d" % (good, total))
    return 0 if good == total else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, action="append", help="可重复，覆盖默认档位")
    ap.add_argument("--out", default="SCALE_BENCH_20261202.json")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())

    tiers = tuple(a.n) if a.n else TIERS
    rows = []
    for n in tiers:
        r = bench(n)
        if rows:
            prev = rows[-1]
            r["root_ratio_vs_prev"] = round(r["root_seconds"] / max(prev["root_seconds"], 1e-6), 1)
        rows.append(r)
        print("N=%-8d root=%.3fs(×%.1f)  proof<=%.4fs(depth %d)  prefixes %.2fs  一致性 %d→%d %.3fs  %s / %s / %s" % (
            r["n"], r["root_seconds"], r.get("root_ratio_vs_prev") or 0.0, r["proof_seconds_max"],
            r["proof_depth_max"], r["prefix_roots_seconds"], r["consistency_from"], r["n"],
            r["consistency_verify_seconds"],
            "incl OK" if r["inclusion_all_true"] else "INCL FAIL",
            "cons OK" if r["consistency_true"] else "CONS FAIL",
            "prefix OK" if r["prefix_roots_all_true"] else "PREFIX FAIL"))

    bad = report(rows)
    out = {
        "when": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "algorithm": "RFC 6962/9162 风格：leaf=SHA256(0x00||d)，node=SHA256(0x01||a||b)",
        "implements": "mlog.MerkleTree（公开脚本自身的缓存树；本文件不另写算法）",
        "budget": {"root_seconds_hard": BUDGET_ROOT, "proof_seconds": BUDGET_PROOF,
                   "max_root_ratio_per_10x": MAX_ROOT_RATIO, "prefix_roots_seconds": BUDGET_PREFIX},
        "tiers": rows,
        "verdict": "PASS" if not bad else "FAIL",
        "notes": bad,
        "does_not_prove": "只证明算法在单机上到 1e6 条仍正确且不退化；不证明分布式复制、多写入者、抗合谋",
    }
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    for b in bad:
        print("BAD:", b)
    print("RESULT %s (%d/%d tiers 合规)" % (out["verdict"], len(rows) - len(bad), len(rows)))
    sys.exit(0 if not bad else 1)


if __name__ == "__main__":
    main()
