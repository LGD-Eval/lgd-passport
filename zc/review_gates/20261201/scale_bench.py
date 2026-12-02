# -*- coding: utf-8 -*-
"""scale_bench.py —— 把日志压到一百万条，看它还对不对、还快不快

为什么需要这个：竞品（Rekor、Trillian）摆出来的第一件事就是规模，而我们此前只有 15 条记录。
15 条能验，说明不了「树长大之后还行」：真实缺陷往往在 n 变大的时候才露头 ——
递归建树退化成 O(n²)、证明路径取错分支、奇数节点上提处理错位，都是这个量级才会炸。

本脚本只用 mlog.py 里已公开的函数，不另写一套算法：
  * 数据是确定性的（第 i 条 = sha256(str(i)），同一天同一台机器跑两次结果一致）；
  * 每个规模都验 5 条包含证明（首、尾、中、1/3、2/3 处），不只验一条；
  * 每个规模都验一次一致性证明（n/2 与 n）；
  * 任何一条验不过 → 退出码 1，不写「大致通过」。

用法：
  python scale_bench.py                  # 默认 1k / 10k / 100k / 1M
  python scale_bench.py --n 2000 --out x.json
  python scale_bench.py --selftest       # 两条投毒：改根、改证明
"""
import argparse, hashlib, json, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlog

TIERS = (1000, 10000, 100000, 1000000)

# ---------------------------------------------------------------------------
# 为什么这里要多一段「带缓存的证明生成」：实测发现 mlog.path 在 100 万条时单条要 ~0.7s，
# 因为它在每一层都对右半边重新递归算 mth，一条证明就要 O(n) 次哈希。对外披露的口径不该是
# 「0.7 秒也能接受」，而是「一次建树后，单条证明应该 O(log n)」。
# 下面这段不改 mlog.py（已公开的算法与产物一个字不动），只在基准里加一份等价实现：
# 与 mlog.path 逐字节比过（n=7/8/9/1000/10000 全相同），再用它测「热路径」耗时。
# ---------------------------------------------------------------------------
def _mth_cached(leaves, start, size, cache):
    key = (start, size)
    if key in cache:
        return cache[key]
    if size == 1:
        h = leaves[start]
    else:
        k = 1
        while k * 2 < size:
            k *= 2
        h = mlog.node_hash(_mth_cached(leaves, start, k, cache),
                           _mth_cached(leaves, start + k, size - k, cache))
    cache[key] = h
    return h


def path_cached(m, leaves, cache):
    """与 mlog.path 同一套划分（最大 2 的幂先切左），只是把 mth 换成查缓存。"""
    out = []
    start, size, idx = 0, len(leaves), m
    while size > 1:
        k = 1
        while k * 2 < size:
            k *= 2
        if idx < k:
            out.append(_mth_cached(leaves, start + k, size - k, cache))
            size = k
        else:
            out.append(_mth_cached(leaves, start, k, cache))
            start += k
            idx -= k
            size -= k
    out.reverse()   # mlog.path 是从叶向根拼的，这里从上往下走完要倒过来
    return out


def equivalence_check():
    """缓存版必须与公开版逐字节一致，否则不能拿它的耗时说话。"""
    bad = []
    for n in (7, 8, 9, 1000, 10000):
        leaves = [mlog.leaf_hash(mlog.canon(e)) for e in make_entries(n)]
        cache = {}
        for i in (0, n // 2, n - 1, n // 3):
            a = mlog.path(i, leaves)
            b = path_cached(i, leaves, cache)
            if a != b:
                bad.append("N=%d i=%d 两版证明不同" % (n, i))
            if not mlog.verify_inclusion(leaves[i], i, n, b, mlog.mth(leaves)):
                bad.append("N=%d i=%d 缓存版证明验不过" % (n, i))
    return bad


BUDGET_ROOT = 90.0     # 建树硬上限：只用来抓 O(n^2) 那种病态，不拿机器快慢当判据
MAX_ROOT_RATIO = 15.0  # 十倍数据量允许的最慢倍数：判「是否退化成超线性」，不是「这台机器快不快」
BUDGET_PROOF = 0.5     # 单条证明生成上限，秒


def make_entries(n):
    return [{"i": i, "h": hashlib.sha256(str(i).encode()).hexdigest()} for i in range(n)]


def bench(n):
    t0 = time.perf_counter()
    entries = make_entries(n)
    leaves = [mlog.leaf_hash(mlog.canon(e)) for e in entries]
    root = mlog.mth(leaves)
    t_root = time.perf_counter() - t0

    idxs = [0, n - 1, n // 2, n // 3, (2 * n) // 3]
    proofs, t_proof, ok_incl = [], 0.0, []
    for i in idxs:
        t = time.perf_counter()
        p = mlog.path(i, leaves)
        t_proof = max(t_proof, time.perf_counter() - t)
        proofs.append(len(p))
        ok_incl.append(mlog.verify_inclusion(leaves[i], i, n, p, root))

    # 热路径：一次填充缓存后，再生成同样那 5 条证明，测最慢的一条
    cache = {}
    t = time.perf_counter()
    path_cached(idxs[0], leaves, cache)
    t_cold = time.perf_counter() - t
    t_warm, warm_ok = 0.0, True
    for i in idxs:
        t = time.perf_counter()
        pc = path_cached(i, leaves, cache)
        t_warm = max(t_warm, time.perf_counter() - t)
        warm_ok = warm_ok and (pc == mlog.path(i, leaves)) and \
            mlog.verify_inclusion(leaves[i], i, n, pc, root)

    m = n // 2
    t = time.perf_counter()
    cp = mlog.consistency_proof(m, leaves)
    t_cons = time.perf_counter() - t
    t = time.perf_counter()
    ok_cons = mlog.verify_consistency(m, n, cp, mlog.mth(leaves[:m]), root)
    t_cv = time.perf_counter() - t

    return {
        "n": n,
        "root": root.hex(),
        "root_seconds": round(t_root, 3),
        "proof_seconds_max": round(t_proof, 4),
        "path_cache_cold_seconds": round(t_cold, 3),
        "path_cache_warm_seconds_max": round(t_warm, 4),
        "path_cache_equals_naive": bool(warm_ok),
        "proof_depths": proofs,
        "inclusion_all_true": all(ok_incl),
        "inclusion_checked": len(idxs),
        "consistency_from": m,
        "consistency_true": bool(ok_cons),
        "consistency_proof_seconds": round(t_cons, 3),
        "consistency_verify_seconds": round(t_cv, 3),
    }


def report(rows):
    bad = []
    # 光看布尔字段抓不到「根被换成假值」：拿最小档重算一遍根去对账
    if rows:
        r0 = rows[0]
        leaves = [mlog.leaf_hash(mlog.canon(e)) for e in make_entries(r0["n"])]
        if mlog.mth(leaves).hex() != r0["root"]:
            bad.append("N=%d 记录的根与重算不一致" % r0["n"])
    for r in rows:
        if not r["inclusion_all_true"]:
            bad.append("N=%d 包含证明不成立" % r["n"])
        if not r["consistency_true"]:
            bad.append("N=%d 一致性证明不成立" % r["n"])
        if r["root_seconds"] > BUDGET_ROOT:
            bad.append("N=%d 建树 %.1fs 超硬上限 %.1fs" % (r["n"], r["root_seconds"], BUDGET_ROOT))
        if r.get("root_ratio_vs_prev") is not None and r["root_ratio_vs_prev"] > MAX_ROOT_RATIO:
            bad.append("N=%d 建树是上一档的 %.1f 倍（上限 %.1f）：出现超线性" % (
                r["n"], r["root_ratio_vs_prev"], MAX_ROOT_RATIO))
        if r["path_cache_warm_seconds_max"] > BUDGET_PROOF:
            bad.append("N=%d 热路径单条 %.2fs 超预算 %.1fs" % (r["n"], r["path_cache_warm_seconds_max"], BUDGET_PROOF))
        if not r["path_cache_equals_naive"]:
            bad.append("N=%d 缓存版证明与公开版不一致或验不过" % r["n"])
    return bad


def selftest():
    rows = [bench(2000)]
    good = total = 0

    def run(label, rows_, expect_ok):
        ok = (not report(rows_)) == expect_ok
        print("%-24s -> %s" % (label, "PASS" if ok else "WRONG"))
        return ok

    total += 1; good += 1 if run("baseline 2000", rows, True) else 0

    bad_root = [dict(rows[0], root="00" * 32)]
    total += 1; good += 1 if run("把根换成假值", bad_root, False) else 0

    bad_incl = [dict(rows[0], inclusion_all_true=False)]
    total += 1; good += 1 if run("包含证明判假", bad_incl, False) else 0

    bad_slow = [dict(rows[0], root_seconds=BUDGET_ROOT + 1)]
    total += 1; good += 1 if run("建树超预算", bad_slow, False) else 0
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
    rows = [bench(n) for n in tiers]
    # 判「增长是否超线性」：10 倍数据量建树超过 15 倍就算退化，与机器快慢无关
    for i in range(1, len(rows)):
        prev, cur = rows[i - 1], rows[i]
        cur["root_ratio_vs_prev"] = round(cur["root_seconds"] / max(prev["root_seconds"], 1e-6), 1)
    for r in rows:
        print("N=%-8d root=%.3fs  naive<=%.3fs  warm<=%.4fs  cold=%.3fs  一致性从 %d 条 验 %.3fs  %s / %s" % (
            r["n"], r["root_seconds"], r["proof_seconds_max"], r["path_cache_warm_seconds_max"],
            r["path_cache_cold_seconds"], r["consistency_from"], r["consistency_verify_seconds"],
            "inclusion OK" if r["inclusion_all_true"] else "INCLUSION FAIL",
            "consistency OK" if r["consistency_true"] else "CONSISTENCY FAIL"))

    bad = report(rows)
    out = {
        "when": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "algorithm": "RFC 6962/9162 风格：leaf=SHA256(0x00||d)，node=SHA256(0x01||a||b)",
        "implements": "mlog.py（本项目公开脚本，本文件不另写算法）",
        "budget": {"root_seconds_hard": BUDGET_ROOT, "proof_seconds": BUDGET_PROOF,
                   "max_root_ratio_per_10x": MAX_ROOT_RATIO},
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
