# -*- coding: utf-8 -*-
"""mlog_cross.py —— 第二套实现，独立重算 mlog.py 的树（不 import mlog.py）

为什么要有第二套：一套实现自己验自己，只能证明「它跟它自己一致」。真正想知道的是
「树根和包含证明是不是按 RFC 6962 的规则算出来的」，那就换一种算法再算一遍：
mlog.py 用递归对半切（split at largest power of two），这里用逐层归并的金字塔
（pairwise，奇数节点原样上提）。两条路径若给出同一个根，说明结果不依赖某一种写法。

覆盖范围（写清楚，不含糊）：
  X1 15 条记录的树根 = 头文件里的 root
  X2 逐条包含证明：本实现从树里重建的兄弟链，必须与发布的 proof 逐元素相同，
     且用该 proof 能把叶子还原到根（独立写法：位分解 + 兄弟方向判定）
  X3 前缀根 1..15 全部与发布的 prefixes 一致
**不覆盖**：一致性证明（consistency）。那一项仍只有 mlog.py 一套实现在验，
本文件不声称交叉验证过它。

自测：python mlog_cross.py --selftest（5 条投毒）
用法：python mlog_cross.py --log mlog_20261202d.jsonl --head mlog_head_20261202d.json
                        --proofs mlog_proofs_20261202d.json --prefixes mlog_prefix_heads_20261202d.json
"""
import json, hashlib, argparse, sys, os

H = hashlib.sha256


def leaf_hash(d: bytes) -> bytes:
    return H(b"\x00" + d).digest()


def node(a: bytes, b: bytes) -> bytes:
    return H(b"\x01" + a + b).digest()


def canon(e) -> bytes:
    return json.dumps(e, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def pyramid_root(leaves):
    """逐层归并；奇数个时最后一个节点原样上提（不复制）。"""
    if not leaves:
        return H(b"").digest()
    cur = list(leaves)
    while len(cur) > 1:
        nxt = []
        for i in range(0, len(cur) - 1, 2):
            nxt.append(node(cur[i], cur[i + 1]))
        if len(cur) % 2:
            nxt.append(cur[-1])
        cur = nxt
    return cur[0]


def subtree_hashes(leaves):
    """按区间重建：返回函数 f(lo, hi) -> 该区间子树哈希（用金字塔，不递归对半）。"""
    def f(lo, hi):
        return pyramid_root(leaves[lo:hi])
    return f


def sibling_chain(index, size, leaves):
    """从根往下走，收集兄弟节点（自底向上返回）。"""
    out = []
    lo, hi = 0, size
    while hi - lo > 1:
        # 找到本层的切分点：最大 2 的幂 <= hi-lo，且与 mlog 的切分一致
        span = hi - lo
        k = 1
        while k * 2 < span:
            k *= 2
        if index < lo + k:
            out.append(pyramid_root(leaves[lo + k:hi]))
            hi = lo + k
        else:
            out.append(pyramid_root(leaves[lo:lo + k]))
            lo = lo + k
    return out[::-1]  # 自底向上


def verifier_rebuild(leaf, index, size, proof):
    """独立写法：按 index 的二进制位与「当前右边界」判定方向。"""
    fn, sn = index, size - 1
    r = leaf
    for p in proof:
        if fn & 1 or fn == sn:
            r = node(p, r)
            while fn and not (fn & 1):
                fn >>= 1
                sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def run(log_p, head_p, proofs_p, prefix_p=None):
    entries = [json.loads(l) for l in open(log_p, encoding="utf-8") if l.strip()]
    leaves = [leaf_hash(canon(e)) for e in entries]
    head = json.load(open(head_p, encoding="utf-8"))
    proofs = json.load(open(proofs_p, encoding="utf-8"))

    out = []

    # X1
    root_hex = pyramid_root(leaves).hex()
    out.append({"id": "X1_root", "ok": root_hex == head["root"] and len(entries) == head["size"],
                "detail": "size=%d/%d root=%s…/%s…" % (len(entries), head["size"],
                                                      root_hex[:16], head["root"][:16])})

    # X2：published proofs 结构 {head:..., proofs:[{index,size,proof:[hex...]}...]}
    plist = proofs["proofs"] if isinstance(proofs, dict) else proofs
    bad_chain, bad_rebuild, n = [], [], 0
    for item in plist:
        idx = item["index"]
        given = [bytes.fromhex(x) if isinstance(x, str) else bytes(x) for x in item["path"]]
        want = sibling_chain(idx, head["size"], leaves)
        if want != given:
            bad_chain.append(idx)
        if idx >= len(leaves) or idx >= head["size"]:
            bad_rebuild.append(idx)
            n += 1
            continue
        r = verifier_rebuild(leaves[idx], idx, head["size"], given)
        if r is None or r.hex() != head["root"]:
            bad_rebuild.append(idx)
        n += 1
    out.append({"id": "X2_inclusion", "ok": not bad_chain and not bad_rebuild and n > 0,
                "detail": "%d 条：重建链不符 %s；还原根不符 %s" % (n, bad_chain or "无", bad_rebuild or "无")})

    # X3
    if prefix_p and os.path.isfile(prefix_p):
        pf = json.load(open(prefix_p, encoding="utf-8"))
        items = pf["heads"] if isinstance(pf, dict) and "heads" in pf else pf
        bad = []
        for h in items:
            s = h["size"]
            if pyramid_root(leaves[:s]).hex() != h["root"]:
                bad.append(s)
        out.append({"id": "X3_prefix", "ok": not bad, "detail": "%d 个前缀根，不符 %s" % (len(items), bad or "无")})

    return out


def selftest():
    import tempfile, shutil
    here = os.path.dirname(os.path.abspath(__file__))
    cands = [here, os.path.join(here, "zc", "review_gates", "20261201")]
    src = next((c for c in cands if os.path.isfile(os.path.join(c, "mlog_20261202d.jsonl"))), None)
    if not src:
        print("selftest: 找不到 d 版日志")
        return 1
    names = ["mlog_20261202d.jsonl", "mlog_head_20261202d.json", "mlog_proofs_20261202d.json",
             "mlog_prefix_heads_20261202d.json"]
    tmp = tempfile.mkdtemp()

    def reset():
        for n in names:
            shutil.copy(os.path.join(src, n), tmp)

    good = total = 0
    reset()
    res = run(*(os.path.join(tmp, n) for n in names[:3]), prefix_p=os.path.join(tmp, names[3]))
    ok = all(r["ok"] for r in res)
    total += 1
    good += 1 if ok else 0
    print("baseline:", "PASS" if ok else "FAIL", " ".join("%s=%s" % (r["id"], r["ok"]) for r in res))

    def mutate(label, fn):
        nonlocal good, total
        reset()
        fn()
        res = run(*(os.path.join(tmp, n) for n in names[:3]), prefix_p=os.path.join(tmp, names[3]))
        caught = not all(r["ok"] for r in res)
        total += 1
        good += 1 if caught else 0
        print("poison[%s] -> %s" % (label, "caught" if caught else "MISSED"))

    def p1():  # 改一个 proof 元素
        d = json.load(open(os.path.join(tmp, names[2]), encoding="utf-8"))
        pl = d["proofs"]
        pl[0]["path"][0] = ("00" * 32)
        json.dump(d, open(os.path.join(tmp, names[2]), "w", encoding="utf-8"))
    mutate("改 proof 元素", p1)

    def p2():  # 改头里的 root
        d = json.load(open(os.path.join(tmp, names[1]), encoding="utf-8"))
        d["root"] = "00" * 32
        json.dump(d, open(os.path.join(tmp, names[1]), "w", encoding="utf-8"))
    mutate("改头 root", p2)

    def p3():  # 删最后一条记录
        lines = open(os.path.join(tmp, names[0]), encoding="utf-8").read().strip().split("\n")
        open(os.path.join(tmp, names[0]), "w", encoding="utf-8").write("\n".join(lines[:-1]) + "\n")
    mutate("删末条记录", p3)

    def p4():  # 改前缀根
        d = json.load(open(os.path.join(tmp, names[3]), encoding="utf-8"))
        d["heads"][-1]["root"] = "11" * 32
        json.dump(d, open(os.path.join(tmp, names[3]), "w", encoding="utf-8"))
    mutate("改前缀根", p4)

    def p5():  # 改一条记录内容（重算树根也会变，故 header 不改 → 应红）
        lines = open(os.path.join(tmp, names[0]), encoding="utf-8").read().strip().split("\n")
        e = json.loads(lines[0]); e["name"] = e["name"] + "X"
        lines[0] = json.dumps(e, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        open(os.path.join(tmp, names[0]), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    mutate("改记录内容", p5)

    shutil.rmtree(tmp, ignore_errors=True)
    print("SELFTEST %d/%d" % (good, total))
    return 0 if good == total else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default="mlog_20261202d.jsonl")
    ap.add_argument("--head", default="mlog_head_20261202d.json")
    ap.add_argument("--proofs", default="mlog_proofs_20261202d.json")
    ap.add_argument("--prefixes", default="mlog_prefix_heads_20261202d.json")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--all", action="store_true", help="四代日志依次验")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    if a.all:
        overall = True
        for suf in ("", "b", "c", "d"):
            print("== gen '%s'" % (suf or "v1"))
            res = run("mlog_20261202%s.jsonl" % suf, "mlog_head_20261202%s.json" % suf,
                      "mlog_proofs_20261202%s.json" % suf, "mlog_prefix_heads_20261202%s.json" % suf)
            for r in res:
                print("%-14s %s  %s" % (r["id"], "OK  " if r["ok"] else "FAIL", r["detail"]))
            overall = overall and all(r["ok"] for r in res)
        print("RESULT %s" % ("PASS" if overall else "FAIL"))
        sys.exit(0 if overall else 1)
    res = run(a.log, a.head, a.proofs, a.prefixes)
    for r in res:
        print("%-14s %s  %s" % (r["id"], "OK  " if r["ok"] else "FAIL", r["detail"]))
    ok = all(r["ok"] for r in res)
    print("RESULT %s" % ("PASS" if ok else "FAIL"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
