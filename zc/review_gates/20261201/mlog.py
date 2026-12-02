#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""mlog.py — 最小可验证透明日志（RFC 6962 / RFC 9162 风格的 Merkle 树 + 包含证明）。

存在的理由：竞品（Rekor/Trillian）的"透明"不是一句口号，而是三样东西：
  1) 可被任何人拉取的日志头（size + root）；
  2) 每条记录都有包含证明（inclusion proof），别人能自证"这条进过树"；
  3) 树根可从公开条目重算，任何人算一遍就能对上账。
本文件只做 1)+2)+3) 的最小实现：单节点、无外部见证、无签名者网络。
它不冒充 Rekor：没有 witness、没有分布式镜像、没有第三方签名。
但它做到了一件之前做不到的事——**外人可以离线验证某条记录确实在这棵树里**。

叶子规范（与 CT 一致的域分离）：
  leaf_hash(d)   = SHA256(0x00 || d)
  node_hash(a,b) = SHA256(0x01 || a || b)
  empty_root     = SHA256(b"")
其中 d 是条目对象的规范 JSON 字节：json.dumps(sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

用法：
  python mlog.py --selftest
  python mlog.py build  --log mlog_20261202.jsonl --head mlog_head_20261202.json --proofs mlog_proofs_20261202.json
  python mlog.py verify --log mlog_20261202.jsonl --head mlog_head_20261202.json --proofs mlog_proofs_20261202.json
退出码：0 全对；1 有任一不一致（逐条打印）。
"""
import argparse, hashlib, json, sys

H = hashlib.sha256


def leaf_hash(data: bytes) -> bytes:
    return H(b"\x00" + data).digest()


def node_hash(a: bytes, b: bytes) -> bytes:
    return H(b"\x01" + a + b).digest()


def empty_root() -> bytes:
    return H(b"").digest()


def canon(entry) -> bytes:
    return json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _split(n: int) -> int:
    """切分点：最大的 2 的幂 k 满足 k*2 < n（n<=1 时不切）。与递归定义的 mth 完全一致。"""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


class MerkleTree:
    """把「每取一条证明就重算整棵子树」改成「子树哈希只算一次」。

    递归版 mth/path 在 n=100 万时单条证明是 O(n)（实测 Linux 0.72 s、Windows 6.62 s）。
    这里按 (起点, 长度) 缓存子树哈希：整棵树只建一次，之后每条证明只走 log n 层。
    切分点与递归版完全相同，所以根与证明逐字节相同——不是另一个算法，是同一个算法的缓存实现。
    """

    __slots__ = ("leaves", "n", "_cz")

    def __init__(self, leaves):
        self.leaves = leaves
        self.n = len(leaves)
        self._cz = {}

    def range_hash(self, start: int, size: int) -> bytes:
        if size == 0:
            return empty_root()
        if size == 1:
            return self.leaves[start]
        key = (start, size)
        h = self._cz.get(key)
        if h is not None:
            return h
        k = _split(size)
        h = node_hash(self.range_hash(start, k), self.range_hash(start + k, size - k))
        self._cz[key] = h
        return h

    def root(self) -> bytes:
        return self.range_hash(0, self.n)

    def path(self, m: int) -> list:
        if self.n <= 1:
            return []
        out, s, size = [], 0, self.n
        while size > 1:
            k = _split(size)
            if m - s < k:
                out.append(self.range_hash(s + k, size - k))
                size = k
            else:
                out.append(self.range_hash(s, k))
                s += k
                size -= k
        out.reverse()  # 叶→根
        return out

    def prefix_roots(self, upto=None) -> list:
        """前缀根：size=k 的根。用「峰」增量法，O(n log n) 全算完，不必每条前缀重算整棵树。"""
        upto = self.n if upto is None else upto
        peaks, out = [], []
        for i in range(upto):
            peaks.append((self.leaves[i], 1))
            while len(peaks) >= 2 and peaks[-1][1] == peaks[-2][1]:
                b, sz = peaks.pop()
                a, _ = peaks.pop()
                peaks.append((node_hash(a, b), sz * 2))
            r = peaks[-1][0]
            for j in range(len(peaks) - 2, -1, -1):
                r = node_hash(peaks[j][0], r)
            out.append(r)
        return out


def mth(leaves) -> bytes:
    """Merkle Tree Hash，leaves 是 leaf_hash 的列表（已哈希）。"""
    return MerkleTree(leaves).root()


def path(m: int, leaves) -> list:
    """包含证明：返回从叶到根的兄弟节点列表。"""
    return MerkleTree(leaves).path(m)


def verify_inclusion(leaf: bytes, index: int, size: int, proof, root: bytes) -> bool:
    if index < 0 or index >= size or size <= 0:
        return False
    fn, sn = index, size - 1
    r = leaf
    for p in proof:
        if (fn & 1) or fn == sn:
            r = node_hash(p, r)
            while fn and not (fn & 1):
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def _sub_consistency(m: int, leaves, b: bool) -> list:
    """RFC 6962 风格子证明：b=True 表示"调用方已有旧根"，不必把旧根写进证明。"""
    n = len(leaves)
    if m == n:
        return [] if b else [mth(leaves)]
    k = 1
    while k * 2 < n:
        k *= 2
    if m <= k:
        return _sub_consistency(m, leaves[:k], b) + [mth(leaves[k:])]
    return _sub_consistency(m - k, leaves[k:], False) + [mth(leaves[:k])]


def consistency_proof(m: int, leaves) -> list:
    """从旧树（前 m 条）到新树的一致性证明：只给 O(log n) 个节点，验方可自行判定"旧根确实是新树的子前缀\""""
    n = len(leaves)
    if m <= 0 or m > n:
        return []
    if m == n:
        return []
    return _sub_consistency(m, leaves, True)


def _consume_consistency(m: int, n: int, proof, pos: int, b: bool, root_if_b):
    """保留（未用于最终校验），仅作算法演进留痕。"""
    if m == n:
        if b:
            return root_if_b, pos
        return proof[pos], pos + 1
    k = 1
    while k * 2 < n:
        k *= 2
    if m <= k:
        r, pos = _consume_consistency(m, k, proof, pos, b, root_if_b)
        right = proof[pos]
        return node_hash(r, right), pos + 1
    r, pos = _consume_consistency(m - k, n - k, proof, pos, False, None)
    left = proof[pos]
    return node_hash(left, r), pos + 1


def verify_consistency(m: int, n: int, proof, root_m: bytes, root_n: bytes) -> bool:
    """RFC 9162 §2.1.4.2 的逐步实现：拿旧根、新根和 O(log n) 个节点，判定旧树是不是新树的前缀。
    两处都核对：算出的 fr 必须等于旧根，sr 必须等于新根，末尾 sn 必须归零。"""
    if m <= 0 or n <= 0 or m > n:
        return False
    if m == n:
        return len(proof) == 0 and root_m == root_n
    path = list(proof)
    if not path:
        return False
    if (m & (m - 1)) == 0:  # 旧 size 是 2 的整数次幂：把旧根当前置节点
        path = [root_m] + path
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not (fn & 1):
                while fn and not (fn & 1):
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == root_m and sr == root_n


def build_consistency(entries):
    """把所有 m<n 的一致性证明一次产出（m 取 1..n-1），供任何人逐条验。"""
    leaves = [leaf_hash(canon(e)) for e in entries]
    n = len(leaves)
    steps = []
    for m in range(1, n):
        steps.append({"from_size": m, "from_root": mth(leaves[:m]).hex(),
                      "to_size": n, "to_root": mth(leaves).hex(),
                      "proof": [p.hex() for p in consistency_proof(m, leaves)]})
    return {"size": n, "root": mth(leaves).hex(), "steps": steps}


def verify_consistency_file(entries, cons):
    v = []
    leaves = [leaf_hash(canon(e)) for e in entries]
    n = len(leaves)
    if cons.get("size") != n:
        v.append("consistency.size=%s 与条目数 %d 不符" % (cons.get("size"), n))
    if cons.get("root") != mth(leaves).hex():
        v.append("consistency.root 与重算的新根不符")
    steps = cons.get("steps") or []
    if len(steps) != n - 1:
        v.append("一致性步骤数 %d != n-1 (%d)" % (len(steps), n - 1))
    for s in steps:
        m, t = s.get("from_size"), s.get("to_size")
        if not isinstance(m, int) or not isinstance(t, int) or m < 1 or t != n or m >= n:
            v.append("步骤参数非法：from=%s to=%s" % (m, t))
            continue
        if s.get("from_root") != mth(leaves[:m]).hex():
            v.append("from_size=%d 的旧根与重算不符" % m)
            continue
        try:
            pr = [bytes.fromhex(x) for x in s.get("proof") or []]
        except ValueError:
            v.append("from_size=%d 的证明含非十六进制元素" % m)
            continue
        if not verify_consistency(m, n, pr, mth(leaves[:m]), mth(leaves)):
            v.append("size %d→%d 的一致性证明验不过（旧树可能不是新树的前缀）" % (m, n))
    return v


def build(entries):
    leaves = [leaf_hash(canon(e)) for e in entries]
    tree = MerkleTree(leaves)
    root = tree.root()
    proofs = [{"index": i, "seq": entries[i].get("seq"), "size": len(leaves),
               "path": [p.hex() for p in tree.path(i)]} for i in range(len(leaves))]
    head = {"size": len(leaves), "root": root.hex(), "leaf_hash_alg": "sha256(0x00||d)",
            "node_hash_alg": "sha256(0x01||a||b)"}
    return head, {"head": head, "proofs": proofs}


def prefix_heads(entries):
    """每个前缀大小的根：size=k 的头 = 前 k 条重算的根。任何人拿到条目都能逐一重算，对不上即红。
    注意：这不是 RFC 一致性证明（那种证明只需部分条目）；这里是"拿全量条目重算全部前缀根"的等价检查，
    强度依赖条目公开，我们正是把条目公开。"""
    leaves = [leaf_hash(canon(e)) for e in entries]
    rs = MerkleTree(leaves).prefix_roots()
    return {"size": len(leaves),
            "heads": [{"size": k + 1, "root": rs[k].hex()} for k in range(len(leaves))]}


def verify_prefixes(entries, prefixes):
    v = []
    leaves = [leaf_hash(canon(e)) for e in entries]
    hs = prefixes.get("heads") or []
    if prefixes.get("size") != len(leaves):
        v.append("prefixes.size=%s 与条目数 %d 不符" % (prefixes.get("size"), len(leaves)))
    if len(hs) != len(leaves):
        v.append("前缀头条数 %d != 条目数 %d" % (len(hs), len(leaves)))
    prev = 0
    for h in hs:
        k = h.get("size")
        if not isinstance(k, int) or k <= prev:
            v.append("前缀 size 不单调递增：%s 在 %s 之后" % (k, prev))
            break
        prev = k
        if k > len(leaves):
            v.append("前缀 size=%d 越界" % k)
            continue
        if h.get("root") != mth(leaves[:k]).hex():
            v.append("size=%d 的前缀根重算不符（历史可能在这一点被改写）" % k)
    return v


def verify(entries, head, proofs):
    v = []
    leaves = [leaf_hash(canon(e)) for e in entries]
    root = mth(leaves)
    if head.get("size") != len(leaves):
        v.append("head.size=%s 与条目数 %d 不符" % (head.get("size"), len(leaves)))
    if head.get("root") != root.hex():
        v.append("head.root 与从条目重算的根不符")
    for p in proofs.get("proofs", []):
        i = p.get("index")
        if not isinstance(i, int) or i >= len(leaves):
            v.append("证明 index=%s 越界" % i)
            continue
        ok = verify_inclusion(leaves[i], i, len(leaves), [bytes.fromhex(x) for x in p["path"]], root)
        if not ok:
            v.append("第 %d 条（seq=%s）包含证明验不过" % (i, p.get("seq")))
    if len(proofs.get("proofs", [])) != len(leaves):
        v.append("证明条数 %d != 条目数 %d" % (len(proofs.get("proofs", [])), len(leaves)))
    return v


def selftest():
    ok = 0
    total = 0

    def chk(cond, name):
        nonlocal ok, total
        total += 1
        if cond:
            ok += 1
        print(("  OK   " if cond else "  BAD  ") + name)

    ents = [{"seq": i, "date": "2026-12-02", "name": "f%d" % i, "sha256": H(b"x%d" % i).hexdigest(),
             "bytes": 100 + i * 7} for i in range(9)]
    head, proofs = build(ents)

    # 1) 空树根
    chk(mth([]) == H(b"").digest(), "空树根 = SHA256(\"\")")
    # 2) 全量包含证明（size 1..9 的每一棵子树都要能自证）
    all_ok = True
    cnt = 0
    for n in range(1, 10):
        sub = ents[:n]
        h2, p2 = build(sub)
        for i in range(n):
            cnt += 1
            if not verify_inclusion(leaf_hash(canon(sub[i])), i, n, [bytes.fromhex(x) for x in p2["proofs"][i]["path"]], mth([leaf_hash(canon(e)) for e in sub])):
                all_ok = False
    chk(all_ok, "包含证明：size 1..9 × 全部索引共 %d 条全部验过" % cnt)
    # 3) 完整校验通过
    chk(verify(ents, head, proofs) == [], "build → verify 无一处不一致")
    # 4) 投毒：改一条内容
    t = [dict(e) for e in ents]; t[3]["bytes"] = 999
    chk(verify(t, head, proofs) != [], "投毒1：改第 4 条内容 → 根变、证明失效")
    # 5) 投毒：换两条位置
    t = [dict(e) for e in ents]; t[2], t[5] = t[5], t[2]
    chk(verify(t, head, proofs) != [], "投毒2：交换第 3 与第 6 条 → 被判红")
    # 6) 投毒：追加一条但头不更新
    t = ents + [{"seq": 9, "date": "2026-12-02", "name": "f9", "sha256": H(b"x9").hexdigest(), "bytes": 163}]
    chk(verify(t, head, proofs) != [], "投毒3：偷偷加一条而头仍是旧 size → 判红")
    # 7) 投毒：伪造证明元素
    p2 = json.loads(json.dumps(proofs))
    p2["proofs"][0]["path"][0] = "00" * 32 if p2["proofs"][0]["path"] else "00" * 32
    chk(verify(ents, head, p2) != [], "投毒4：替换证明里一个兄弟节点 → 判红")
    # 8) 投毒：头虚报 size
    h3 = dict(head); h3["size"] = head["size"] + 5
    chk(verify(ents, h3, proofs) != [], "投毒5：头虚报 size → 判红")
    # 9) 投毒：头虚报 root
    h4 = dict(head); h4["root"] = "11" * 32
    chk(verify(ents, h4, proofs) != [], "投毒6：头换根 → 判红")
    # 10) 越界索引
    chk(verify_inclusion(leaf_hash(canon(ents[0])), 9, 9, [], mth([leaf_hash(canon(e)) for e in ents])) is False,
        "越界索引 9/9 → False")
    # 11) 前缀头：1..9 全部重算一致
    ph = prefix_heads(ents)
    chk(verify_prefixes(ents, ph) == [], "前缀根：size 1..9 全部重算一致（%d 个前缀头）" % len(ph["heads"]))
    # 12) 投毒：改写历史（把第 2 条内容换掉，前缀头不变）
    t = [dict(e) for e in ents]
    t[1]["sha256"] = H(b"forged").hexdigest()
    chk(verify_prefixes(t, ph) != [], "投毒7：改写第 2 条 → 前缀根在 size>=2 处全部对不上")
    # 13) 投毒：prefix 文件里抬一个早期根
    ph2 = json.loads(json.dumps(ph))
    ph2["heads"][2]["root"] = "22" * 32
    chk(verify_prefixes(ents, ph2) != [], "投毒8：抬 size=3 的根 → 判红")
    # 14) 一致性证明：n=2..9、m=1..n-1 全部验过
    all_c = True
    cc = 0
    for n in range(2, 10):
        sub = ents[:n]
        L = [leaf_hash(canon(e)) for e in sub]
        for m in range(1, n):
            cc += 1
            if not verify_consistency(m, n, consistency_proof(m, L), mth(L[:m]), mth(L)):
                all_c = False
    chk(all_c, "一致性证明：size 1→n（n=2..9）共 %d 组全部验过" % cc)
    # 15) 投毒9：改一致性证明里一个节点
    L = [leaf_hash(canon(e)) for e in ents]
    pr = consistency_proof(3, L)
    bad = ["ff" * 32] + [p.hex() for p in pr[1:]]
    chk(verify_consistency(3, 9, [bytes.fromhex(x) for x in bad], mth(L[:3]), mth(L)) is False,
        "投毒9：替换一致性证明里一个节点 → 判红")
    # 16) 投毒10：把旧根换成别的
    chk(verify_consistency(3, 9, pr, mth(L[:2]), mth(L)) is False,
        "投毒10：旧根与实际前缀不符 → 判红")
    # 17) 投毒11：旧新倒置（拿新根当旧根）
    chk(verify_consistency(3, 9, pr, mth(L), mth(L[:3])) is False,
        "投毒11：旧根当新根使 → 判红")
    # 18) 缓存实现 == 递归定义（n=1..64 的根、每条路径、每个前缀根逐字节相同）
    def _mth_rec(ls):
        n = len(ls)
        if n == 0:
            return empty_root()
        if n == 1:
            return ls[0]
        k = _split(n)
        return node_hash(_mth_rec(ls[:k]), _mth_rec(ls[k:]))

    def _path_rec(m, ls):
        n = len(ls)
        if n == 1:
            return []
        k = _split(n)
        if m < k:
            return _path_rec(m, ls[:k]) + [_mth_rec(ls[k:])]
        return _path_rec(m - k, ls[k:]) + [_mth_rec(ls[:k])]

    eq = True
    for n in range(1, 65):
        ls = [leaf_hash(b"l%d" % i) for i in range(n)]
        tr = MerkleTree(ls)
        if tr.root() != _mth_rec(ls):
            eq = False
        if any(tr.path(i) != _path_rec(i, ls) for i in range(n)):
            eq = False
        pr = tr.prefix_roots()
        if any(pr[k - 1] != _mth_rec(ls[:k]) for k in range(1, n + 1)):
            eq = False
    chk(eq, "缓存版与递归版：n=1..64 的根/全部路径/全部前缀根逐字节相同")
    # 19) 规模：1e5 条建树 + 抽 300 条证明在 20 s 内（旧实现单条 O(n)，这里应是 O(log n)）
    import time as _t
    big = [leaf_hash(b"b%d" % i) for i in range(100000)]
    t0 = _t.time()
    tb = MerkleTree(big)
    _ = tb.root()
    for i in range(0, 100000, 333):
        _ = tb.path(i)
    dt = _t.time() - t0
    chk(dt < 20, "1e5 条建树+300 条证明 %.2fs < 20s" % dt)
    print("自测结论：%d/%d 通过" % (ok, total))
    return 0 if ok == total else 1


def load_jsonl(p):
    out = []
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", nargs="?", default="--selftest")
    ap.add_argument("--log"); ap.add_argument("--head"); ap.add_argument("--proofs")
    ap.add_argument("--prefixes")
    ap.add_argument("--consistency")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest or a.cmd == "--selftest":
        return selftest()
    ents = load_jsonl(a.log)
    if a.cmd == "build":
        head, pr = build(ents)
        with open(a.head, "w", encoding="utf-8") as f:
            json.dump(head, f, ensure_ascii=False, indent=1)
        with open(a.proofs, "w", encoding="utf-8") as f:
            json.dump(pr, f, ensure_ascii=False, indent=1)
        print("size=%d root=%s… entries=%d proofs=%d" % (head["size"], head["root"][:16], len(ents), len(pr["proofs"])))
        return 0
    if a.cmd == "heads":
        ph = prefix_heads(ents)
        with open(a.prefixes or a.head, "w", encoding="utf-8") as f:
            json.dump(ph, f, ensure_ascii=False, indent=1)
        print("prefix heads=%d 末根=%s…" % (len(ph["heads"]), ph["heads"][-1]["root"][:16]))
        return 0
    if a.cmd == "consistency":
        cons = build_consistency(ents)
        with open(a.out or a.proofs, "w", encoding="utf-8") as f:
            json.dump(cons, f, ensure_ascii=False, indent=1)
        print("consistency steps=%d 新根=%s…" % (len(cons["steps"]), cons["root"][:16]))
        return 0
    if a.cmd == "verify":
        head = json.load(open(a.head, encoding="utf-8"))
        pr = json.load(open(a.proofs, encoding="utf-8"))
        v = verify(ents, head, pr)
        if a.prefixes:
            v += verify_prefixes(ents, json.load(open(a.prefixes, encoding="utf-8")))
        if a.consistency:
            v += verify_consistency_file(ents, json.load(open(a.consistency, encoding="utf-8")))
        print("size=%d root=%s… verify=%s%s%s" % (head["size"], head["root"][:16], "FAIL" if v else "OK",
                                                 "（含前缀根）" if a.prefixes else "",
                                                 "（含一致性证明）" if a.consistency else ""))
        for x in v:
            print(" - " + x)
        return 1 if v else 0
    print("未知命令：%s" % a.cmd)
    return 1


if __name__ == "__main__":
    sys.exit(main())
