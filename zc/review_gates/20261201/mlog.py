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


def mth(leaves) -> bytes:
    """Merkle Tree Hash，leaves 是 leaf_hash 的列表（已哈希）。"""
    n = len(leaves)
    if n == 0:
        return empty_root()
    if n == 1:
        return leaves[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))


def path(m: int, leaves) -> list:
    """包含证明：返回从叶到根的兄弟节点列表。"""
    n = len(leaves)
    if n == 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if m < k:
        return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]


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


def build(entries):
    leaves = [leaf_hash(canon(e)) for e in entries]
    root = mth(leaves)
    proofs = [{"index": i, "seq": entries[i].get("seq"), "size": len(leaves),
               "path": [p.hex() for p in path(i, leaves)]} for i in range(len(leaves))]
    head = {"size": len(leaves), "root": root.hex(), "leaf_hash_alg": "sha256(0x00||d)",
            "node_hash_alg": "sha256(0x01||a||b)"}
    return head, {"head": head, "proofs": proofs}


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
    if a.cmd == "verify":
        head = json.load(open(a.head, encoding="utf-8"))
        pr = json.load(open(a.proofs, encoding="utf-8"))
        v = verify(ents, head, pr)
        print("size=%d root=%s… verify=%s" % (head["size"], head["root"][:16], "FAIL" if v else "OK"))
        for x in v:
            print(" - " + x)
        return 1 if v else 0
    print("未知命令：%s" % a.cmd)
    return 1


if __name__ == "__main__":
    sys.exit(main())
