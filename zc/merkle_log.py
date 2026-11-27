"""merkle_log.py —— 本地透明日志（Merkle 树 + 签名树头 + 包含证明）

来历：第六遍判读后暴露的第二个空缺——`composite_bundle.py` 的 `log_id` 只是字符串，
没有 Signed Tree Head、没有可验包含证明。本件补上真正的树：叶子哈希、根、包含证明、
树头签名。这是"能证明这条记录在日志里"的最小实体。

范围与边界（写清楚，免得被读大成"能证明不存在其他判定"）：
  - 已实现：Merkle 根（RFC 6962 口径）、包含证明生成与验证、树头 Ed25519 签名与验签、
    追加后一致性以"重算前根"方式校验
  - 未实现：给第三方的**最小一致性证明**（consistency proof 交付件）、外部日志视图

哈希口径（RFC 6962）：
  叶 = sha256(0x00 || data)；节点 = sha256(0x01 || left || right)；空树 = sha256("")

用法：
  python merkle_log.py --selftest
  python merkle_log.py --demo --out out/demo_log_20261126.json
"""
import argparse, hashlib, json, pathlib, sys

def H(b):
    return hashlib.sha256(b).digest()

def leaf_hash(data: bytes):
    return H(b"\x00" + data)

def node_hash(l: bytes, r: bytes):
    return H(b"\x01" + l + r)

EMPTY_ROOT = H(b"")

def _largest_pow2_less(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _is_pow2(m):
    return m > 0 and (m & (m - 1)) == 0


def _subproof(m, hs, b):
    """RFC 6962 SUBPROOF；hs 为叶子哈希列表。"""
    n = len(hs)
    if m == n:
        return [] if b else [root_of(hs)]
    if n == 1:                      # m=0 落到这里：空前缀不产生节点
        return [] if b else [hs[0]]
    k = _largest_pow2_less(n)
    if m <= k:
        return _subproof(m, hs[:k], b) + [root_of(hs[k:])]
    return _subproof(m - k, hs[k:], False) + [root_of(hs[:k])]


def consistency_proof(m, leaf_hashes):
    """给 m 片叶子的旧树与当前树的**最小**一致性证明（hex 列表）。"""
    if m < 0 or m > len(leaf_hashes):
        raise ValueError("m 越界")
    if m == 0:
        return []                   # 空树与任何树一致，无需证明
    return [h.hex() for h in _subproof(m, leaf_hashes, True)]


def verify_consistency(m, n, proof, root1_hex, root2_hex):
    """按 RFC 6962 客户端一致性验证：只凭两棵树头 + 证明，不需全量叶子。

    关键点（第一版写错过）：`m` 为 2 的幂时，起点直接取**给定的旧树头**，
    因为生成侧在 `m == k` 分支按 `b=True` 规则把 root1 省掉了；从证明里找 root1 一定失败。
    """
    if m > n or m < 0:
        return False
    if m == n:
        return not proof and root1_hex == root2_hex
    if m == 0:
        return not proof
    p = [bytes.fromhex(x) if isinstance(x, str) else x for x in proof]
    pow2 = _is_pow2(m)
    if pow2:
        fr = sr = bytes.fromhex(root1_hex)
    else:
        if not p:
            return False
        fr = sr = p[0]
        p = p[1:]
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    for c in p:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr.hex() == root1_hex and sr.hex() == root2_hex and sn == 0

def root_of(leaf_hashes):
    if not leaf_hashes:
        return EMPTY_ROOT
    if len(leaf_hashes) == 1:
        return leaf_hashes[0]
    k = _largest_pow2_less(len(leaf_hashes))
    return node_hash(root_of(leaf_hashes[:k]), root_of(leaf_hashes[k:]))

def audit_path(index, leaf_hashes):
    n = len(leaf_hashes)
    if index < 0 or index >= n or n == 1:
        return []
    k = _largest_pow2_less(n)
    if index < k:
        return audit_path(index, leaf_hashes[:k]) + [root_of(leaf_hashes[k:])]
    return audit_path(index - k, leaf_hashes[k:]) + [root_of(leaf_hashes[:k])]

def verify_inclusion(leaf, index, tree_size, proof, root):
    """leaf: bytes（原始数据，不是哈希）；proof: list[hex]；root: hex"""
    return verify_inclusion_hash(leaf_hash(leaf), index, tree_size, proof, root)

def verify_inclusion_hash(leaf_hash_bytes, index, tree_size, proof, root):
    """叶哈希级校验：给的是叶的哈希（32 字节），不是原始数据。

    之所以单独开一个入口：RFC 6962 的证明 interchange 里换的是"叶哈希"，
    而对内调用习惯传原始数据。混用会把叶哈希再哈希一次，结果是"好证明被判坏"——
    这种错只靠自洽复跑永远看不出来，只有拿别人的证明来验才会暴露。
    """
    if index < 0 or index >= tree_size:
        return False
    fn, sn = index, tree_size - 1
    r = leaf_hash_bytes
    for p in proof:
        ph = bytes.fromhex(p) if isinstance(p, str) else p
        if len(ph) != 32 or sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = node_hash(ph, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, ph)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == (root if isinstance(root, str) else root.hex())

class Log:
    """只追加。append 返回 (index, leaf_hash_hex)。"""

    def __init__(self, leaves=None):
        self.data = list(leaves or [])
        self.hashes = [leaf_hash(d) for d in self.data]

    def append(self, item):
        b = item if isinstance(item, bytes) else json.dumps(item, sort_keys=True,
                                                            ensure_ascii=False,
                                                            separators=(",", ":")).encode()
        self.data.append(b)
        self.hashes.append(leaf_hash(b))
        return len(self.hashes) - 1, self.hashes[-1].hex()

    def size(self):
        return len(self.hashes)

    def root_hex(self):
        return root_of(self.hashes).hex()

    def inclusion(self, index):
        return [h.hex() for h in audit_path(index, self.hashes)]

    def verify_inclusion(self, index, proof=None):
        proof = proof if proof is not None else self.inclusion(index)
        return verify_inclusion(self.data[index], index, self.size(), proof, self.root_hex())

    def consistency_by_recompute(self, prev_root_hex, prev_size):
        """追加后校验：前 prev_size 片叶子的根必须仍等于 prev_root_hex（append-only）。"""
        if prev_size > self.size():
            return False
        return root_of(self.hashes[:prev_size]).hex() == prev_root_hex

    def old_root_hex(self, m):
        return root_of(self.hashes[:m]).hex()

    def consistency(self, m):
        """返回给第三方的最小一致性证明（hex）。"""
        return consistency_proof(m, self.hashes)

    def verify_consistency_to(self, m, prev_root_hex, proof=None):
        proof = proof if proof is not None else self.consistency(m)
        return verify_consistency(m, self.size(), proof, prev_root_hex, self.root_hex())


# ---------- 树头签名（Ed25519，strict S<L）----------
L = 2**252 + 27742317777372353535851937790883648493


def _s_ok(sig_hex):
    """RFC 8032 / RFC 9162 口径：S 必须 < L，否则同一签名有第二个合法编码（可延展）。"""
    raw = bytes.fromhex(sig_hex)
    if len(raw) != 64:
        return False, "签名长度不是 64 字节"
    s = int.from_bytes(raw[32:], "little")
    if s >= L:
        return False, "S >= L：签名可延展，必须拒"
    return True, None


def sth_sign(sth_unsigned: dict, priv_hex: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    body = json.dumps(sth_unsigned, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode()
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    sig = sk.sign(body).hex()
    return {**sth_unsigned, "signature": sig}


def sth_verify(sth: dict, pub_hex: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    sig = sth.get("signature") or ""
    ok, why = _s_ok(sig) if len(sig) == 128 else (False, "签名不是 128 位 hex")
    if not ok:
        return False, why
    unsigned = {k: v for k, v in sth.items() if k != "signature"}
    body = json.dumps(unsigned, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode()
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(sig), body)
        return True, None
    except Exception as ex:
        return False, "验签失败: " + type(ex).__name__


def selftest():
    ok = 0
    total = 0

    def chk(name, cond):
        nonlocal ok, total
        total += 1
        print(("[PASS] " if cond else "[FAIL] ") + name)
        ok += bool(cond)

    lg = Log()
    chk("空树根 = sha256('')", lg.root_hex() == hashlib.sha256(b"").hexdigest())
    for i in range(1, 9):
        lg.append({"n": i})
        chk(f"size={i} 各下标包含证明全部可验",
            all(lg.verify_inclusion(j) for j in range(i)))
    chk("包含证明对错误下标应失败",
        not verify_inclusion(b'{"n": 1}', 3, lg.size(), lg.inclusion(0), lg.root_hex()))
    chk("篡改叶子后原证明失效",
        not verify_inclusion(b'{"n": 9}', 0, lg.size(), lg.inclusion(0), lg.root_hex()))
    # 叶哈希级入口的两个边界：这是拿别人的证明来验才会踩到的坑，必须有用例守住
    i_ok = lg.size() - 1
    chk("叶哈希级入口：传叶哈希即通过",
        verify_inclusion_hash(lg.hashes[i_ok], i_ok, lg.size(), lg.inclusion(i_ok), lg.root_hex()))
    chk("叶哈希级入口：把叶哈希再哈希一次必被拒（防误用）",
        not verify_inclusion_hash(leaf_hash(lg.hashes[i_ok]), i_ok, lg.size(),
                                  lg.inclusion(i_ok), lg.root_hex()))
    pre, pre_size = lg.root_hex(), lg.size()
    lg.append({"n": 9})
    chk("追加一片后仍可对旧根做重算一致性", lg.consistency_by_recompute(pre, pre_size))

    # 最小一致性证明：全组合穷举（n ≤ 12，所有 m ≤ n）
    lg2 = Log()
    bad_pairs = []
    for n in range(1, 13):
        lg2.append({"n": n})
        for m in range(0, n + 1):
            r1 = lg2.old_root_hex(m)
            if not verify_consistency(m, n, lg2.consistency(m), r1, lg2.root_hex()):
                bad_pairs.append((m, n))
    chk(f"全 ({m},n) 组合穷举 n≤12 最小一致性证明全验（失败 {len(bad_pairs)} 组）", not bad_pairs)
    chk("篡改证明中的一个节点必失败",
        not verify_consistency(3, 12, ["0" * 64] + lg2.consistency(3)[1:],
                               lg2.old_root_hex(3), lg2.root_hex()))
    chk("旧树头给错必失败",
        not verify_consistency(3, 12, lg2.consistency(3), "1" * 64, lg2.root_hex()))
    chk("新树头给错必失败",
        not verify_consistency(3, 12, lg2.consistency(3), lg2.old_root_hex(3), "1" * 64))
    lg3 = Log()
    for k in range(1, 13):
        lg3.append({"n": k})
    r1_3 = lg3.old_root_hex(3)
    lg3.data[1] = b'{"n": 999}'
    lg3.hashes[1] = leaf_hash(b'{"n": 999}')
    chk("前缀内叶子被换 → 旧树头对不上（一致性失败）",
        not verify_consistency(3, 12, lg3.consistency(3), r1_3, lg3.root_hex()))

    # 真签名 + 可延展性拒绝
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sk = Ed25519PrivateKey.from_private_bytes(b"\x2a" * 32)
    pub = sk.public_key().public_bytes_raw().hex()
    sth = sth_sign({"tree_size": lg.size(), "root": lg.root_hex()}, "2a" * 32)
    chk("树头签名可验", sth_verify(sth, pub)[0])
    chk("树头改一个字节即失效",
        not sth_verify({**sth, "tree_size": lg.size() + 1}, pub)[0])
    bad_s = "00" * 32 + "ff" * 32
    chk("S>=L 的签名被拒（不可延展）", not sth_verify({**sth, "signature": bad_s}, pub)[0])
    print(f"selftest {ok}/{total}")
    return 0 if ok == total else 3


def demo(out_path=None):
    lg = Log()
    for i in range(1, 13):
        lg.append({"gate": f"G{i}", "aggregate": "Unestablished" if i in (1, 5, 7, 11) else "Passed"})
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sk_hex = "2a" * 32
    pub = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex)).public_key().public_bytes_raw().hex()
    sth = sth_sign({"tree_size": lg.size(), "root": lg.root_hex()}, sk_hex)
    report = {"size": lg.size(), "root": lg.root_hex(),
              "sth": sth, "pubkey_hex": pub, "sth_verified": sth_verify(sth, pub),
              "inclusion": {f"leaf{i}": {"proof": lg.inclusion(i), "ok": lg.verify_inclusion(i)}
                             for i in (0, 5, 11)},
              "limits": "能证明这些叶子在某棵树里；不能证明该树之外不存在其他评估"}
    if out_path:
        pathlib.Path(out_path).write_text(json.dumps(report, ensure_ascii=False, indent=1),
                                          encoding="utf-8")
        print("written", out_path)
    print("root", report["root"][:24] + "…", "sth_ver", report["sth_verified"][0],
          "inclusion", {k: v["ok"] for k, v in report["inclusion"].items()})
    return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.demo:
        demo(a.out)
        return 0
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
