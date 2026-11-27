"""outsider_verify.py —— 外人复跑包（单文件，自带实现，不依赖我方工具链）

为什么单文件：如果外人得先装我方十几个模块才能验，那还是"我方自证"。本文件自带
Merkle 根、包含证明、一致性证明、严格 Ed25519 验签（S<L）的实现，只有一处外部依赖—
`cryptography`（用于 Ed25519 验签）。其余全部在文件内。

两个 profile：
  v1（默认，老包）：X1–X7
  v2（包内声明 "profile": "zc/outsider-bundle-v2"）：X1–X9，多两道——
      X8 高水位（high_water）：树头只能往前、同尺寸不许换根 → 抓整库回滚与尾部截断
      X9 规范化声明（canonicalization_id）：只认 "jcs"；缺失/未知/已撤回的 jcs-n 一律 fail closed

判定词表（三值，不是两值）：
  PASS / FAIL / INDETERMINATE（输入不足以判）/ NOT_APPLICABLE（v1 包不适用这道）
  ACCEPT 只在"全部 PASS 或 N/A"时成立；任一 FAIL → REJECT；INDETERMINATE 单独列，
  不许当成 PASS（`draft-gruszka-…-05` 的 UNSUPPORTED/INDETERMINATE 纪律）。

输入一份 bundle（v2 示例）：
{
  "profile": "zc/outsider-bundle-v2",
  "composite": {…zc/composite.v1 对象…},
  "old_sth":   {tree_size, root, ts, signature},
  "new_sth":   {…},
  "consistency_proof": ["hex", …],
  "high_water": {"tree_size": N, "root": "…", "seen_at": "…"},   # 之前见过的最新树头
  "canonicalization_id": "jcs"
}

用法：python outsider_verify.py --bundle b.json [--json out.json] [--selftest]
退出码：0 = ACCEPT；2 = REJECT；1 = 参数错误
"""
import argparse, hashlib, json, pathlib, re, sys

L = 2**252 + 27742317777372353535851937790883648493
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def canon(o):
    return json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def H(b):
    return hashlib.sha256(b).digest()


def leaf_hash(b):
    return H(b"\x00" + b)


def node(l, r):
    return H(b"\x01" + l + r)


def root_of(hs):
    if not hs:
        return H(b"")
    if len(hs) == 1:
        return hs[0]
    k = 1
    while k * 2 < len(hs):
        k *= 2
    return node(root_of(hs[:k]), root_of(hs[k:]))


def verify_inclusion(leaf, index, size, proof, root_hex):
    if index < 0 or index >= size:
        return False
    fn, sn, r = index, size - 1, leaf_hash(leaf)
    for p in proof:
        ph = bytes.fromhex(p) if isinstance(p, str) else p
        if len(ph) != 32 or sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = node(ph, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node(r, ph)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root_hex


def verify_consistency(m, n, proof, root1, root2):
    if m > n or m < 0:
        return False
    if m == n:
        return not proof and root1 == root2
    if m == 0:
        return not proof
    p = [bytes.fromhex(x) if isinstance(x, str) else x for x in proof]
    pow2 = m > 0 and (m & (m - 1)) == 0
    if pow2:
        fr = sr = bytes.fromhex(root1)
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
            fr = node(c, fr)
            sr = node(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return fr.hex() == root1 and sr.hex() == root2 and sn == 0


def s_ok(sig_hex):
    if len(sig_hex) != 128:
        return False, "签名不是 128 位 hex"
    raw = bytes.fromhex(sig_hex)
    if int.from_bytes(raw[32:], "little") >= L:
        return False, "S >= L：可延展签名"
    return True, None


def sth_ok(sth, pub_hex):
    chk, why = s_ok(sth.get("signature") or "")
    if not chk:
        return False, why
    unsigned = {k: v for k, v in sth.items() if k != "signature"}
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(sth["signature"]), canon(unsigned).encode())
        return True, None
    except Exception as ex:
        return False, "验签失败: " + type(ex).__name__


def fold(states):
    if not states:
        return "Error"
    if "Failed" in states:
        return "Failed"
    if any(s != "Passed" for s in states):
        return "Incomplete"
    return "Passed"


CANON_OK = {"jcs"}
CANON_WITHDRAWN = {"jcs-n", "cde-n"}
PROFILE_V2 = "zc/outsider-bundle-v2"


def verify_bundle(bundle, require_v2=False):
    comp = bundle.get("composite") or {}
    old, new, proof = bundle.get("old_sth") or {}, bundle.get("new_sth") or {}, bundle.get("consistency_proof")
    pub = comp.get("pubkey_hex")
    v2 = bundle.get("profile") == PROFILE_V2
    steps, codes = [], []

    def step(name, ok, detail, code, state=None):
        st = state or ("PASS" if ok else "FAIL")
        steps.append({"step": name, "ok": bool(ok), "state": st, "detail": detail})
        if st == "FAIL":
            codes.append(code)
        elif st == "INDETERMINATE":
            codes.append(code + "-INDETERMINATE")

    # X0 防降级：策略要求 v2 时，包上没写 profile 或写成别的，一律判红。
    # 否则攻击者只删一个字段就能让 X8/X9 变成 N/A——这叫"自降级绕过"。
    if require_v2:
        step("X0 profile 不得降级", v2, {"declared": bundle.get("profile"), "required": PROFILE_V2},
             "X0-PROFILE-DOWNGRADE")

    o1, w1 = sth_ok(old, pub)
    o2, w2 = sth_ok(new, pub)
    step("X1 树头签名", bool(pub) and o1 and o2, w1 or w2 or "两棵树头签名可验", "X1-STH-SIG")

    step("X2 不可延展", o1 and o2, "S < L", "X2-MALLEABLE")

    st, rc = comp.get("statements") or [], comp.get("receipts") or []
    actual = hashlib.sha256(canon({"statements": st, "receipts": rc}).encode()).hexdigest()
    step("X3 composite_id", comp.get("composite_id") == actual,
         {"declared": (comp.get("composite_id") or "")[:16], "computed": actual[:16]}, "X3-COMPOSITE-ID")

    entries = {e.get("for"): e.get("proof") for e in ((comp.get("log") or {}).get("entries") or [])}
    bad_inc = []
    for r in rc:
        sid = r.get("for")
        target = next((s for s in st if s.get("id") == sid), None)
        if not target:
            bad_inc.append(sid + "->无 statement")
            continue
        p_i = entries.get(sid)
        if p_i is None:
            bad_inc.append(sid + "->无包含证明")
            continue
        body = canon({k: v for k, v in target.items() if k != "sig_hex"}).encode()
        if not verify_inclusion(body, r.get("leaf_index"), new.get("tree_size"), p_i, new.get("root")):
            bad_inc.append(sid + "->包含证明不成立")
    step("X4 包含证明", not bad_inc, bad_inc or "逐条可验", "X4-INCLUSION")

    step("X5 一致性", verify_consistency(old.get("tree_size"), new.get("tree_size") or 0,
                                        proof or [], old.get("root"), new.get("root")),
         "只凭两树头+证明", "X5-CONSISTENCY")

    computed = fold([s.get("aggregate") for s in st if s.get("aggregate")])
    claimed = comp.get("declared_aggregate")
    over = comp.get("log_view") is False and comp.get("claims_complete") is True
    step("X6 结论一致 + 不越界", computed == claimed and not over,
         {"computed": computed, "declared": claimed, "overclaim": over}, "X6-AGGREGATE")

    # X7 wire 绑定：发布出去的标识必须能从"收到的原始字节"复现（templeman-01 / mih-sokolov-06 §5.4）
    # 只存规范化形式、不存原字节，等于把"我收到的是哪一串"丢掉：改一个空格就能换一个 wire 哈希而 canon 不变。
    wire = bundle.get("composite_wire") or {}
    w_ok, w_detail = False, "缺 composite_wire（fail-closed：不许静默跳过）"
    if wire:
        try:
            import base64
            raw = base64.b64decode(wire.get("raw_b64") or "")
            same_hash = hashlib.sha256(raw).hexdigest() == (wire.get("sha256") or "")
            same_len = len(raw) == int(wire.get("len") or -1)
            try:
                same_content = canon(json.loads(raw)) == canon(comp)
            except Exception:
                same_content = False
            w_ok = same_hash and same_len and same_content
            w_detail = {"sha256_match": same_hash, "len_match": same_len,
                        "content_match": same_content, "wire_bytes": len(raw)}
        except Exception as e:
            w_detail = "解析失败:" + type(e).__name__
    step("X7 wire 绑定", w_ok, w_detail, "X7-WIRE-BINDING")

    # ---- v2 才启用的两道（v1 包记 N/A，不算过也不算不过）----
    if not v2:
        step("X8 高水位（回滚）", True, "v1 包未声明 profile=v2，按 N/A", "X8-HIGH-WATER", state="NOT_APPLICABLE")
        step("X9 规范化声明", True, "v1 包未声明 profile=v2，按 N/A", "X9-CANON-ID", state="NOT_APPLICABLE")
        step("X10 集合完整性（签名集合头）", True, "v1 包未声明 profile=v2，按 N/A", "X10-SET-HEAD",
             state="NOT_APPLICABLE")
    else:
        hw = bundle.get("high_water")
        new_size = int(new.get("tree_size") or 0)
        seen = comp.get("log_view") is False and comp.get("claims_complete") is True
        if not hw:
            step("X8 高水位（回滚）", False, "缺 high_water：无法判回滚/截断", "X8-HIGH-WATER",
                 state="INDETERMINATE")
        else:
            hw_size = int(hw.get("tree_size") or 0)
            hw_root = (hw.get("root") or "").lower()
            why = []
            if new_size < hw_size:
                why.append(f"树头倒退：new {new_size} < 高水位 {hw_size}（整库回滚）")
            if new_size == hw_size and hw_root and (new.get("root") or "").lower() != hw_root:
                why.append(f"同尺寸换根：{hw_size} 处根不一致（分叉/替换）")
            if over:
                why.append("log_view=false 却声明完整（尾部截断后补声明）")
            step("X8 高水位（回滚）", not why, why or {"hw_size": hw_size, "new_size": new_size,
                                                    "monotonic": True}, "X8-HIGH-WATER")

        cid = bundle.get("canonicalization_id")
        if cid is None:
            step("X9 规范化声明", False, "缺 canonicalization_id：按 fail-closed 判红（capsule-06 同规则）",
                 "X9-CANON-ID")
        elif cid in CANON_WITHDRAWN:
            step("X9 规范化声明", False, f"{cid} 已被撤回，不许再用", "X9-CANON-ID")
        elif cid not in CANON_OK:
            step("X9 规范化声明", False, f"未知 canonicalization_id={cid!r}", "X9-CANON-ID")
        else:
            step("X9 规范化声明", True, {"canonicalization_id": cid}, "X9-CANON-ID")

        # X10 集合完整性：声明"完整"时，必须有一份**由日志签名的集合头**，且该集合恰好等于
        # 包里这些 receipt 的 id、数量等于树头大小。这证明"日志签过：这 n 条就是全部 n 叶"，
        # 仍不等于"世界上只有这些"（日志可以说谎），但比"自己写一句 claims_complete"强一层。
        ids = sorted({r.get("for") for r in rc if r.get("for")})
        sh = bundle.get("set_head")
        claims_full = comp.get("claims_complete") is True
        sroot = hashlib.sha256(canon({"ids": ids}).encode()).hexdigest()
        if not sh:
            if claims_full:
                step("X10 集合完整性（签名集合头）", False,
                     "声明完整却没有签名集合头：这组是全部这句话没有签名背书", "X10-SET-HEAD")
            else:
                step("X10 集合完整性（签名集合头）", True, "未声明完整，按 N/A", "X10-SET-HEAD",
                     state="NOT_APPLICABLE")
        else:
            sig_ok, why = sth_ok(sh, pub)
            why2 = []
            if not sig_ok:
                why2.append("集合头签名不可验：" + str(why))
            if (sh.get("root") or "").lower() != sroot:
                why2.append(f"集合头 root 与包内 receipt id 集合不一致（集合头 {(sh.get('root') or '')[:16]} / 复算 {sroot[:16]}）")
            if int(sh.get("tree_size") or -1) != len(ids):
                why2.append(f"集合头 count={sh.get('tree_size')} 与里数 {len(ids)} 不符")
            if int(sh.get("tree_size") or -1) != new_size:
                why2.append(f"集合头 count={sh.get('tree_size')} 与树头大小 {new_size} 不符（只是子集，不是全部）")
            step("X10 集合完整性（签名集合头）", not why2,
                 why2 or {"count": len(ids), "root": sroot[:16], "equals_tree_size": True}, "X10-SET-HEAD")

    fails = [s for s in steps if s["state"] == "FAIL"]
    indet = [s for s in steps if s["state"] == "INDETERMINATE"]
    verdict = "REJECT" if fails or indet else "ACCEPT"
    return {"verdict": verdict, "codes": codes, "steps": steps,
            "aggregate": computed, "profile": "v2" if v2 else "v1",
            "states": {s["state"]: sum(1 for x in steps if x["state"] == s["state"]) for s in steps},
            "report_sha256": hashlib.sha256(canon([{"s": s["step"], "state": s["state"]}
                                                    for s in steps]).encode()).hexdigest(),
            "limits": "只核这一份证据的内部自洽与其在两棵树头之间的位置；不核内容真假，也不证明树外无其他判定。"
                      + ("" if v2 else "v1 包不查回滚/截断与规范化声明（记 N/A），别把 N/A 读成已覆盖。")}


def _mkpub():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    sk = Ed25519PrivateKey.generate()
    return sk, sk.public_key().public_bytes(serialization.Encoding.Raw,
                                            serialization.PublicFormat.Raw).hex()


def _selftest():
    """六例：v2 正例 ACCEPT；回滚、同尺寸换根、撤回算法、缺算法、缺高水位各判 REJECT。"""
    cases = []
    sk, pub = _mkpub()

    def signed(obj):
        o = dict(obj)
        o["signature"] = sk.sign(canon({k: v for k, v in o.items()}).encode()).hex()
        return o

    # 建一个最小可自洽的 v2 包：2 条 statement、2 个 receipt、树头 2 叶
    st = [{"id": "s1", "aggregate": "Passed"}, {"id": "s2", "aggregate": "Passed"}]
    leaves = [canon({k: v for k, v in s.items() if k != "sig_hex"}).encode() for s in st]
    hs = [leaf_hash(b) for b in leaves]
    root2 = root_of(hs).hex()
    old_sth = signed({"tree_size": 1, "root": root_of(hs[:1]).hex(), "ts": "2026-11-26T00:00:00Z"})
    new_sth = signed({"tree_size": 2, "root": root2, "ts": "2026-11-26T00:01:00Z"})
    inc1 = [hs[1].hex()]
    comp = {"pubkey_hex": pub, "statements": st,
            "receipts": [{"for": "s1", "leaf_index": 0}, {"for": "s2", "leaf_index": 1}],
            "log": {"entries": [{"for": "s1", "proof": inc1}, {"for": "s2", "proof": [hs[0].hex()]}]},
            "declared_aggregate": "Passed", "log_view": True, "claims_complete": True}
    comp["composite_id"] = hashlib.sha256(canon({"statements": st, "receipts": comp["receipts"]}).encode()).hexdigest()
    raw = canon(comp).encode()
    set_head = signed({"tree_size": 2, "ts": "2026-11-26T00:01:30Z",
                       "root": hashlib.sha256(canon({"ids": ["s1", "s2"]}).encode()).hexdigest()})
    base = {"profile": PROFILE_V2, "composite": comp, "old_sth": old_sth, "new_sth": new_sth,
            "consistency_proof": [hs[1].hex()], "canonicalization_id": "jcs", "set_head": set_head,
            "high_water": {"tree_size": 1, "root": root_of(hs[:1]).hex(), "seen_at": "2026-11-26T00:00:00Z"},
            "composite_wire": {"sha256": hashlib.sha256(raw).hexdigest(), "len": len(raw),
                               "raw_b64": __import__("base64").b64encode(raw).decode()}}

    def run(name, mut, expect, req=False):
        b = json.loads(json.dumps(base))
        mut(b)
        r = verify_bundle(b, require_v2=req)
        cases.append({"case": name, "expect": expect, "got": r["verdict"], "codes": r["codes"],
                      "ok": r["verdict"] == expect})

    run("v2 正例", lambda b: None, "ACCEPT")
    run("整库回滚（新树头比高水位小）", lambda b: b["high_water"].update({"tree_size": 3}), "REJECT")
    run("同尺寸换根", lambda b: b["high_water"].update({"tree_size": 2, "root": "00" * 32}), "REJECT")
    run("撤回算法 jcs-n", lambda b: b.update({"canonicalization_id": "jcs-n"}), "REJECT")
    run("缺 canonicalization_id", lambda b: b.pop("canonicalization_id"), "REJECT")
    run("缺高水位（判 INDETERMINATE）", lambda b: b.pop("high_water"), "REJECT")
    # 自降级：只删 profile 就退回 v1 —— 默认判器会放行，所以放行策略必须带 --require-profile v2
    run("自降级（删 profile，默认判器）", lambda b: b.pop("profile"), "ACCEPT")
    run("自降级（删 profile，策略要求 v2）", lambda b: b.pop("profile"), "REJECT", req=True)
    # X10 集合完整性：声明完整却拿不出签名集合头，就是"我说是全部，没人为这句话签过名"
    def rewire(b):
        c = b["composite"]
        c["composite_id"] = hashlib.sha256(canon({"statements": c["statements"],
                                                  "receipts": c["receipts"]}).encode()).hexdigest()
        raw = canon(c).encode()
        b["composite_wire"] = {"sha256": hashlib.sha256(raw).hexdigest(), "len": len(raw),
                               "raw_b64": __import__("base64").b64encode(raw).decode()}

    run("声明完整但缺集合头", lambda b: b.pop("set_head"), "REJECT")
    run("集合头只覆盖一条（自己声明是子集）",
        lambda b: b["set_head"].update({"tree_size": 1}), "REJECT")
    run("集合头 root 被换（列的不是这组）",
        lambda b: b["set_head"].update({"root": "11" * 32}), "REJECT")
    run("集合头签名被改", lambda b: b["set_head"].update({"signature": "00" * 32}), "REJECT")
    run("不声明完整、也不给集合头（记 N/A，不算过）",
        lambda b: (b.pop("set_head"), b["composite"].update({"claims_complete": False}), rewire(b)),
        "ACCEPT")
    ok = all(c["ok"] for c in cases)
    print(json.dumps({"selftest": "PASS" if ok else "FAIL", "cases": cases}, ensure_ascii=False, indent=1))
    return 0 if ok else 2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle")
    ap.add_argument("--json")
    ap.add_argument("--require-profile", choices=["v2"], help="策略要求 v2：缺 profile 或降级即判红")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return _selftest()
    if not a.bundle:
        ap.print_help(); return 1
    b = json.loads(pathlib.Path(a.bundle).read_text(encoding="utf-8"))
    r = verify_bundle(b, require_v2=bool(a.require_profile))
    print(json.dumps({"verdict": r["verdict"], "profile": r["profile"], "codes": r["codes"],
                      "aggregate": r["aggregate"],
                      "report_sha256": r["report_sha256"][:24] + "…"}, ensure_ascii=False, indent=1))
    for s in r["steps"]:
        print(f"  {s['state']:<15} " + s["step"])
    print("limits:", r["limits"])
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
        print("written", a.json)
    return 0 if r["verdict"] == "ACCEPT" else 2


if __name__ == "__main__":
    sys.exit(main())
