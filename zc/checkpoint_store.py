"""checkpoint_store.py —— 检查点序列 + 一致性注册策略（profile zc/ckpt-v1）

来历：第七遍判读 `draft-mih-scitt-checkpointed-local-log-02`。它把"日志状态"做成
**检查点序列**，并给一条明确的注册策略：「Policy admits a checkpoint only when it is
consistent with the one already admitted」（原文第 152 行附近）。我方有树、有证明，
但**没有"按策略接受/拒绝检查点"这一层**——所以历史上任何一次改写，都只能在事后
重算时被发现，而不是在接收当下被挡住。

本件补的就是这一层：接受即记账，拒绝即留回执，绝不静默覆盖。

与 mih 的差别（必须写清）：它用 MMR 累加器 + peaks + consistent_roots；我方用
CT 口径二叉 Merkle（RFC 6962）。两者都能做包含与一致性证明，但不是同一构造，
故**不称对齐，只称同一层的策略机制已具备**。

规则（C1–C6，任一不过即拒收并留回执）：
  C1 树头签名可验（Ed25519；S>=L 拒）
  C2 尺寸单调：new_size < last_size → rollback 拒；new_size == last_size 且
     root 不同 → fork 拒；两者皆同 → duplicate 拒（重复不算新增）
  C3 一致性：new_size > last_size 时必须带 consistency_proof 且验证通过
  C4 拒绝留证：每次拒收写一条 {rule_id, last_size, new_size, last_root, new_root}
     进拒绝台账；台账只追加，不允许删改
  C5 接受留证：每次接受写一条 checkpoint 记录，含 size / root / sth_hash
  C6 确定性：同一序列重放两次，台账哈希一致

用法：python checkpoint_store.py --selftest
      python checkpoint_store.py --demo --out out/demo_checkpoints_20261126.json
"""
import hashlib, json, pathlib, sys

PROFILE = "zc/ckpt-v1"


def _canon(o):
    return json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


class Store:
    def __init__(self, pub_hex, accept_log=None, reject_log=None):
        self.pub = pub_hex
        self.accepted = list(accept_log or [])
        self.rejected = list(reject_log or [])
        self.last = self.accepted[-1] if self.accepted else None

    # ---- 内部：拒收并留回执 ----
    def _reject(self, rule, sth, extra=None):
        rec = {"rule_id": rule,
               "last_size": (self.last or {}).get("tree_size"),
               "last_root": (self.last or {}).get("root"),
               "new_size": sth.get("tree_size"),
               "new_root": sth.get("root"),
               "sth_hash": hashlib.sha256(_canon(sth).encode()).hexdigest()}
        if extra:
            rec.update(extra)
        self.rejected.append(rec)
        return {"accepted": False, "rule_id": rule, "receipt": rec}

    def offer(self, sth, consistency_proof=None):
        import merkle_log as ml

        ok, why = ml.sth_verify(sth, self.pub)
        if not ok:
            return self._reject("C1-STH-INVALID", sth, {"detail": why})

        size = sth.get("tree_size")
        if not isinstance(size, int) or size < 0:
            return self._reject("C2-SIZE-INVALID", sth)
        if self.last is None:
            self.accepted.append({"tree_size": size, "root": sth.get("root"),
                                  "sth_hash": hashlib.sha256(_canon(sth).encode()).hexdigest(),
                                  "ts": sth.get("ts"), "basis": "genesis"})
            self.last = self.accepted[-1]
            return {"accepted": True, "basis": "genesis"}

        last = self.last
        if size < last["tree_size"]:
            return self._reject("C2-ROLLBACK", sth)
        if size == last["tree_size"]:
            if sth.get("root") == last["root"]:
                return self._reject("C2-DUPLICATE", sth)
            return self._reject("C2-FORK", sth, {"alarm": "同尺寸不同根＝分叉，必须人工介入"})

        if not consistency_proof:
            return self._reject("C3-NO-PROOF", sth)
        if not ml.verify_consistency(last["tree_size"], size, consistency_proof,
                                     last["root"], sth.get("root")):
            return self._reject("C3-INCONSISTENT", sth)

        self.accepted.append({"tree_size": size, "root": sth.get("root"),
                              "sth_hash": hashlib.sha256(_canon(sth).encode()).hexdigest(),
                              "ts": sth.get("ts"), "basis": f"consistent-with-{last['tree_size']}"})
        self.last = self.accepted[-1]
        return {"accepted": True, "basis": self.last["basis"]}

    def audit(self):
        body = {"profile": PROFILE, "accepted": self.accepted, "rejected": self.rejected}
        return {"profile": PROFILE, "chain_len": len(self.accepted),
                "rejections": len(self.rejected),
                "audit_sha256": hashlib.sha256(_canon(body).encode()).hexdigest(),
                "ledger": body}


def _sth(size, root, ts, sk_hex="2a" * 32):
    import merkle_log as ml
    return ml.sth_sign({"tree_size": size, "root": root, "ts": ts}, sk_hex)


def _pub(sk_hex="2a" * 32):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex)).public_key().public_bytes_raw().hex()


def selftest():
    import merkle_log as ml
    pub = _pub()
    lg = ml.Log()
    for i in range(1, 13):
        lg.append({"n": i})
    r8, r10, r12 = lg.old_root_hex(8), lg.old_root_hex(10), lg.root_hex()

    cases, ok = [], 0

    def run(name, fn, want_accepted, want_rule=None):
        nonlocal ok
        res = fn()
        good = res["accepted"] == want_accepted and (want_rule is None or res.get("rule_id") == want_rule)
        print(("[PASS] " if good else "[FAIL] ") + f"{name} -> accepted={res['accepted']}"
              + (f" rule={res.get('rule_id')}" if res.get("rule_id") else ""))
        ok += good

    def fresh():
        return Store(pub)

    # 1 genesis
    def c1():
        s = fresh(); return s.offer(_sth(8, r8, "t1"))
    run("genesis 检查点 → 接受", c1, True)

    # 2 正常追加
    def c2():
        s = fresh(); s.offer(_sth(8, r8, "t1"))
        return s.offer(_sth(12, r12, "t2"), lg.consistency(8))
    run("8→12 带一致性证明 → 接受", c2, True)

    # 3 无证明
    def c3():
        s = fresh(); s.offer(_sth(8, r8, "t1"))
        return s.offer(_sth(12, r12, "t2"))
    run("8→12 无证明 → 拒（C3-NO-PROOF）", c3, False, "C3-NO-PROOF")

    # 4 证明验不过
    def c4():
        s = fresh(); s.offer(_sth(8, r8, "t1"))
        return s.offer(_sth(12, r12, "t2"), ["0" * 64])
    run("8→12 证明被篡改 → 拒（C3-INCONSISTENT）", c4, False, "C3-INCONSISTENT")

    # 5 回滚
    def c5():
        s = fresh(); s.offer(_sth(12, r12, "t1"))
        return s.offer(_sth(8, r8, "t0"))
    run("12→8 回滚 → 拒（C2-ROLLBACK）", c5, False, "C2-ROLLBACK")

    # 6 分叉
    def c6():
        s = fresh(); s.offer(_sth(8, r8, "t1"))
        return s.offer(_sth(8, r10, "t2"))
    run("同尺寸不同根 → 拒（C2-FORK）", c6, False, "C2-FORK")

    # 7 重复
    def c7():
        s = fresh(); s.offer(_sth(8, r8, "t1"))
        return s.offer(_sth(8, r8, "t1"))
    run("同尺寸同根 → 拒（C2-DUPLICATE）", c7, False, "C2-DUPLICATE")

    # 8 签名坏
    def c8():
        s = fresh()
        bad = _sth(8, r8, "t1"); bad["tree_size"] = 9
        return s.offer(bad)
    run("树头被改（签名失效）→ 拒（C1-STH-INVALID）", c8, False, "C1-STH-INVALID")

    # 9 S>=L
    def c9():
        s = fresh()
        bad = _sth(8, r8, "t1"); bad["signature"] = "00" * 32 + "ff" * 32
        return s.offer(bad)
    run("S>=L 签名 → 拒（C1-STH-INVALID）", c9, False, "C1-STH-INVALID")

    # 10 拒收留回执
    def c10():
        s = fresh()
        s.offer(_sth(8, r8, "t1"))
        s.offer(_sth(12, r12, "t2"), lg.consistency(8))
        s.offer(_sth(8, r8, "t0"))            # 回滚 → 拒收
        a = s.audit()
        return {"accepted": True, "receipt": {"rejections": a["rejections"], "len": a["chain_len"]}}
    r = c10()
    good = r["receipt"]["rejections"] == 1 and r["receipt"]["len"] == 2
    print(("[PASS] " if good else "[FAIL] ") + "拒收进台账、接受进链（1 拒 / 2 收）")
    ok += good

    # 11 确定性
    def replay():
        s = fresh(); s.offer(_sth(8, r8, "t1")); s.offer(_sth(12, r12, "t2"), lg.consistency(8))
        s.offer(_sth(8, r10, "t3"))
        return s.audit()["audit_sha256"]
    good = replay() == replay()
    print(("[PASS] " if good else "[FAIL] ") + "同序列重放 → 同台账哈希")
    ok += good

    total = 11
    print(f"selftest {ok}/{total}")
    return 0 if ok == total else 3


def demo(out_path=None):
    import merkle_log as ml
    from datetime import datetime, timezone, timedelta
    ts = lambda: datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%dT%H:%M:%S+08:00")
    pub = _pub()
    lg = ml.Log()
    for i in range(1, 13):
        lg.append({"gate": f"G{i}"})
    s = Store(pub)
    steps = [s.offer(_sth(8, lg.old_root_hex(8), ts())),
             s.offer(_sth(12, lg.root_hex(), ts()), lg.consistency(8)),
             s.offer(_sth(8, "9" * 64, ts()))]   # 故意一次回滚
    a = s.audit()
    rep = {"steps": [{"accepted": x["accepted"], "rule": x.get("rule_id")} for x in steps],
           "audit_sha256": a["audit_sha256"], "chain_len": a["chain_len"],
           "rejections": a["rejections"], "ledger": a["ledger"],
           "limits": "记录并拒绝改写；不证明该链之外不存在其他日志"}
    if out_path:
        pathlib.Path(out_path).write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
        print("written", out_path)
    print(json.dumps(rep["steps"], ensure_ascii=False), "audit", a["audit_sha256"][:16])
    return rep


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    if "--demo" in sys.argv:
        out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else None
        demo(out); sys.exit(0)
    print(__doc__)
