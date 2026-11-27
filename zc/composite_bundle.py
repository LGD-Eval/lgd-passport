"""composite_bundle.py —— 复合对象（容器层）+ 固定验证顺序（profile zc/composite-v1）

来历：第六遍判读 `draft-jones-scitt-dual-receipt-02` 已定义 Composite：一个 JSON 对象
同时装 statement 与 Receipt，`composite_id` 为 64-hex，验证按固定顺序
（签名 → 收据 → 绑定 → 逐规则一致性）。它并写明界限：「With the Composite alone,
the verifier can confirm that the evaluation exists. It cannot confirm that no other
evaluation exists.」我方此前无容器层、无固定顺序、无此界限声明，本件补这三样。

对象形态（封闭成员集，多一个少一个都必须拒）：
{
  "typ": "zc.composite.v1",
  "composite_id": "<64 hex>",        # = sha256(canonical({"statements":…,"receipts":…}))
  "statements": [{"id":"s1","subject":"…","aggregate":"Passed","checks":[…]}],
  "receipts":   [{"for":"s1","leaf_index":0,"receipt_sha256":"<64 hex>","log_id":"…"}],
  "declared_aggregate": "Passed",     # 声明者给的整体结论
  "log_view": false                   # 是否有完整日志视图（缺省 false）
}

验证顺序（V1–V6，写死；报告必须逐项出现，跳过即拒）：
  V1 结构：typ 正确、成员集封闭、无缺无余
  V2 身份：composite_id 必须可复算一致（复算＝对 statements+receipts 做规范 JSON 哈希）
  V3 签名：每条 statement 必带 signature_sha256（64 hex），缺失即拒
  V4 收据：每条 statement 必有 receipt，且 leaf_index 严格递增（不得并列、不得回退）
  V5 绑定：receipt.for 必须等于对应 statement.id，且 receipt_sha256 合法
  V6 一致性：以 fail-closed 由逐条 state 复算整体，必须与 declared_aggregate 相同；
              若 log_view 为 false 而声明中声称"完整/无其他判定"，拒

用法：python composite_bundle.py --verify obj.json [--out report.json] / --selftest
退出码：0 = 接受；2 = 拒；3 = 自检失败
"""
import argparse, hashlib, json, pathlib, re, sys

PROFILE = "zc/composite-v1"
REQUIRED = {"typ", "composite_id", "statements", "receipts", "declared_aggregate", "log_view"}
OPTIONAL = {"claims_complete", "pubkey_hex", "log"}   # 只允许这三个可选成员；其余多一个都拒
MEMBERS = REQUIRED | OPTIONAL
HEX64 = re.compile(r"^[0-9a-f]{64}$")
STATE_ORDER = ["Passed", "Failed", "Unestablished", "NotEvaluated", "Unsupported"]


def _canon(o):
    return json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def composite_id_of(st, rc):
    return hashlib.sha256(_canon({"statements": st, "receipts": rc}).encode()).hexdigest()


def fold(states):
    """fail-closed：任一 Failed → Failed；有未通过项 → Incomplete；全过 → Passed。"""
    if not states:
        return "Error"
    if "Failed" in states:
        return "Failed"
    if any(s != "Passed" for s in states):
        return "Incomplete"
    return "Passed"


def verify(obj):
    steps, reasons = [], []

    def step(name, ok, detail=None):
        steps.append({"step": name, "ok": ok, "detail": detail})
        if not ok:
            reasons.append(f"{name}: {detail}")

    # V1 结构
    typ = obj.get("typ")
    extra = sorted(set(obj) - MEMBERS)
    lacking = sorted(REQUIRED - set(obj))
    step("V1 结构", typ == "zc.composite.v1" and not extra and not lacking,
         {"typ": typ, "extra": extra, "missing": lacking})

    st = obj.get("statements") if isinstance(obj.get("statements"), list) else []
    rc = obj.get("receipts") if isinstance(obj.get("receipts"), list) else []

    # V2 身份
    cid = obj.get("composite_id")
    actual = composite_id_of(st, rc)
    step("V2 身份", isinstance(cid, str) and HEX64.match(cid or "") and cid == actual,
         {"declared": (cid or "")[:16], "recomputed": actual[:16]})

    # V3 签名
    sig_bad = [s.get("id") for s in st if not (isinstance(s.get("signature_sha256"), str)
                                              and HEX64.match(s.get("signature_sha256")))
               or not s.get("signature_sha256")]
    step("V3 签名", not sig_bad, {"unsigned": sig_bad})

    # V4 收据与序
    by_for = {}
    for r in rc:
        by_for.setdefault(r.get("for"), []).append(r)
    no_rc = [s.get("id") for s in st if s.get("id") not in by_for]
    idxs = [r.get("leaf_index") for r in rc if isinstance(r.get("leaf_index"), int)]
    nonmono = False
    if idxs:
        nonmono = any(b <= a for a, b in zip(idxs, idxs[1:]))
    step("V4 收据", not no_rc and bool(rc) and not nonmono,
         {"no_receipt_for": no_rc, "leaf_indexes": idxs, "non_monotonic": nonmono})

    # V5 绑定
    bind_bad = []
    for r in rc:
        if r.get("for") not in {s.get("id") for s in st}:
            bind_bad.append(f"{r.get('for')}->not_a_statement")
        if not (isinstance(r.get("receipt_sha256"), str) and HEX64.match(r["receipt_sha256"])):
            bind_bad.append(f"{r.get('for')}->bad_receipt_sha256")
        if not r.get("log_id"):
            bind_bad.append(f"{r.get('for')}->no_log_id")
    step("V5 绑定", not bind_bad, {"problems": bind_bad})

    # V6 一致性 + 界限
    states = [s.get("aggregate") for s in st]
    computed = fold([x for x in states if x])
    declared = obj.get("declared_aggregate")
    claim_full = (obj.get("log_view") is False) and (obj.get("claims_complete") is True)
    step("V6 一致性", computed == declared and not claim_full,
         {"computed": computed, "declared": declared, "compensation": "log_view=false 不得声称完整" if claim_full else None})

    # V7 真签（可选启用：object 带 pubkey_hex 且 statement 带 sig_hex 时必须全验，不许半途而废）
    has_sig = any(s.get("sig_hex") for s in st)
    pub = obj.get("pubkey_hex")
    if has_sig or pub:
        bad = []
        for s in st:
            body = {k: v for k, v in s.items() if k != "sig_hex"}
            if not s.get("sig_hex"):
                bad.append(f"{s.get('id')}->无签名")
                continue
            if not (isinstance(s.get("sig_hex"), str) and len(s["sig_hex"]) == 128):
                bad.append(f"{s.get('id')}->签名非128hex")
                continue
            try:
                import merkle_log as ml
                ok_s, why = ml._s_ok(s["sig_hex"])
                if not ok_s:
                    bad.append(f"{s.get('id')}->{why}")
                    continue
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub or "")).verify(
                    bytes.fromhex(s["sig_hex"]), _canon(body).encode())
            except Exception as ex:
                bad.append(f"{s.get('id')}->{type(ex).__name__}")
        step("V7 真签", bool(pub) and not bad, {"problems": bad})
    else:
        steps.append({"step": "V7 真签", "ok": True, "detail": {"skipped": "未提供 pubkey_hex / sig_hex"}})

    # V8 日志（可选启用：object 带 log 时必须树头可验 + 每条收据包含证明可验）
    log = obj.get("log")
    if log:
        import merkle_log as ml
        st_ok, why = ml.sth_verify(log.get("sth") or {}, log.get("pubkey_hex") or "")
        inc_bad = []
        for e in log.get("entries") or []:
            sid = e.get("for")
            target = next((s for s in st if s.get("id") == sid), None)
            if not target:
                inc_bad.append(f"{sid}->无此 statement")
                continue
            leaf = _canon({k: v for k, v in target.items() if k != "sig_hex"}).encode()
            if not ml.verify_inclusion(leaf, e.get("index"), (log.get("sth") or {}).get("tree_size"),
                                       e.get("proof") or [], (log.get("sth") or {}).get("root")):
                inc_bad.append(f"{sid}->包含证明不成立")
        step("V8 日志", st_ok and not inc_bad, {"sth": why, "problems": inc_bad,
                                                "tree_size": (log.get("sth") or {}).get("tree_size")})
    else:
        steps.append({"step": "V8 日志", "ok": True, "detail": {"skipped": "无 log 段，log_view 必为 false"}})

    accepted = all(s["ok"] for s in steps)
    limits = ("本复合对象能证明该次评估存在、签名与收据自洽、整体结论与逐条一致；"
              "不能证明不存在其他未提交的评估。" if obj.get("log_view") is not True else
              "附日志视图：可核对是否存在其他评估条目，但视图本身须由可信第三方提供才具证明力。")
    return {"profile": PROFILE, "accepted": accepted, "steps": steps, "reasons": reasons,
            "computed_aggregate": computed, "declared_aggregate": declared,
            "limits": limits, "composite_id": actual,
            "report_sha256": hashlib.sha256(_canon({"steps": steps, "acc": accepted,
                                                    "agg": computed, "cid": actual}).encode()).hexdigest()}


def _obj(states, cid_ok=True, monotonic=True, comp=None):
    st, rc = [], []
    for i, (sid, ag) in enumerate(states.items()):
        st.append({"id": sid, "subject": f"sub/{sid}", "aggregate": ag,
                   "signature_sha256": "e" * 64})
        rc.append({"for": sid, "leaf_index": i if monotonic else 0,
                   "receipt_sha256": "f" * 64, "log_id": "log-1"})
    o = {"typ": "zc/composite-v1" if False else "zc.composite.v1",
         "composite_id": composite_id_of(st, rc) if cid_ok else "0" * 64,
         "statements": st, "receipts": rc,
         "declared_aggregate": comp if comp is not None else fold(list(states.values())),
         "log_view": False}
    return o


def selftest():
    cases = []
    good = {"s1": "Passed", "s2": "Passed"}
    cases.append(("三件齐全、结论一致 → 接受", _obj(good), True))
    bad_cid = _obj(good); bad_cid["composite_id"] = "a" * 64
    cases.append(("composite_id 复算不符 → 拒", bad_cid, False))
    cases.append(("多余成员 → 拒", {**_obj(good), "extraNote": "x"}, False))
    miss = _obj(good); miss.pop("log_view")
    cases.append(("缺必需成员 log_view → 拒", miss, False))
    unsigned = _obj(good)
    unsigned["statements"][0].pop("signature_sha256")
    cases.append(("statement 无签名 → 拒", unsigned, False))
    cases.append(("leaf_index 并列（非严格递增）→ 拒", _obj(good, monotonic=False), False))
    noc = _obj(good); noc["receipts"] = noc["receipts"][:1]
    noc["composite_id"] = composite_id_of(noc["statements"], noc["receipts"])
    cases.append(("有 statement 无收据 → 拒", noc, False))
    cases.append(("声明结论与逐条复算不符 → 拒", _obj({"s1": "Passed", "s2": "Failed"}, comp="Passed"), False))
    overclaim = _obj(good); overclaim["claims_complete"] = True
    cases.append(("log_view=false 却声称完整 → 拒", overclaim, False))
    honest = _obj(good); honest["claims_complete"] = False
    cases.append(("附带 claims_complete=false（合法可选成员）→ 接受", honest, True))

    # V7/V8 真密码学三例
    def _real(tamper_sig=False, tamper_proof=False):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        import merkle_log as ml
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("2a" * 32))
        pub = sk.public_key().public_bytes_raw().hex()
        st, rc = [], []
        for i, (sid, ag) in enumerate({"s1": "Passed", "s2": "Passed"}.items()):
            s = {"id": sid, "subject": f"sub/{sid}", "aggregate": ag, "signature_sha256": "e" * 64}
            body = {k: v for k, v in s.items() if k != "sig_hex"}
            s["sig_hex"] = sk.sign(_canon(body).encode()).hex()
            if tamper_sig and i == 0:
                s["sig_hex"] = "2a" * 32 + "ff" * 32
            st.append(s)
            rc.append({"for": sid, "leaf_index": i, "receipt_sha256": "f" * 64, "log_id": "zc-log"})
        lg = ml.Log()
        for s in st:
            lg.append({k: v for k, v in s.items() if k != "sig_hex"})
        sth = ml.sth_sign({"tree_size": lg.size(), "root": lg.root_hex()}, "2a" * 32)
        entries = []
        for i, s in enumerate(st):
            p = lg.inclusion(i)
            if tamper_proof and i == 1:
                p = ["0" * 64] + p[1:]
            entries.append({"for": s["id"], "index": i, "proof": p})
        return {"typ": "zc.composite.v1",
                "composite_id": composite_id_of(st, rc),
                "statements": st, "receipts": rc,
                "declared_aggregate": "Passed", "log_view": False,
                "pubkey_hex": pub,
                "log": {"sth": sth, "pubkey_hex": pub, "entries": entries}}

    cases.append(("真 Ed25519 签名 + 真 Merkle 包含证明 → 接受", _real(), True))
    cases.append(("真签但签名被改 → 拒", _real(tamper_sig=True), False))
    cases.append(("证明路径被改 → 拒", _real(tamper_proof=True), False))

    passed = 0
    for name, o, want in cases:
        r = verify(o)
        ok = r["accepted"] == want
        print(("[PASS] " if ok else "[FAIL] ") + f"{name} -> {r['accepted']}（应 {want}）"
              + ("" if ok else "  " + "; ".join(r["reasons"])))
        passed += ok

    a, b = verify(_obj(good)), verify(_obj(good))
    det = a["report_sha256"] == b["report_sha256"]
    print(("[PASS] " if det else "[FAIL] ") + "同对象两次验证 → 同报告哈希")
    passed += det

    ordered = all(s["step"].startswith(f"V{i}") for i, s in enumerate(a["steps"], 1))
    print(("[PASS] " if ordered else "[FAIL] ") + "报告含 V1–V8 步骤且顺序正确")
    passed += ordered

    total = len(cases) + 2
    print(f"selftest {passed}/{total}")
    return 0 if passed == total else 3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify"); ap.add_argument("--out"); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.verify:
        ap.print_help(); return 1
    obj = json.loads(pathlib.Path(a.verify).read_text(encoding="utf-8"))
    r = verify(obj)
    print(json.dumps({k: r[k] for k in ("accepted", "computed_aggregate", "declared_aggregate",
                                       "composite_id", "limits")}, ensure_ascii=False, indent=1))
    for s in r["steps"]:
        print(("  OK  " if s["ok"] else "  NG  ") + s["step"])
    if a.out:
        pathlib.Path(a.out).write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
        print("written", a.out)
    return 0 if r["accepted"] else 2


if __name__ == "__main__":
    sys.exit(main())
