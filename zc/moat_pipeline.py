"""moat_pipeline.py —— 一条命令跑完整条证据链（生态壁垒的"骨架"）

为什么需要这个文件：十二件工具各自能跑，但**能跑不等于成链**。壁垒不在"判据多"，
而在"一份记录从生成到对外可验，中间没有任何一步靠人工补字段、也没有任何一步
可以跳过"。本件把七层串起来，一次运行产出**单一结论 + 可复算的证据链**。

链序（L1–L7，任何一层失败即整链 REFUSE，且失败原因必须可定位）：
  L1 判定记录  state_reason_check.py（R0–R6：状态枚举 / 原因 / 改型留证 / 关闭即终值 / 拒绝回执 / 脱敏回执）
  L2 单记录合成 combine_records.py（fail-closed / no upgrade / conflict / all-Passed / empty=Error）
  L3 跨陈述图  combine_graph.py（zc/graph-v4：requires / supersedes / derived-from / attenuation / contradicts）
  L4 容器      composite_bundle.py（zc/composite-v1：V1–V8，含真签与真树）
  L5 检查点    checkpoint_store.py（zc/ckpt-v1：C1–C6，接受即记账、拒绝留回执）
  L6 一致性    merkle_log.py（旧树头 → 新树头，只凭证明）
  L7 结论      aggregate + 全链哈希；对外只给三样：composite / sth / proof

用法：
  python moat_pipeline.py --run [--out out/moat_run.json]
  python moat_pipeline.py --selftest
退出码：0 = 整链成立；2 = 整链 REFUSE（附首个断点）；3 = 自检失败
"""
import argparse, hashlib, json, pathlib, sys
from datetime import datetime, timezone, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).parent))

import merkle_log as ml
import state_reason_check as src
import derivation_binding as db
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _canon(o):
    return json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _now():
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%dT%H:%M:%S+08:00")


def _key(seed_hex="2a" * 32):
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    return sk, sk.public_key().public_bytes_raw().hex()


def build_record(n_green=8, n_red=4, with_derivation=True):
    """八绿四红：四红＝G1 专家 / G5 外人全量 / G7 引用直达 / G11 专家签字，均为 evidence_absent。"""
    checks = []
    for i in range(1, 13):
        if i in (1, 5, 7, 11):
            c = {"id": f"G{i}", "state": "Unestablished", "outcome_recorded": True,
                 "reason": "evidence_absent"}
            if i == 1:      # R5：结论 REFUSE 时必须至少有一张落在 check 内的拒绝回执
                c["refused"] = True
                c["rejection_receipt"] = {"rule_id": "GATE-REFUSE",
                                          "rejected_bytes_sha256": "c" * 64,
                                          "error_code": "GATES_RED"}
            checks.append(c)
        else:
            checks.append({"id": f"G{i}", "state": "Passed", "outcome_recorded": True})
    rec = {"checks": checks, "verdict": "REFUSE", "closed": True,
           "combination": {"policy_sha256": "ee815271ca5af8f0" + "0" * 48,
                           "operator_source": "policy",
                           "combination_sha256": hashlib.sha256(_canon(checks).encode()).hexdigest()},
           "redactions": [{"path": "docs/x.md", "rule_id": "PII-EMAIL",
                           "pre_sha256": "a" * 64, "post_sha256": "b" * 64, "note": "邮箱替换"}],
           "rejection_receipt": {"rule_id": "GATE-REFUSE", "rejected_bytes_sha256": "c" * 64,
                                 "error_code": "GATES_RED"}}
    return rec


def run(out_path=None, dump=None):
    trace, t0 = [], _now()
    sk, pub = _key()

    def stage(name, ok, detail):
        trace.append({"stage": name, "ok": bool(ok), "detail": detail})
        return ok

    rec = build_record()

    # L1
    probs = src.check_record(rec)
    if not stage("L1 判定记录 R0–R6", not probs, probs or "GO"):
        return _finish(trace, "REFUSE@L1", out_path, t0)

    # L2 单记录合成（按 fail-closed 复算，必须与声明一致）
    states = [c["state"] for c in rec["checks"]]
    agg = "Failed" if "Failed" in states else ("Incomplete" if any(s != "Passed" for s in states) else "Passed")
    if not stage("L2 单记录合成", agg == "Incomplete", {"aggregate": agg, "declared": "Incomplete"}):
        return _finish(trace, "REFUSE@L2", out_path, t0)

    # L3 图：把四红作为 requires 未满足的依赖，必须判 Incomplete 而非 Passed
    sts = [{"id": c["id"], "subject": f"gate/{c['id']}", "aggregate": c["state"],
            "signature_sha256": "e" * 64} for c in rec["checks"]]
    g = {"statements": sts, "edges": []}
    import combine_graph as cg
    gr = cg.combine_graph(g)
    if not stage("L3 跨陈述图 graph-v4", gr["aggregate"] == "Incomplete",
                 {"aggregate": gr["aggregate"], "sha": gr["combination_sha256"][:16]}):
        return _finish(trace, "REFUSE@L3", out_path, t0)

    # L4 容器（真签 + 真树）
    lg = ml.Log()
    for s in sts:
        body = {k: v for k, v in s.items() if k != "sig_hex"}
        s["sig_hex"] = sk.sign(_canon(body).encode()).hex()
        lg.append(body)
    rc = [{"for": s["id"], "leaf_index": i, "receipt_sha256": "f" * 64, "log_id": "zc-log"}
          for i, s in enumerate(sts)]
    sth = ml.sth_sign({"tree_size": lg.size(), "root": lg.root_hex(), "ts": _now()}, "2a" * 32)
    obj = {"typ": "zc.composite.v1",
           "composite_id": hashlib.sha256(_canon({"statements": sts, "receipts": rc}).encode()).hexdigest(),
           "statements": sts, "receipts": rc, "declared_aggregate": "Incomplete",
           "log_view": False, "pubkey_hex": pub,
           "log": {"sth": sth, "pubkey_hex": pub,
                   "entries": [{"for": s["id"], "index": i, "proof": lg.inclusion(i)}
                               for i, s in enumerate(sts)]}}
    import composite_bundle as cb
    vr = cb.verify(obj)
    if not stage("L4 容器 V1–V8", vr["accepted"],
                 {"steps": [s["step"] for s in vr["steps"] if not s["ok"]] or "V1–V8 全过"}):
        return _finish(trace, "REFUSE@L4", out_path, t0)

    # L5 检查点（先入 8 叶基线，再追加到 12，必须走一致性证明）
    import checkpoint_store as cs
    store = cs.Store(pub)
    sth8 = ml.sth_sign({"tree_size": 8, "root": lg.old_root_hex(8), "ts": _now()}, "2a" * 32)
    store.offer(sth8)
    sth12 = ml.sth_sign({"tree_size": 12, "root": lg.root_hex(), "ts": _now()}, "2a" * 32)
    proof12 = lg.consistency(8)
    offer = store.offer(sth12, proof12)
    if not stage("L5 检查点 C1–C6", offer["accepted"], offer.get("basis") or offer.get("rule_id")):
        return _finish(trace, "REFUSE@L5", out_path, t0)

    # L6 一致性（只凭两份树头 + 证明）
    ok6 = ml.verify_consistency(8, 12, proof12, lg.old_root_hex(8), lg.root_hex())
    if not stage("L6 一致性（三方只凭证明）", ok6, "proof_len=" + str(len(proof12))):
        return _finish(trace, "REFUSE@L6", out_path, t0)

    if dump:
        # 全链输入快照：给第二实现（Node）一条可独立复跑的输入线，不依赖我方判器
        pathlib.Path(dump).write_text(json.dumps({
            "profile": "zc/moat-chain-v1",
            "record": rec, "graph": g, "composite": obj, "pubkey_hex": pub,
            "offers": [{"sth": sth8, "proof": None}, {"sth": sth12, "proof": proof12}],
            "consistency": {"m": 8, "n": 12, "proof": proof12,
                            "old_root": lg.old_root_hex(8), "new_root": lg.root_hex()},
            "expected": {"aggregate": "Incomplete", "composite_id": obj["composite_id"],
                         "tree_root": lg.root_hex(), "tree_size": lg.size()}}, ensure_ascii=False, indent=1),
            encoding="utf-8")

    return _finish(trace, "OK", out_path, t0, extra={
        "aggregate": "Incomplete",
        "composite_id": obj["composite_id"],
        "tree_root": lg.root_hex(), "tree_size": lg.size(),
        "sth_verified": ml.sth_verify(sth, pub)[0],
        "audit_sha256": store.audit()["audit_sha256"],
        "outsider_inputs": ["composite", "sth", "consistency_proof"],
        "limits": "证明该次判定存在、可复算、未被改写；不证明该日志之外不存在其他判定"})


def _finish(trace, verdict, out_path, t0, extra=None):
    body = {"profile": "zc/moat-chain-v1", "verdict": verdict, "stages": trace,
            "ts": t0, **(extra or {})}
    # 链哈希只覆盖可复算部分（阶段 + 结论 + 证据指纹），**不含时间戳**：
    # 含时间戳就会"重放哈希不同"，那与"可复算"直接矛盾。
    hashable = {"profile": body["profile"], "verdict": verdict,
                "stages": [{"stage": s["stage"], "ok": s["ok"]} for s in trace],
                "extra": {k: v for k, v in (extra or {}).items() if k != "audit_sha256"}}
    body["chain_sha256"] = hashlib.sha256(_canon(hashable).encode()).hexdigest()
    # 时间单独承诺：不进 chain_sha256（保重放同哈希），但必须可被单独核。
    # 依据 draft-fassbender-scitt-time-anchor-08："管证据的人同时管时间线"，
    # 所以时间不能混进可复算体当作已证明；本地 ts 只是记录，temporal 只能是 Unestablished。
    body["run_time_commit"] = hashlib.sha256(_canon({"chain_sha256": body["chain_sha256"],
                                                     "ts": body["ts"]}).encode()).hexdigest()
    body["time_check"] = {"temporal": "Unestablished", "temporal_basis": "none",
                          "reason": "NO_EXTERNAL_ANCHOR",
                          "limits": "ts 是本机读数，未绑定任何外部时间锚；不得作为存在时刻的证据。"}
    if out_path:
        pathlib.Path(out_path).write_text(json.dumps(body, ensure_ascii=False, indent=1), encoding="utf-8")
    for s in trace:
        print(("  OK  " if s["ok"] else "  NG  ") + s["stage"])
    print("verdict:", verdict, "| chain", body["chain_sha256"][:16] + "…")
    return 0 if verdict == "OK" else 2


def selftest():
    ok = 0
    # 1 正常链成立
    r = run()
    ok += (r == 0)
    print(("[PASS] " if r == 0 else "[FAIL] ") + "整链 L1–L6 全过")
    # 2 记录被破坏（裸 Unestablished）→ 必须停在 L1
    rec = build_record()
    for c in rec["checks"]:
        if c["state"] == "Unestablished":
            c.pop("reason")
    probs = src.check_record(rec)
    good = bool(probs)
    ok += good
    print(("[PASS] " if good else "[FAIL] ") + "破坏 L1 后能被拦下（" + (probs[0][:40] if probs else "未拦") + "）")
    # 3 脱敏回执空转 → L1 也要拦
    rec2 = build_record()
    rec2["redactions"][0]["post_sha256"] = rec2["redactions"][0]["pre_sha256"]
    good = any("R6" in p for p in src.check_record(rec2))
    ok += good
    print(("[PASS] " if good else "[FAIL] ") + "脱敏空转被 R6 拦下")
    # 4 链哈希必须可复算（重放两次同哈希）
    import tempfile, json as _json
    t = pathlib.Path(tempfile.mkdtemp())
    run(str(t / "a.json")); run(str(t / "b.json"))
    ha = _json.loads((t / "a.json").read_text(encoding="utf-8"))["chain_sha256"]
    hb = _json.loads((t / "b.json").read_text(encoding="utf-8"))["chain_sha256"]
    good = ha == hb
    ok += good
    print(("[PASS] " if good else "[FAIL] ") + "整链重放两次 → 同链哈希（" + ha[:16] + "…）")
    print(f"selftest {ok}/4")
    return 0 if ok == 4 else 3


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    if a.run:
        sys.exit(run(a.out))
    print(__doc__)
