"""_build_conformance.py —— 生成 conformance 用例集（数据文件，供外人复算）

产物：conformance/cases_*.json（纯数据，不含实现代码）
每条用例：{id, family, input, expect}
  family = state | graph | composite | checkpoint
  expect = {"contains": [...]}（state，要求命中的判据编号）或 {"aggregate": "…"} 或 {"accepted": bool, "rule_id"/"failing_step"}

生成时把需要的哈希/签名预先算好写进去，使**外人无需我方代码即可核对期望值**。
本件只生成、不发布；对外粒度待定（全公开 / 仅输入输出）。
"""
import hashlib, json, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import merkle_log as ml
import derivation_binding as db
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

OUT = pathlib.Path(__file__).parent / "conformance"
OUT.mkdir(exist_ok=True)
SK = b"\x2a" * 32


def canon(o):
    return json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sign(b):
    return Ed25519PrivateKey.from_private_bytes(SK).sign(canon(b).encode()).hex()


PUB = Ed25519PrivateKey.from_private_bytes(SK).public_key().public_bytes_raw().hex()


def stmt(i, agg):
    s = {"id": i, "subject": f"gate/{i}", "aggregate": agg, "signature_sha256": "e" * 64}
    s["sig_hex"] = sign({k: v for k, v in s.items() if k != "sig_hex"})
    return s


def mk_composite(sts, rc, declared, extra=None):
    o = {"typ": "zc.composite.v1",
         "composite_id": hashlib.sha256(canon({"statements": sts, "receipts": rc}).encode()).hexdigest(),
         "statements": sts, "receipts": rc, "declared_aggregate": declared, "log_view": False,
         "pubkey_hex": PUB}
    if extra:
        o.update(extra)
    return o


def build():
    # ---------- state（R0–R6）----------
    good_checks = [{"id": "c1", "state": "Passed", "outcome_recorded": True},
                   {"id": "c2", "state": "Unestablished", "reason": "evidence_absent",
                    "outcome_recorded": True}]
    comb = {"policy_sha256": "a" * 64, "combination_sha256": "b" * 64, "operator_source": "policy"}
    state_cases = [
        {"id": "state-ok", "family": "state",
         "input": {"checks": good_checks, "combination": comb}, "expect": {"contains": []}},
        {"id": "state-bare-unestablished", "family": "state",
         "input": {"checks": [{**good_checks[0]},
                              {"id": "c2", "state": "Unestablished"}], "combination": comb},
         "expect": {"contains": ["R1"]}},
        {"id": "state-operator-by-requester", "family": "state",
         "input": {"checks": good_checks,
                   "combination": {**comb, "operator_source": "requester"}},
         "expect": {"contains": ["R2"]}},
        {"id": "state-closed-with-open", "family": "state",
         "input": {"checks": [{"id": "c1", "state": "Passed"}], "closed": True, "combination": comb},
         "expect": {"contains": ["R4"]}},
        {"id": "state-redaction-spin", "family": "state",
         "input": {"checks": good_checks, "combination": comb,
                   "redactions": [{"path": "x", "rule_id": "PII-EMAIL",
                                   "pre_sha256": "a" * 64, "post_sha256": "a" * 64}]},
         "expect": {"contains": ["R6"]}},
        # R0 / R3 / R5 此前零用例（实现有、验收集没有）
        {"id": "state-no-checks", "family": "state",
         "input": {"combination": comb}, "covers": ["R0"],
         "expect": {"contains": ["R0"]}},
        {"id": "state-retype-no-evidence", "family": "state",
         "input": {"checks": [{"id": "c1", "state": "Passed", "outcome_recorded": True,
                               "retyped_from": "attested/1", "retyped_to": "typed/1"}],
                   "combination": comb}, "covers": ["R3"],
         "expect": {"contains": ["R3"]}},
        {"id": "state-refuse-no-receipt", "family": "state",
         "input": {"checks": [{"id": "c1", "state": "Failed", "outcome_recorded": True,
                               "refused": True}], "combination": comb}, "covers": ["R5"],
         "expect": {"contains": ["R5"]}},
    ]

    # ---------- graph（zc/graph-v4）----------
    P = lambda i: {"id": i, "subject": f"s/{i}", "aggregate": "Passed"}
    F = lambda i: {"id": i, "subject": f"s/{i}", "aggregate": "Failed"}
    U = lambda i: {"id": i, "subject": f"s/{i}", "aggregate": "Unestablished"}
    DV = {"domain": "graph/demo", "encoding": "utf8-canonical-json",
          "derived_subject": "statement:s1",
          "derived_sha256": db.expect("utf8-canonical-json", "graph/demo", "statement:s1"),
          "source_subject": "statement:s2",
          "source_sha256": db.expect("utf8-canonical-json", "graph/demo", "statement:s2")}
    A9 = lambda i, ag="Passed": {**{"id": i, "subject": f"auth/{i}", "aggregate": ag},
                                 "authority_sha256": "d" * 64, "comparator_profile": "cmp/1"}
    graph_cases = [
        {"id": "graph-pass", "family": "graph",
         "input": {"statements": [P("s1"), P("s2")], "edges": []}, "expect": {"aggregate": "Passed"}},
        {"id": "graph-silent-supersede", "family": "graph",
         "input": {"statements": [P("s1"), F("s2")],
                   "edges": [{"from": "s1", "to": "s2", "type": "supersedes"}]},
         "expect": {"aggregate": "Incomplete"}},
        {"id": "graph-derived-undeclared", "family": "graph",
         "input": {"statements": [P("s1"), P("s2")],
                   "edges": [{"from": "s1", "to": "s2", "type": "derived-from"}]},
         "expect": {"aggregate": "Incomplete"}},
        {"id": "graph-derived-ok", "family": "graph",
         "input": {"statements": [P("s1"), P("s2")],
                   "edges": [{"from": "s1", "to": "s2", "type": "derived-from", "derivation": DV}]},
         "expect": {"aggregate": "Passed"}},
        {"id": "graph-attenuation-no-comparator", "family": "graph",
         "input": {"statements": [A9("c1"), A9("p1")],
                   "edges": [{"from": "c1", "to": "p1", "type": "attenuation"}]},
         "expect": {"aggregate": "Incomplete"}},
        {"id": "graph-unknown-edge", "family": "graph",
         "input": {"statements": [P("s1")],
                   "edges": [{"from": "s1", "to": "s9", "type": "sameAs"}]},
         "expect": {"aggregate": "Incomplete"}},
        # 与 spec 对齐补测（references 不判红 / 缺源 / 口径不一致）
        {"id": "graph-references-missing-is-pass", "family": "graph",
         "input": {"statements": [P("s1")],
                   "edges": [{"from": "s1", "to": "s9", "type": "references"}]},
         "expect": {"aggregate": "Passed"}},
        {"id": "graph-derived-no-source", "family": "graph",
         "input": {"statements": [P("s1"), P("s2")],
                   "edges": [{"from": "s1", "to": "s2", "type": "derived-from",
                              "derivation": {"domain": "graph/demo", "encoding": "utf8-canonical-json",
                                             "derived_subject": "statement:s1",
                                             "derived_sha256": db.expect("utf8-canonical-json",
                                                                         "graph/demo", "statement:s1")}}]},
         "expect": {"aggregate": "Incomplete"}},
        {"id": "graph-attenuation-comparator-mismatch", "family": "graph",
         "input": {"statements": [{**A9("c1"), "comparator_profile": "cmp-wide/1"}, A9("p1")],
                   "edges": [{"from": "c1", "to": "p1", "type": "attenuation",
                              "comparator_profile": "cmp/1"}]},
         "expect": {"aggregate": "Incomplete"}},
        # spec §edges 补测：requires 未满足 / contradicts 双 Passed / attenuation 无 lineage
        {"id": "graph-requires-unmet", "family": "graph",
         "input": {"statements": [P("s1"), F("s2")],
                   "edges": [{"from": "s1", "to": "s2", "type": "requires"}]},
         "expect": {"aggregate": "Incomplete"}},
        {"id": "graph-contradicts-conflicted", "family": "graph",
         "input": {"statements": [P("s1"), P("s2")],
                   "edges": [{"from": "s1", "to": "s2", "type": "contradicts"}]},
         "expect": {"aggregate": "Conflicted"}},
        {"id": "graph-attenuation-no-lineage", "family": "graph",
         "input": {"statements": [{"id": "c1", "subject": "auth/c1", "aggregate": "Passed",
                                   "comparator_profile": "cmp/1"},
                                  {"id": "p1", "subject": "auth/p1", "aggregate": "Passed",
                                   "comparator_profile": "cmp/1"}],
                   "edges": [{"from": "c1", "to": "p1", "type": "attenuation",
                              "comparator_profile": "cmp/1"}]},
         "expect": {"aggregate": "Incomplete"}},
    ]

    # ---------- composite（zc/composite-v1）----------
    sts = [stmt("s1", "Passed"), stmt("s2", "Passed")]
    rc = [{"for": "s1", "leaf_index": 0, "receipt_sha256": "f" * 64, "log_id": "l"},
          {"for": "s2", "leaf_index": 1, "receipt_sha256": "f" * 64, "log_id": "l"}]
    base = mk_composite(sts, rc, "Passed")
    bad_id = {**base, "composite_id": "a" * 64}
    extra_member = {**base, "note": "x"}
    no_logview = {k: v for k, v in base.items() if k != "log_view"}
    declared_bad = mk_composite([stmt("s1", "Passed"), stmt("s2", "Failed")], rc, "Passed")
    composite_cases = [
        {"id": "composite-ok", "family": "composite", "input": base,
         "expect": {"accepted": True}},
        {"id": "composite-id-mismatch", "family": "composite", "input": bad_id,
         "expect": {"accepted": False, "failing_step": "V2 身份"}},
        {"id": "composite-extra-member", "family": "composite", "input": extra_member,
         "expect": {"accepted": False, "failing_step": "V1 结构"}},
        {"id": "composite-missing-member", "family": "composite", "input": no_logview,
         "expect": {"accepted": False, "failing_step": "V1 结构"}},
        {"id": "composite-declared-mismatch", "family": "composite", "input": declared_bad,
         "expect": {"accepted": False, "failing_step": "V6 一致性"}},
        # 与 spec 对齐补测（leaf_index 非严格递增 / 越界声称完整）
        {"id": "composite-non-monotonic", "family": "composite", "input": None,
         "expect": {"accepted": False, "failing_step": "V4 收据"}},
        {"id": "composite-overclaim-complete", "family": "composite", "input": None,
         "expect": {"accepted": False, "failing_step": "V6 一致性"}},
    ]

    # 两条需要后填 input 的 composite 用例
    rc_dup = [{"for": "s1", "leaf_index": 0, "receipt_sha256": "f" * 64, "log_id": "l"},
              {"for": "s2", "leaf_index": 0, "receipt_sha256": "f" * 64, "log_id": "l"}]
    nm = mk_composite(sts, rc_dup, "Passed")
    over = {**base, "claims_complete": True}
    for c in composite_cases:
        if c["id"] == "composite-non-monotonic":
            c["input"] = nm
        if c["id"] == "composite-overclaim-complete":
            c["input"] = over

    # 补齐 V3 / V4 / V5 / V7 / V8：此前这五条判据只在判器自检里，验收集里零用例
    def obj_of(sts_, rc_, declared="Passed", extra=None, with_pub=True):
        o = {"typ": "zc.composite.v1",
             "composite_id": hashlib.sha256(canon({"statements": sts_, "receipts": rc_}).encode()).hexdigest(),
             "statements": sts_, "receipts": rc_, "declared_aggregate": declared, "log_view": False}
        if with_pub:
            o["pubkey_hex"] = PUB
        if extra:
            o.update(extra)
        return o

    # V3：一条 statement 缺 signature_sha256（同时撤掉 pubkey/sig_hex，避免 V7 连带失败）
    s1u, s2u = stmt("s1", "Passed"), stmt("s2", "Passed")
    s2u.pop("signature_sha256"); s2u.pop("sig_hex"); s1u.pop("sig_hex")
    v3 = obj_of([s1u, s2u], rc, with_pub=False)
    # V4：两条 statement 只给一条 receipt
    v4 = obj_of(sts, [rc[0]])
    # V5-a：receipt.for 指向不存在的 statement
    v5a = obj_of(sts, [rc[0], {**rc[1], "for": "s9"}])
    # V5-b：receipt 缺 log_id
    v5b = obj_of(sts, [rc[0], {k: v for k, v in rc[1].items() if k != "log_id"}])
    # V7-a：sig_hex 被改（签名验不过），signature_sha256 仍是合法 64-hex
    bads = [stmt("s1", "Passed"), {**stmt("s2", "Passed"), "sig_hex": "0" * 128}]
    v7a = obj_of(bads, rc)
    # V7-b：全无 pubkey_hex 且无 sig_hex → MUST 显式 skipped，不得记为通过
    s1s, s2s = stmt("s1", "Passed"), stmt("s2", "Passed")
    s1s.pop("sig_hex"); s2s.pop("sig_hex")
    # V7-c：半开——给了 pubkey 且一条有签名、另一条没签名 → MUST 拒，不得记 skipped
    s1h, s2h = stmt("s1", "Passed"), stmt("s2", "Passed")
    s2h.pop("sig_hex")
    v7h = obj_of([s1h, s2h], rc)
    v7b = obj_of([s1s, s2s], rc, with_pub=False)
    # V8：真日志视图（两条 statement 建树、收据带真包含证明）
    lgv = ml.Log()
    for s in sts:
        lgv.append(canon({k: v for k, v in s.items() if k != "sig_hex"}).encode())
    sthv = ml.sth_sign({"tree_size": 2, "root": lgv.root_hex(),
                        "ts": "2026-11-27T00:30:00+08:00"}, (b"\x2a" * 32).hex())
    log_ok = {"sth": sthv, "pubkey_hex": PUB,
              "entries": [{"for": "s1", "index": 0, "proof": lgv.inclusion(0)},
                          {"for": "s2", "index": 1, "proof": lgv.inclusion(1)}]}
    v8ok = obj_of(sts, rc, extra={"log": log_ok})
    log_bad = {"sth": sthv, "pubkey_hex": PUB,
               "entries": [{"for": "s1", "index": 0, "proof": lgv.inclusion(0)},
                           {"for": "s2", "index": 1, "proof": []}]}
    v8bad = obj_of(sts, rc, extra={"log": log_bad})

    for c in composite_cases:
        pass
    composite_cases += [
        {"id": "composite-unsigned", "family": "composite", "input": v3,
         "expect": {"accepted": False, "failing_step": "V3 签名"}},
        {"id": "composite-no-receipt", "family": "composite", "input": v4,
         "expect": {"accepted": False, "failing_step": "V4 收据"}},
        {"id": "composite-receipt-dangling", "family": "composite", "input": v5a,
         "expect": {"accepted": False, "failing_step": "V5 绑定"}},
        {"id": "composite-receipt-no-logid", "family": "composite", "input": v5b,
         "expect": {"accepted": False, "failing_step": "V5 绑定"}},
        {"id": "composite-bad-signature", "family": "composite", "input": v7a,
         "expect": {"accepted": False, "failing_step": "V7 真签"}},
        {"id": "composite-sig-skipped-explicit", "family": "composite", "input": v7b,
         "expect": {"accepted": True, "skipped_step": "V7 真签"}},
        {"id": "composite-sig-half-open", "family": "composite", "input": v7h,
         "expect": {"accepted": False, "failing_step": "V7 真签"}},
        {"id": "composite-log-view-ok", "family": "composite", "input": v8ok,
         "expect": {"accepted": True}},
        {"id": "composite-log-proof-fail", "family": "composite", "input": v8bad,
         "expect": {"accepted": False, "failing_step": "V8 日志"}},
    ]

    # ---------- checkpoint（zc/ckpt-v1）----------
    lg = ml.Log()
    for i in range(1, 5):
        lg.append({"n": i})
    r2, r4 = lg.old_root_hex(2), lg.root_hex()
    sth2 = ml.sth_sign({"tree_size": 2, "root": r2, "ts": "2026-11-27T00:00:00+08:00"}, (b"\x2a" * 32).hex())
    sth4 = ml.sth_sign({"tree_size": 4, "root": r4, "ts": "2026-11-27T00:10:00+08:00"}, (b"\x2a" * 32).hex())
    proof24 = lg.consistency(2)
    ck_cases = [
        {"id": "ckpt-append-with-proof", "family": "checkpoint", "pubkey_hex": PUB,
         "offers": [{"sth": sth2, "proof": None}, {"sth": sth4, "proof": proof24}],
         "expect": {"accepted": True}},
        {"id": "ckpt-rollback", "family": "checkpoint", "pubkey_hex": PUB,
         "offers": [{"sth": sth4, "proof": None}, {"sth": sth2, "proof": None}],
         "expect": {"accepted": False, "rule_id": "C2-ROLLBACK"}},
        {"id": "ckpt-no-proof", "family": "checkpoint", "pubkey_hex": PUB,
         "offers": [{"sth": sth2, "proof": None}, {"sth": sth4, "proof": None}],
         "expect": {"accepted": False, "rule_id": "C3-NO-PROOF"}},
        {"id": "ckpt-duplicate", "family": "checkpoint", "pubkey_hex": PUB,
         "offers": [{"sth": sth2, "proof": None}, {"sth": sth2, "proof": None}],
         "expect": {"accepted": False, "rule_id": "C2-DUPLICATE"}},
        {"id": "ckpt-fork", "family": "checkpoint", "pubkey_hex": PUB,
         "offers": [{"sth": sth2, "proof": None},
                    {"sth": ml.sth_sign({"tree_size": 2, "root": "5" * 64,
                                        "ts": "2026-11-27T00:20:00+08:00"}, (b"\x2a" * 32).hex()),
                     "proof": None}],
         "expect": {"accepted": False, "rule_id": "C2-FORK"}},
        # C1：树头签名不可验（用另一把私钥签）——C1 排在最前，必须先被它拦
        {"id": "ckpt-c1-invalid-sth", "family": "checkpoint", "pubkey_hex": PUB,
         "offers": [{"sth": ml.sth_sign({"tree_size": 2, "root": r2,
                                        "ts": "2026-11-27T00:40:00+08:00"}, (b"\x3b" * 32).hex()),
                     "proof": None}],
         "expect": {"accepted": False, "rule_id": "C1-STH-INVALID"}},
    ]
    # C4：拒收必须留回执（六字段齐）；C6：同一序列重放两次，台账哈希必须相同
    ck_cases += [
        {"id": "ckpt-reject-receipt", "family": "checkpoint", "pubkey_hex": PUB,
         "offers": [{"sth": sth4, "proof": None}, {"sth": sth2, "proof": None}], "covers": ["C4"],
         "expect": {"accepted": False, "rule_id": "C2-ROLLBACK",
                    "receipt_fields": ["rule_id", "last_size", "last_root",
                                       "new_size", "new_root", "sth_hash"]}},
        {"id": "ckpt-replay-same-ledger", "family": "checkpoint", "pubkey_hex": PUB,
         "offers": [{"sth": sth2, "proof": None}, {"sth": sth4, "proof": proof24},
                    {"sth": sth2, "proof": None}],
         "covers": ["C6"], "expect": {"accepted": False, "rule_id": "C2-ROLLBACK", "replay_same": True}},
    ]

    bundles = {"cases_state.json": state_cases, "cases_graph.json": graph_cases,
               "cases_composite.json": composite_cases, "cases_checkpoint.json": ck_cases}
    total = 0
    for name, cs in bundles.items():
        (OUT / name).write_text(json.dumps(cs, ensure_ascii=False, indent=1), encoding="utf-8")
        total += len(cs)
        print(name, len(cs))
    print("total", total)
    return total


if __name__ == "__main__":
    build()
