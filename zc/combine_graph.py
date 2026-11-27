"""combine_graph.py —— 跨 Statement 图组合（profile zc/graph-v2）

来历：第五遍判读发现 `draft-nobuo-scitt-composite-evidence-verification-00` 已有
"跨 statement 图 + 关系边 + 命名 profile"的组合模型。v1 只落 requires/references
两类边与"同 subject 冲突"一种判据；v2 补关系边语义类型。

输入：
{
  "statements": [{"id":"s1","subject":"digest:a","aggregate":"Passed"}, ...],
  "edges": [{"from":"s2","to":"s1","type":"supersedes"}, ...]
}

边类型与语义：
  requires      依赖。目标缺失 → Incomplete；目标在但未通过 → Incomplete（依赖未满足）
  references    引用。缺失不判红（引用对象可以不在图内）
  supersedes    替换。from 替换 to，to 退出"有效集"，但其状态仍计入否决权：
                若 to=Failed 而 from≠Failed → silent_supersede，图不得 Passed（不许掩埋旧红）
  derived-from  from 由 to 派生。若 from=Passed 而 to 未通过 → unbacked_derivation，
                图不得 Passed（不许跨派生继承通过）
  contradicts   两条同时有效且都 Passed → Conflicted

聚合规则（写死，可复算）：
  E 空图或全缺 aggregate → Error
  C 有冲突（同 subject 异聚合，或 contradicts 且双 Passed）→ Conflicted
  M requires 缺目标 / 依赖未满足 → Incomplete
  S silent_supersede / unbacked_derivation → Incomplete
  F 有效集中有 Failed → Failed（fail-closed）
  N 有效集中有未通过/未确立/未评 → Incomplete（不升格）
  P 全通过且无上述任一 → Passed
  D 同输入同 combination_sha256

用法：python combine_graph.py --graph g.json [--out o.json] / --selftest
退出码：0 = Passed/Failed/Incomplete；3 = Conflicted/Error；1 = 参数错误
"""
import argparse, hashlib, json, pathlib, re, sys

PROFILE = "zc/graph-v4"
POLICY_TEXT = ("profile zc/graph-v4: requires edge with absent target or unmet dependency makes "
               "the graph Incomplete; references edges never raise red; supersedes edge retires "
               "the target from the effective set but a Failed target may not be silently "
               "buried by a non-Failed source; a Passed statement derived from a non-passed "
               "source is an unbacked derivation and forbids Passed, and a derived-from edge "
               "must carry a derivation declaration (domain + binding encoding + recomputable "
               "sha256) or the derivation is unstated; attenuation edge needs a declared "
               "comparator profile and an authority commitment on both ends, otherwise lineage "
               "is not established and comparator ambiguity is treated as privilege amplification "
               "risk; contradicting statements that are both Passed yield Conflicted; empty graph "
               "is an error; deterministic combination hash")
POLICY_SHA = hashlib.sha256(POLICY_TEXT.encode()).hexdigest()
BAD = {"Unestablished", "NotEvaluated", "Unsupported", "Incomplete", "Error", "Conflicted"}
EDGE_TYPES = {"requires", "references", "supersedes", "derived-from", "contradicts", "attenuation"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _canon(o):
    return json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def combine_graph(g):
    st = g.get("statements") or []
    ed = g.get("edges") or []
    ids = {s.get("id") for s in st if s.get("id")}
    agg = {s.get("id"): s.get("aggregate") for s in st if s.get("id")}
    sm = {s.get("id"): s for s in st if s.get("id")}

    per = [{"id": s.get("id"), "subject": s.get("subject"), "aggregate": s.get("aggregate")} for s in st]

    retired, missing, unmet, buried, unbacked, conflicts, unknown_edges = set(), [], [], [], [], [], []
    atten = []
    for e in ed:
        t = (e.get("type") or "").lower()
        f, to = e.get("from"), e.get("to")
        if t not in EDGE_TYPES:
            unknown_edges.append({"edge": f"{f}->{to}", "type": e.get("type")})
            continue
        if t == "references":
            continue
        if to not in ids:
            missing.append({"edge": f"{f}->{to}", "type": t})
            continue
        if t == "supersedes":
            retired.add(to)
            if agg.get(to) == "Failed" and agg.get(f) != "Failed":
                buried.append({"supersedes": f"{f}->{to}", "old": "Failed", "new": agg.get(f)})
        elif t == "derived-from":
            if agg.get(f) == "Passed" and agg.get(to) not in ("Passed",):
                unbacked.append({"derived": f, "source": to, "source_aggregate": agg.get(to)})
            dv = e.get("derivation")
            if not dv:
                unbacked.append({"kind": "derivation_undeclared", "edge": f"{f}->{to}",
                                 "msg": "派生边未带 derivation 声明，说不出按什么规则派生"})
            else:
                import derivation_binding as db
                r = db.check({"derivation": dv})
                if r["verdict"] != "OK":
                    unbacked.append({"kind": "derivation_unverifiable", "edge": f"{f}->{to}",
                                     "verdict": r["verdict"],
                                     "errors": [e2["rule"] for e2 in r["errors"]]})
        elif t == "requires":
            if agg.get(f) == "Passed" and agg.get(to) not in ("Passed",):
                unmet.append({"dependent": f, "dependency": to, "dependency_aggregate": agg.get(to)})
        elif t == "contradicts":
            if agg.get(f) == "Passed" and agg.get(to) == "Passed":
                conflicts.append({"kind": "contradicts", "statements": [f, to]})
        elif t == "attenuation":
            child, parent = sm.get(f) or {}, sm.get(to) or {}
            comp = e.get("comparator_profile")
            if not comp:
                atten.append({"kind": "comparator_ambiguous", "edge": f"{f}->{to}",
                              "msg": "未声明 comparator profile，比较口径不定＝权限放大风险"})
            elif child.get("comparator_profile") and child["comparator_profile"] != comp:
                atten.append({"kind": "comparator_mismatch", "edge": f"{f}->{to}",
                              "edge_profile": comp, "child_profile": child["comparator_profile"]})
            ca, pa = child.get("authority_sha256"), parent.get("authority_sha256")
            bad = [side for side, v in (("child", ca), ("parent", pa))
                   if not (isinstance(v, str) and HEX64.match(v))]
            if bad:
                atten.append({"kind": "lineage_uncommitted", "edge": f"{f}->{to}", "missing_on": bad,
                              "msg": "只点名父陈述而无可比权限材料，不构成权限衰减的证明"})
            if agg.get(f) == "Passed" and agg.get(to) != "Passed":
                atten.append({"kind": "attenuation_unestablished", "edge": f"{f}->{to}",
                              "parent_aggregate": agg.get(to)})

    by_subject = {}
    for p in per:
        if p.get("subject"):
            by_subject.setdefault(p["subject"], []).append((p["id"], p.get("aggregate")))
    for sub, items in by_subject.items():
        if len({a for _, a in items}) > 1:
            conflicts.append({"kind": "subject", "subject": sub,
                              "statements": [i for i, _ in items],
                              "aggregates": sorted({a for _, a in items})})

    eff = [(p.get("id"), p.get("aggregate")) for p in per if p.get("id") not in retired]
    eff_aggs = [a for _, a in eff]

    if not st or all(a is None for a in agg.values()):
        verdict, note = "Error", "空图或缺 aggregate"
    elif conflicts:
        verdict, note = "Conflicted", "冲突：同 subject 异聚合或 contradicts 且双 Passed"
    elif buried:
        verdict, note = "Incomplete", "silent_supersede：新陈述不得掩埋旧 Failed"
    elif unbacked:
        verdict, note = "Incomplete", "unbacked_derivation：派生陈述不得继承未通过的来源"
    elif atten:
        verdict, note = "Incomplete", "attenuation：权限衰减未成立（口径未声明 / 权限未承诺 / 父未通过）"
    elif missing or unmet:
        verdict, note = "Incomplete", "requires 缺目标或依赖未满足"
    elif "Failed" in eff_aggs:
        verdict, note = "Failed", "fail-closed：有效集存在 Failed"
    elif any(a in BAD for a in eff_aggs):
        verdict, note = "Incomplete", "有效集存在未通过/未确立/未评，不升格"
    elif unknown_edges:
        verdict, note = "Incomplete", "存在未登记的边类型，语义未定义，不判通过"
    else:
        verdict, note = "Passed", "全通过且无缺边/无埋红/无无据派生"

    body = {"profile": PROFILE, "per_statement": per, "retired": sorted(retired),
            "conflicts": conflicts, "missing": missing, "unmet": unmet,
            "silent_supersede": buried, "unbacked_derivation": unbacked, "attenuation": atten,
            "unknown_edges": unknown_edges, "aggregate": verdict, "note": note,
            "edges": len(ed), "statements": len(st)}
    return {"policy_sha256": POLICY_SHA, "operator_source": "policy", "profile": PROFILE,
            "aggregate": verdict, "combination_sha256": hashlib.sha256(_canon(body).encode()).hexdigest(),
            "report": body}


def selftest():
    P = lambda i, s=None: {"id": i, "subject": s or f"sub/{i}", "aggregate": "Passed"}
    F = lambda i, s=None: {"id": i, "subject": s or f"sub/{i}", "aggregate": "Failed"}
    U = lambda i, s=None: {"id": i, "subject": s or f"sub/{i}", "aggregate": "Unestablished"}
    E = lambda f, t, ty: {"from": f, "to": t, "type": ty}
    G = lambda sts, eds=(): {"statements": sts, "edges": list(eds)}
    import derivation_binding as _db
    DV = {"domain": "graph/demo", "encoding": "utf8-canonical-json",
          "derived_subject": "statement:s1",
          "derived_sha256": _db.expect("utf8-canonical-json", "graph/demo", "statement:s1"),
          "source_subject": "statement:s2",
          "source_sha256": _db.expect("utf8-canonical-json", "graph/demo", "statement:s2"),
          "conformance_passed": True, "mapping_established": True}

    cases = [
        ("全通过无无权边 → Passed", G([P("s1"), P("s2")]), "Passed"),
        ("有效集有 Failed → Failed", G([P("s1"), F("s2")]), "Failed"),
        ("同 subject 异聚合 → Conflicted", G([P("s1", "a"), F("s2", "a")]), "Conflicted"),
        ("requires 缺目标 → Incomplete", G([P("s1")], [E("s1", "s9", "requires")]), "Incomplete"),
        ("requires 目标未通过而依赖方 Passed → Incomplete",
         G([P("s1"), U("s2")], [E("s1", "s2", "requires")]), "Incomplete"),
        ("references 缺目标不判红 → Passed", G([P("s1")], [E("s1", "s9", "references")]), "Passed"),
        ("supersedes 掉 Failed 旧陈述仍红 → Incomplete（不掩埋）",
         G([P("s1"), F("s2")], [E("s1", "s2", "supersedes")]), "Incomplete"),
        ("supersedes 掉 Unestablished 旧陈述且新陈述 Passed → Passed（无 Failed 可埋）",
         G([P("s1"), U("s2")], [E("s1", "s2", "supersedes")]), "Passed"),
        ("derived-from 来源未通过而派生 Passed → Incomplete",
         G([P("s1"), U("s2")], [dict(E("s1", "s2", "derived-from"), derivation=DV)]), "Incomplete"),
        ("derived-from 来源 Passed 且派生可复算 → Passed",
         G([P("s1"), P("s2")], [dict(E("s1", "s2", "derived-from"), derivation=DV)]), "Passed"),
        ("derived-from 未带 derivation 声明 → Incomplete",
         G([P("s1"), P("s2")], [E("s1", "s2", "derived-from")]), "Incomplete"),
        ("derived-from 声明复算不符 → Incomplete",
         G([P("s1"), P("s2")], [dict(E("s1", "s2", "derived-from"),
                                     derivation=dict(DV, derived_sha256="1" * 64))]), "Incomplete"),
        ("contradicts 且双 Passed → Conflicted", G([P("s1"), P("s2")], [E("s1", "s2", "contradicts")]), "Conflicted"),
        ("未登记边类型 → Incomplete（语义未定不判通过）",
         G([P("s1")], [E("s1", "s9", "sameAs")]), "Incomplete"),
        ("空图 → Error", G([]), "Error"),
        ("retired 后有效集全 Passed → Passed 且 retired 有记录",
         G([P("s1"), P("s2")], [E("s1", "s2", "supersedes")]), "Passed"),
    ]
    # attenuation 五条（munoz §8.8/§8.9）
    A_ = lambda i, ag="Passed": {"id": i, "subject": f"auth/{i}", "aggregate": ag,
                                 "authority_sha256": "d" * 64, "comparator_profile": "cmp-narrow/1"}
    AT = lambda f, t, comp="cmp-narrow/1": {"from": f, "to": t, "type": "attenuation",
                                            "comparator_profile": comp}
    cases += [
        ("attenuation 口径+承诺齐全且父通过 → Passed",
         G([A_("c1"), A_("p1")], [AT("c1", "p1")]), "Passed"),
        ("未声明 comparator profile → Incomplete（口径不定＝放大风险）",
         G([A_("c1"), A_("p1")], [{"from": "c1", "to": "p1", "type": "attenuation"}]), "Incomplete"),
        ("缺 authority 承诺 → Incomplete（只点名父不构成衰减证明）",
         G([{"id": "c1", "subject": "auth/c1", "aggregate": "Passed",
             "comparator_profile": "cmp-narrow/1"}, A_("p1")], [AT("c1", "p1")]), "Incomplete"),
        ("child 与 edge 的 comparator 不一致 → Incomplete",
         G([dict(A_("c1"), comparator_profile="cmp-wide/1"), A_("p1")], [AT("c1", "p1")]), "Incomplete"),
        ("父未通过而子 Passed → Incomplete",
         G([A_("c1"), A_("p1", "Unestablished")], [AT("c1", "p1")]), "Incomplete"),
    ]
    ok = 0
    for name, g, want in cases:
        r = combine_graph(g)
        good = r["aggregate"] == want
        print(("[PASS] " if good else "[FAIL] ") + f"{name} -> {r['aggregate']}（应 {want}）")
        ok += good
    g = G([P("s1"), F("s2")], [E("s1", "s2", "supersedes")])
    a = combine_graph(g)["combination_sha256"]
    b = combine_graph(g)["combination_sha256"]
    print(("[PASS] " if a == b else "[FAIL] ") + "同输入两次 → 同组合哈希")
    ok += (a == b)
    total = len(cases) + 1
    print(f"selftest {ok}/{total}")
    return 0 if ok == total else 3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--graph"); ap.add_argument("--out"); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.graph:
        ap.print_help(); return 1
    g = json.loads(pathlib.Path(a.graph).read_text(encoding="utf-8"))
    c = combine_graph(g)
    r = c["report"]
    print(json.dumps({"profile": c["profile"], "aggregate": c["aggregate"], "note": r["note"],
                      "retired": r["retired"], "conflicts": r["conflicts"], "missing": r["missing"],
                      "unmet": r["unmet"], "silent_supersede": r["silent_supersede"],
                      "unbacked_derivation": r["unbacked_derivation"],
                      "combination_sha256": c["combination_sha256"][:24] + "…",
                      "statements": r["statements"], "edges": r["edges"]}, ensure_ascii=False, indent=1))
    if a.out:
        pathlib.Path(a.out).write_text(json.dumps({**g, "combination": c}, ensure_ascii=False, indent=1),
                                       encoding="utf-8")
        print("written", a.out)
    return 3 if c["aggregate"] in ("Conflicted", "Error") else 0


if __name__ == "__main__":
    sys.exit(main())
