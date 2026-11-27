"""conformance_run.py —— 按用例集判定（互认面的执行侧）

外人不需要读我方代码：给一份 cases_*.json + 自己实现的判定器，输出必须与
`expect` 一致。本件是"我方对号"的跑法，也是外人可照抄的接口说明：

  state      → 返回 problems 列表；expect.contains 里的每个 token 至少命中一条
  graph      → 返回 aggregate 字符串
  composite  → 返回 accepted:bool；expect.failing_step 命中第一个失败步骤名
  checkpoint → 依次 offer；返回最后一次 offer 的 accepted / rule_id

用法：python conformance_run.py [--dir conformance] [--json out.json]
退出码：0 = 全对；3 = 有用例不符（逐条列出）
"""
import argparse, json, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import state_reason_check as src
import combine_graph as cg
import composite_bundle as cb
import checkpoint_store as cs
import binding_check as bc
import time_anchor as ta
import canon_guard as cgd
import coverage_reconcile as crv
import completeness_judge as cj
import display_judge as dj

FAMILIES = ("state", "graph", "composite", "checkpoint", "binding", "time", "canon", "coverage", "completeness", "display")


def run_state(case):
    probs = src.check_record(case["input"])
    want = case["expect"].get("contains") or []
    if not want:
        return (not probs), "problems=" + (", ".join(probs[:2]) or "GO")
    ok = all(any(w in p for p in probs) for w in want)
    return ok, "problems=" + (", ".join(probs[:2]) or "GO")


def run_graph(case):
    got = cg.combine_graph(case["input"])["aggregate"]
    return got == case["expect"]["aggregate"], "aggregate=" + got


def run_composite(case):
    r = cb.verify(case["input"])
    exp = case["expect"]
    ok = r["accepted"] == exp["accepted"]
    detail = "accepted=" + str(r["accepted"])
    if "failing_step" in exp:
        bad = [s["step"] for s in r["steps"] if not s["ok"]]
        hit = exp["failing_step"] in bad
        ok = ok and hit
        detail += " failing=" + (",".join(bad) or "none")
    if "skipped_step" in exp:
        # V7/V8 这类可选步骤：未启用时 MUST 显式 skipped，不得记为通过
        sk = [s["step"] for s in r["steps"]
              if (s.get("detail") or {}).get("skipped")]
        hit = exp["skipped_step"] in sk
        ok = ok and hit
        detail += " skipped=" + (",".join(sk) or "none")
    return ok, detail


def run_checkpoint(case):
    exp0 = case["expect"]

    def once():
        store = cs.Store(case["pubkey_hex"])
        last = None
        for off in case["offers"]:
            last = store.offer(off["sth"], off.get("proof"))
        return last, store

    last, store = once()
    exp = exp0
    ok = last["accepted"] == exp["accepted"]
    if "rule_id" in exp:
        ok = ok and last.get("rule_id") == exp["rule_id"]
    if "receipt_fields" in exp:
        # C4：拒收必须留回执，且六个字段齐（少一个即不合规）
        rec = last.get("receipt") or {}
        miss = [f for f in exp["receipt_fields"] if f not in rec]
        ok = ok and not miss
        detail_extra = " receipt_missing=" + (",".join(miss) or "none")
    else:
        detail_extra = ""
    if exp.get("replay_same"):
        # C6：同一序列重放两次，台账哈希必须相同
        _, store2 = once()
        same = store.audit()["audit_sha256"] == store2.audit()["audit_sha256"]
        ok = ok and same
        detail_extra += " replay_same=" + str(same)
    return ok, ("accepted=" + str(last["accepted"]) + " rule=" + str(last.get("rule_id"))
                + detail_extra)


def run_binding(case):
    r = bc.check(case["input"])
    exp = case["expect"]
    ok = r["aggregate"] == exp["aggregate"]
    if "reasons" in exp:
        ok = ok and all(x in r["reasons"] for x in exp["reasons"])
    return ok, "aggregate=" + r["aggregate"] + " reasons=" + ",".join(r["reasons"])


def run_time(case):
    r = ta.check(case["input"])
    exp = case["expect"]
    ok = r["temporal"] == exp["temporal"]
    if "reasons" in exp:
        ok = ok and all(x in r["reasons"] for x in exp["reasons"])
    return ok, "temporal=" + r["temporal"] + " reasons=" + ",".join(r["reasons"])


def run_canon(case):
    r = cgd.check(case["input"]["text"], case["input"].get("spec"))
    exp = case["expect"]
    ok = r["aggregate"] == exp["aggregate"]
    if "reasons" in exp:
        ok = ok and all(x in r["reasons"] for x in exp["reasons"])
    return ok, "aggregate=" + r["aggregate"] + " reasons=" + ",".join(r["reasons"])


def run_coverage(case):
    """覆盖对账：结果级三档 + "应当被拒"的错误码（dogru-08 §4.3/§4.5/§4.6）。"""
    exp = case["expect"]
    try:
        r = crv.reconcile(case["input"])
    except crv.ReconcileError as e:
        code = str(e).split(":")[0]
        if "error" in exp:
            return code == exp["error"], f"rejected={code}"
        return False, f"unexpected_reject={code}"
    if "error" in exp:
        return False, f"expected_reject={exp['error']} got={r['outcome']}"
    return r["outcome"] == exp["outcome"], f"outcome={r['outcome']} counts={r['counts']}"


def run_completeness(case):
    r = cj.check(case["input"])
    exp = case["expect"]
    ok = r["aggregate"] == exp["aggregate"]
    if exp.get("reasons"):
        ok = ok and all(x in r["reasons"] for x in exp["reasons"])
    return ok, "aggregate=" + r["aggregate"] + " reasons=" + ",".join(r["reasons"])


def run_display(case):
    r = dj.check(case["input"])
    exp = case["expect"]
    ok = r["aggregate"] == exp["aggregate"] and r["state"] == exp["state"]
    if exp.get("reasons"):
        ok = ok and all(x in r["reasons"] for x in exp["reasons"])
    return ok, "aggregate=" + r["aggregate"] + " state=" + r["state"] + " reasons=" + ",".join(r["reasons"])


RUNNERS = {"display": run_display, "completeness": run_completeness, "state": run_state, "graph": run_graph, "composite": run_composite,
           "checkpoint": run_checkpoint, "binding": run_binding, "time": run_time,
           "canon": run_canon, "coverage": run_coverage}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="conformance")
    ap.add_argument("--json")
    a = ap.parse_args()
    d = pathlib.Path(a.dir)
    files = sorted(d.glob("cases_*.json"))
    if not files:
        print("未找到用例集，先跑 _build_conformance.py"); return 1
    rows, passed, total = [], 0, 0
    for f in files:
        for c in json.loads(f.read_text(encoding="utf-8")):
            total += 1
            try:
                ok, detail = RUNNERS[c["family"]](c)
            except Exception as ex:
                ok, detail = False, f"异常 {type(ex).__name__}: {ex}"
            passed += ok
            rows.append({"id": c["id"], "family": c["family"], "ok": ok, "detail": detail})
            print(("[PASS] " if ok else "[FAIL] ") + f'{c["id"]:32s} {detail}')
    print(f"conformance {passed}/{total}")
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps({"passed": passed, "total": total, "rows": rows},
                                                   ensure_ascii=False, indent=1), encoding="utf-8")
        print("written", a.json)
    return 0 if passed == total else 3


if __name__ == "__main__":
    sys.exit(main())
