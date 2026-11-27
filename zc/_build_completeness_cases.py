"""_build_completeness_cases.py —— 生成 conformance/cases_completeness.json（固定密钥，可复跑）

只做一件事：把 v2_candidates/completeness_sample 里的**真实**构造跑一遍，产出 8 条固定用例。
用例里带的是**签名好的对象与证明路径**，两侧判器只做"验"，不重新造树——这样 Python 与 Node
才会在同一份字节上给同一结论（否则两边各自造树，差异会被当成判据差异）。
"""
from __future__ import annotations
import base64
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "v2_candidates"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import merkle_log as ML
import completeness_sample as CS

LOG_PRIV = bytes([7] * 32).hex()
LOG_PUB = Ed25519PrivateKey.from_private_bytes(bytes([7] * 32)).public_key().public_bytes_raw().hex()
AUD_PRIV = bytes([9] * 32).hex()
AUD_PUB = Ed25519PrivateKey.from_private_bytes(bytes([9] * 32)).public_key().public_bytes_raw().hex()


def build():
    log = ML.Log()
    for i in range(40):
        log.append({"i": i, "what": f"record-{i}"})
    sth = ML.sth_sign({"tree_size": log.size(), "root_hex": log.root_hex(),
                       "timestamp": "2026-11-27T00:00:00Z"}, LOG_PRIV)
    plan = CS.make_plan(log, k=8, created_at="2026-11-27T00:00:00Z",
                        window_end="2026-11-27T12:00:00Z", auditor_priv=AUD_PRIV)
    seed_src = {"kind": "public-random-point", "value": "0f" * 32,
                "observed_at": "2026-11-27T06:00:00Z"}
    seed = CS.seed_of(seed_src["value"], plan["plan_id"])
    ch = CS.make_challenge(log, k=8, seed_hex=seed)
    good = CS.respond(log, sth, ch, plan=plan, seed_source=seed_src)

    cases = []

    def add(cid, inp, aggregate, reasons=(), note=""):
        cases.append({"id": cid, "family": "completeness",
                      "input": {"mode": inp.pop("mode"), **inp},
                      "expect": {"aggregate": aggregate, "reasons": list(reasons), "note": note}})

    ok = {"mode": "sample", "response": good, "log_pub": LOG_PUB, "auditor_pub": AUD_PUB}
    add("comp-sample-ok", dict(ok), "Passed", note="诚实抽样应答（k=8，range 完整）")

    miss = json.loads(json.dumps(good)); miss["proofs"] = miss["proofs"][1:]
    add("comp-sample-missing-proof", {"mode": "sample", "response": miss, "log_pub": LOG_PUB,
                                      "auditor_pub": AUD_PUB}, "Failed", ["S5"], "少给一条证明")

    stale = json.loads(json.dumps(good)); stale["seed_source"]["observed_at"] = "2026-11-26T22:00:00Z"
    add("comp-sample-stale-seed", {"mode": "sample", "response": stale, "log_pub": LOG_PUB,
                                   "auditor_pub": AUD_PUB}, "Failed", ["S8"], "seed 观测早于 plan")

    replan = json.loads(json.dumps(good)); replan["plan"]["k"] = 16
    add("comp-sample-plan-swapped", {"mode": "sample", "response": replan, "log_pub": LOG_PUB,
                                     "auditor_pub": AUD_PUB}, "Failed", ["S7"], "事后换 plan（k 8→16，签名失效）")

    # ---- 链 ----
    tag, acct = "bb" * 32, "acct-A"
    owner, entries = {}, []
    for i in range(6):
        entries.append(CS.append_chain(log, tag, acct, {"i": i, "what": f"chained-{i}"},
                                       owner, f"2026-11-27T0{i}:00:00Z"))
    sth2 = ML.sth_sign({"tree_size": log.size(), "root_hex": log.root_hex(),
                        "timestamp": "2026-11-27T09:00:00Z"}, LOG_PRIV)
    st = CS.make_chain_statement(log, tag, sth2, entries, LOG_PRIV)
    shown = [{"record": json.loads(log.data[e["leaf_index"]]), "path": log.inclusion(e["leaf_index"])}
             for e in entries]

    add("comp-chain-ok", {"mode": "chain", "st": st, "head": sth2, "shown": shown,
                          "log_pub": LOG_PUB}, "Passed", note="链陈述 + 六位全出示")

    gap = json.loads(json.dumps(st)); gap["positions"].pop(2)
    add("comp-chain-gap", {"mode": "chain", "st": gap, "head": sth2, "shown": shown,
                           "log_pub": LOG_PUB}, "Failed", ["C2"], "陈述跳号（拿掉位次 3）")

    left = [s for s in shown if s["record"]["chain"]["seq"] != 3]
    add("comp-chain-left-out", {"mode": "chain", "st": st, "head": sth2, "shown": left,
                                "log_pub": LOG_PUB}, "Failed", ["C6"], "列了位次 3 却没人出示")

    nosize = json.loads(json.dumps(st)); nosize.pop("tree_size", None)
    add("comp-chain-size-unsigned", {"mode": "chain", "st": nosize, "head": sth2, "shown": shown,
                                     "log_pub": LOG_PUB}, "Failed", ["C1"], "tree_size 未进签名")

    out = ROOT / "conformance" / "cases_completeness.json"
    out.write_text(json.dumps(cases, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"写出 {out.name}：{len(cases)} 条")
    for c in cases:
        print(f"  {c['id']:<28} 期望 {c['expect']['aggregate']:<7} {','.join(c['expect']['reasons'])}")
    return cases


if __name__ == "__main__":
    build()
