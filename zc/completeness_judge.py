"""completeness_judge.py —— zc/completeness-v1 判器（A5 进主集的执行侧）

规则来自 `spec/08_completeness_v1.md`；本件只做**验**，不造树：
用例里带的是已签名对象与证明路径，判器对同一份字节给结论，Python / Node 两侧必须一致。

判据码：
  抽样 S1–S8（树头 / 截断 / 越界 / 证明 / 覆盖 / 声明 / 先承诺 / 时序）
  链   C1–C7（陈述签名与树头 / 位次连续 / 摘要与 prev / 包含证明 / links_digest / 列出未出示 / 追加拒收）
"""
from __future__ import annotations
import pathlib
import sys

ROOT = pathlib.Path(__file__).parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "v2_candidates"))
import completeness_sample as CS

PROFILE = "zc/completeness-v1"


def check(inp: dict) -> dict:
    mode = inp.get("mode")
    if mode == "sample":
        v = CS.verify(inp.get("response") or {}, inp.get("log_pub") or "",
                      inp.get("auditor_pub"))
        reasons = v["failed"]
    elif mode == "chain":
        v = CS.verify_chain(inp.get("st") or {}, inp.get("head") or {},
                            inp.get("shown") or [], inp.get("log_pub") or "")
        reasons = v["failed"]
    elif mode == "append":
        # C7：日志侧追加时的拒收。tail 是已上链末位，incoming 是待收记录。
        tail = inp.get("tail") or {}
        inc = inp.get("incoming") or {}
        cc = inc.get("chain") or {}
        reasons = []
        if str(cc.get("tag") or "") != str(tail.get("tag") or ""):
            reasons.append("C7")          # 跨链复用 tag
        if str(cc.get("account") or "") != str(inp.get("tag_owner") or ""):
            reasons.append("C7")          # 另一账户占用同一 tag
        if int(cc.get("seq") or 0) != int(tail.get("seq") or 0) + 1:
            reasons.append("C7")          # 跳号 / 断档
        if not reasons:
            return {"profile": PROFILE, "aggregate": "Passed", "reasons": []}
        return {"profile": PROFILE, "aggregate": "Failed", "reasons": sorted(set(reasons))}
    else:
        return {"profile": PROFILE, "aggregate": "Unestablished", "reasons": ["MODE_UNKNOWN"]}

    # 拒收的理由必须非空：本件不接受"拒了但说不出哪一条"
    if v["verdict"] == "REJECT" and not reasons:
        return {"profile": PROFILE, "aggregate": "Unestablished", "reasons": ["NO_REASON"]}
    return {"profile": PROFILE,
            "aggregate": "Passed" if v["verdict"] == "ACCEPT" else "Failed",
            "reasons": list(reasons)}


def selftest() -> int:
    import json
    cases = json.loads((ROOT / "conformance" / "cases_completeness.json").read_text(encoding="utf-8"))
    bad = 0
    for c in cases:
        r = check(c["input"])
        exp = c["expect"]
        ok = r["aggregate"] == exp["aggregate"] and all(x in r["reasons"] for x in exp["reasons"])
        print(f"  {'OK ' if ok else 'BAD'} {c['id']:<28} {r['aggregate']:<7} {','.join(r['reasons'])}")
        bad += 0 if ok else 1
    print(f"self: {len(cases) - bad}/{len(cases)}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(selftest())
