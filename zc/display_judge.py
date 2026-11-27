#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""展示面判器（display）：照 draft-yetis-scitt-figure-receipts-00 §6 的四态，
加 draft-rampalli-scitt-capsule-provenance-binding-00 PB-4 的跨字段矛盾。

只判三件事：
1) 展示值 vs 承诺值（same digest, different value = altered → DISPLAY_MISMATCH）
2) token 的摘要是否落在当前陈述 / 已发历史 / 都不在（current / superseded / unrecognized）
3) 同一记录里"发散类"与"已执行"同现即矛盾（CONTRADICTION）

不判签名（签名在 binding/composite 族）、不判内容真假。

用法：python display_judge.py --selftest
"""
from __future__ import annotations

import argparse
import hashlib
import json

from canon_guard import canon


def _sha256hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def check(inp: dict) -> dict:
    st = inp.get("statement") or {}
    tok = inp.get("token") or {}
    hist = [str(h).lower() for h in (inp.get("issued_history") or [])]
    rec = inp.get("record") or {}

    reasons: list[str] = []

    claim = st.get("claim") or {}
    derived = _sha256hex(canon(claim))
    if st.get("digest") and str(st["digest"]).lower() != derived:
        reasons.append("STATEMENT_DIGEST_MISMATCH")

    tok8 = str(tok.get("digest8") or "").lower()
    if len(tok8) != 8:
        reasons.append("TOKEN_SHAPE")
    here = derived[:8] == tok8
    if here:
        # 摘要对得上，但出示的显示值不是承诺的那个 → 展示面被改
        if str(tok.get("value")) != str(st.get("value")):
            reasons.append("DISPLAY_MISMATCH")
            state = "altered"
        else:
            state = "current"
    elif tok8 in hist:
        state = "superseded"
        reasons.append("SUPERSEDED")
    else:
        state = "unrecognized"
        reasons.append("UNRECOGNIZED")

    if rec.get("divergence_class") and str(rec.get("verdict_class")) == "executed":
        reasons.append("CONTRADICTION")

    reasons = sorted(set(reasons))
    return {
        "profile": "zc/display-v1",
        "state": state,
        "aggregate": "Failed" if reasons else "Passed",
        "reasons": reasons,
        "derived_digest8": derived[:8],
    }


CASES = [
    {
        "id": "disp-current",
        "family": "display",
        "input": {
            "statement": {"value": "5.2%", "claim": {"metric": "delinquency_rate", "period": "2026-Q1", "value": "5.2%"}},
            "token": {"value": "5.2%", "digest8": "@@D8@@"},
        },
        "expect": {"aggregate": "Passed", "state": "current"},
    },
    {
        "id": "disp-altered",
        "family": "display",
        "input": {
            "statement": {"value": "5.2%", "claim": {"metric": "delinquency_rate", "period": "2026-Q1", "value": "5.2%"}},
            "token": {"value": "3.1%", "digest8": "@@D8@@"},
        },
        "expect": {"aggregate": "Failed", "state": "altered", "reasons": ["DISPLAY_MISMATCH"]},
    },
    {
        "id": "disp-superseded",
        "family": "display",
        "input": {
            "statement": {"value": "5.2%", "claim": {"metric": "delinquency_rate", "period": "2026-Q1", "value": "5.2%"}},
            "token": {"value": "4.8%", "digest8": "9f9f9f9f"},
            "issued_history": ["9f9f9f9f"],
        },
        "expect": {"aggregate": "Failed", "state": "superseded", "reasons": ["SUPERSEDED"]},
    },
    {
        "id": "disp-unrecognized",
        "family": "display",
        "input": {
            "statement": {"value": "5.2%", "claim": {"metric": "delinquency_rate", "period": "2026-Q1", "value": "5.2%"}},
            "token": {"value": "5.2%", "digest8": "abababab"},
        },
        "expect": {"aggregate": "Failed", "state": "unrecognized", "reasons": ["UNRECOGNIZED"]},
    },
    {
        "id": "disp-statement-digest-tampered",
        "family": "display",
        "input": {
            "statement": {"value": "5.2%", "digest": "0" * 64,
                          "claim": {"metric": "delinquency_rate", "period": "2026-Q1", "value": "5.2%"}},
            "token": {"value": "5.2%", "digest8": "00000000"},
        },
        # 陈述里登记的摘要与 claim 现算不符；token 又指着那个假摘要 → 两码同现
        "expect": {"aggregate": "Failed", "state": "unrecognized",
                   "reasons": ["STATEMENT_DIGEST_MISMATCH", "UNRECOGNIZED"]},
    },
    {
        "id": "disp-token-shape",
        "family": "display",
        "input": {
            "statement": {"value": "5.2%", "claim": {"metric": "delinquency_rate", "period": "2026-Q1", "value": "5.2%"}},
            "token": {"value": "5.2%", "digest8": "abc"},
        },
        "expect": {"aggregate": "Failed", "state": "unrecognized",
                   "reasons": ["TOKEN_SHAPE", "UNRECOGNIZED"]},
    },
    {
        "id": "disp-contradiction",
        "family": "display",
        "input": {
            "statement": {"value": "5.2%", "claim": {"metric": "delinquency_rate", "period": "2026-Q1", "value": "5.2%"}},
            "token": {"value": "5.2%", "digest8": "@@D8@@"},
            "record": {"verdict_class": "executed", "divergence_class": "scope_creep"},
        },
        "expect": {"aggregate": "Failed", "state": "current", "reasons": ["CONTRADICTION"]},
    },
]


def build_cases() -> list:
    """把 @@D8@@ 换成真算出来的前 8 位，保证两侧都从 claim 现算。"""
    out = []
    for c in CASES:
        c = json.loads(json.dumps(c))
        d8 = _sha256hex(canon(c["input"]["statement"]["claim"]))[:8]
        for holder in (c["input"].get("token") or {},):
            if holder.get("digest8") == "@@D8@@":
                holder["digest8"] = d8
        out.append(c)
    return out


def selftest() -> int:
    cases = build_cases()
    ok = 0
    for c in cases:
        r = check(c["input"])
        good = r["aggregate"] == c["expect"]["aggregate"] and r["state"] == c["expect"]["state"]
        if c["expect"].get("reasons"):
            good = good and all(x in r["reasons"] for x in c["expect"]["reasons"])
        ok += 1 if good else 0
        print(("[PASS] " if good else "[FAIL] ") + c["id"] + " " + r["aggregate"] + " " + r["state"] + " " + ",".join(r["reasons"]))
    print("display %d/%d" % (ok, len(cases)))
    return 0 if ok == len(cases) else 3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--build", default=None, help="写出用例 JSON")
    a = ap.parse_args()
    if a.build:
        import io
        io.open(a.build, "w", encoding="utf-8").write(json.dumps(build_cases(), ensure_ascii=False, indent=1))
        print("written", a.build)
        return 0
    if a.selftest:
        return selftest()
    print(json.dumps(check({"statement": {}, "token": {}}), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
