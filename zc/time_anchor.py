"""zc/time-v1 时间承诺与外部锚（T1–T4）

依据 draft-fassbender-scitt-time-anchor-08（Umarise Temporal Proofs）的核心论点：
  "the system that manages the evidence also manages the timeline" —— 管证据的人同时管时间线，
  于是可以延迟入账、回填日期、对不同审计者给不同视图；receipt 与 consistency proof
  "are relative to the log itself. There is no external reference point."

对我不成立的地方：本机无法做比特币/OTS 锚。所以本模块只做结构那一半，并把界限写进输出：
  1) 把"可复算"与"时间可信"拆成两个承诺，互不污染；
  2) 没有外部锚时，时间结论只能是 Unestablished，不许自证；
  3) pending 锚不得当作时间主张（照抄其 F9 口径）；
  4) anchored_at 一类的本地时钟读数，不得被当作锚定时刻。

不声称：不声称提供外部时间锚，不声称与 OTS/RFC3161 互认。
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re

PROFILE = "zc/time-v1"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
KINDS = ("ots-btc", "rfc3161")


def canon(o) -> bytes:
    return json.dumps(o, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def h(x) -> str:
    return hashlib.sha256(x).hexdigest()


def run_time_commit(chain_sha256: str, ts: str) -> str:
    """把墙钟时间单独承诺：不进入可复算的 chain_sha256，避免重放哈希漂移。"""
    return h(canon({"chain_sha256": chain_sha256, "ts": ts}))


def check(inp: dict) -> dict:
    reasons, problems = [], []
    chain = inp.get("chain_sha256", "")
    ts = inp.get("ts", "")
    anchor = inp.get("anchor") or {}
    verify_time = bool(inp.get("verify_time"))

    # T1 承诺必须可复算
    if not HEX64.match(chain):
        problems.append("T1 chain_sha256 非 64 位小写 hex")
        reasons.append("COMMIT_MISMATCH")
        rtc = ""
    else:
        rtc = run_time_commit(chain, ts)
        if inp.get("run_time_commit") not in (None, rtc):
            problems.append("T1 run_time_commit 与复算不符")
            reasons.append("COMMIT_MISMATCH")

    # T2 要时间结论却没有外部锚 → 不许自证
    kind, status = anchor.get("kind"), anchor.get("status", "absent")
    if verify_time and status == "absent":
        problems.append("T2 声明 verify_time 但无外部锚：不得自证时间")
        reasons.append("TIME_UNANCHORED")

    # T4 锚类型未登记
    if status != "absent" and kind not in KINDS:
        problems.append(f"T4 未登记锚类型: {kind}")
        reasons.append("ANCHOR_UNSUPPORTED")

    # T3 pending 不得当作时间主张
    if status == "pending":
        problems.append("T3 锚仍 pending：只能记 Unestablished，不得作为时间主张")
        reasons.append("ANCHOR_PENDING")
    if status == "confirmed" and not HEX64.match(str(anchor.get("digest", ""))):
        problems.append("T3 已确认锚缺 64 位 digest")
        reasons.append("ANCHOR_MALFORMED")

    if "promoted_at" in anchor:
        problems.append("T3 promoted_at 是本地时钟读数，不得作为锚定时刻（已忽略）")

    temporal = "Passed" if (status == "confirmed" and not any(
        r in reasons for r in ("COMMIT_MISMATCH", "ANCHOR_UNSUPPORTED", "ANCHOR_MALFORMED"))) else "Unestablished"
    return {"profile": PROFILE, "temporal": temporal,
            "temporal_basis": "anchor" if status == "confirmed" else "none",
            "chain_sha256": chain, "run_time_commit": rtc,
            "reasons": sorted(set(reasons)), "problems": problems,
            "limits": "run_time_commit 只承诺本机记录的 ts；无外部锚时不证明该 ts 真实。",
            "time_sha256": h(canon({"temporal": temporal, "reasons": sorted(set(reasons)),
                                    "chain": chain, "rtc": rtc}))}


def selftest() -> int:
    chain = h(b"demo-chain")
    cases = []
    cases.append(("T 已确认锚", {"chain_sha256": chain, "ts": "2026-11-27T05:10:00+08:00", "verify_time": True,
                  "anchor": {"kind": "ots-btc", "status": "confirmed", "height": 957289, "digest": "c" * 64}},
                 "Passed", []))
    cases.append(("T2 无锚自称有时间", {"chain_sha256": chain, "ts": "2026-11-27T05:10:00+08:00", "verify_time": True},
                 "Unestablished", ["TIME_UNANCHORED"]))
    cases.append(("T3 pending 不算数", {"chain_sha256": chain, "ts": "2026-11-27T05:10:00+08:00",
                  "anchor": {"kind": "ots-btc", "status": "pending"}}, "Unestablished", ["ANCHOR_PENDING"]))
    cases.append(("T1 承诺不符", {"chain_sha256": "XYZ", "ts": "t"}, "Unestablished", ["COMMIT_MISMATCH"]))
    cases.append(("T4 未登记锚", {"chain_sha256": chain, "ts": "t",
                  "anchor": {"kind": "notary-x", "status": "confirmed", "digest": "d" * 64}},
                 "Unestablished", ["ANCHOR_UNSUPPORTED"]))
    cases.append(("T3 promoted_at 不作数", {"chain_sha256": chain, "ts": "t",
                  "anchor": {"kind": "ots-btc", "status": "confirmed", "digest": "e" * 64,
                             "promoted_at": "2026-11-27T05:00:00+08:00"}}, "Passed", []))
    bad = 0
    for name, i, exp, exp_r in cases:
        r = check(i)
        okk = r["temporal"] == exp and set(exp_r) <= set(r["reasons"])
        bad += 0 if okk else 1
        print(f"[{'PASS' if okk else 'FAIL'}] {name:16s} {r['temporal']:14s} {r['reasons']}")
    print(f"time_anchor {len(cases)-bad}/{len(cases)}")
    return 1 if bad else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--input")
    a = ap.parse_args()
    if a.selftest:
        raise SystemExit(selftest())
    if a.input:
        print(json.dumps(check(json.load(open(a.input, encoding="utf-8"))), ensure_ascii=False, indent=1))
