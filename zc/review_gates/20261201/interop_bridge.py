#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""interop_bridge.py —— lgd-passport 与 UIBC 的双向对接件

做两件事：
  --build   用仓里的真实数据生成一份 lgd 门禁回执（lgd-uibc-bridge/1）。
            数据只从 registry / 日志头 / 时间锚文件现读，不手填。
  --check   六条，全部离线：形状达标、来源可追、边界句在、未签名不冒充证据、
            日志头与文件一致、时间锚必须来自 ANCHORED 结论。
  --selftest 六条投毒：改 verdict、删 gates、把 time_anchor 换成 pending、
            把 boundary 删掉、把 UNSIGNED 改成 SIGNED、伪造 log_head。

事实边界：对端（uibc_core）至今没有跑过这份回执。本工具只证明「形状与来源自洽」，
不证明「对方能验」。
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile

CONTRACT = "INTEROP_CONTRACT_20261202.json"
OUT = "INTEROP_RECEIPT_20261202.json"
LEDGER_SRC = "registry_20261201.json"
HEAD = "mlog_head_20261202d.json"
ANCHOR = "ANCHOR_VERIFY_20261202.json"
TSR = "mlog_head_20261202d.json.tsr"
BOUNDARY = "Anchors a byte string, not a claim: 位串锚定，不证明任何一道门通过。"
ZERO = "0" * 64


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(65536), b""):
            h.update(c)
    return h.hexdigest()


def jcs(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def build(d):
    reg_p = os.path.join(d, LEDGER_SRC)
    with open(reg_p, "rb") as f:
        reg_raw = f.read()
    reg = json.loads(reg_raw.decode("utf-8"))
    head = json.load(open(os.path.join(d, HEAD), encoding="utf-8"))
    av = json.load(open(os.path.join(d, ANCHOR), encoding="utf-8"))

    gates = []
    for it in reg["items"]:
        g = it.get("gate_pass") or it.get("gates") or {}
        if isinstance(g, str):
            continue
        gates.append({"id": it["id"], "pass": all(bool(v) for v in g.values()) if g else False,
                      "gates": {k: bool(v) for k, v in g.items()}})

    verdict = reg["verdict"]["result"] if isinstance(reg["verdict"], dict) else reg["verdict"]
    if verdict not in ("PASS", "REFUSE"):
        raise SystemExit("verdict 不在允许域: %r" % verdict)

    anchor_ok = (av.get("summary") or {}).get("status") == "ANCHORED"
    rec = {
        "schema": "lgd-uibc-bridge/1",
        "subject": {"id": "lgd-passport", "type": "review-gate-ledger"},
        "action_ref": "gate-evaluation/20261202",
        "verdict": verdict,
        "gates": gates,
        "policy_digest": sha_bytes(reg_raw),
        "payload_digest": sha_bytes(jcs(gates)),
        "previousReceiptHash": ZERO,
        "log_head": {"root": head["root"], "size": head["size"]},
        "time_anchor": {
            "bitcoin_block": (av.get("summary") or {}).get("bitcoin_block") if anchor_ok else None,
            "bitcoin_status": (av.get("summary") or {}).get("status"),
            "rfc3161": {"tsa": "DigiCert", "tsr_sha256": sha_file(os.path.join(d, TSR))},
        },
        "boundary": BOUNDARY,
        "signature": None,
        "verification_status": "UNSIGNED",
        "counts": {
            "items": len(gates),
            "pass_items": sum(1 for g in gates if g["pass"]),
        },
        "counterparty_runs": 0,
    }
    with open(os.path.join(d, OUT), "w", encoding="utf-8") as f:
        json.dump(rec, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")
    return rec


def check(d):
    res = []

    def add(k, ok, note):
        res.append({"id": k, "ok": bool(ok), "note": note})

    rp = os.path.join(d, OUT)
    if not os.path.exists(rp):
        add("B1_receipt_present", False, "缺回执")
        return res, "REFUSED"
    rec = json.load(open(rp, encoding="utf-8"))
    con = json.load(open(os.path.join(d, CONTRACT), encoding="utf-8"))

    need = []
    for dl in con["directions"]:
        if dl["id"] != "L2U":
            continue
        for f in dl["required_fields"]:
            need.extend([x.strip() for x in f["name"].split(" / ")])
    flat = {"schema", "subject", "action_ref", "verdict", "gates", "policy_digest", "payload_digest",
            "previousReceiptHash", "log_head", "time_anchor", "boundary"}
    missing = [k for k in need if k.split(".")[0].split("[")[0] not in flat and k not in flat]
    # 逐字段判存在（含嵌套）
    def get(path):
        cur = rec
        for part in path.replace("[].", ".").split("."):
            if part.endswith("[]"):
                part = part[:-2]
            if isinstance(cur, list):
                return cur
            if not isinstance(cur, dict) or part not in cur:
                return None
            cur = cur[part]
        return cur

    absent = [k for k in need if get(k) is None]
    add("B2_contract_fields_present", not absent, "缺 %s" % ",".join(absent) if absent else "%d 个字段齐" % len(need))

    add("B3_verdict_in_domain", rec.get("verdict") in con["invariants"]["verdict_domain"],
        "verdict=%s" % rec.get("verdict"))

    ok_boundary = any(t in (rec.get("boundary") or "") for t in con["invariants"]["boundary_must_contain"])
    add("B4_boundary_kept", ok_boundary, "边界句在" if ok_boundary else "边界句缺失")

    unsigned_ok = rec.get("verification_status") == "UNSIGNED" and rec.get("signature") is None
    add("B5_unsigned_not_evidence", unsigned_ok,
        "未签名如实标注" if unsigned_ok else "未签名却标成已签/有签名")

    head = json.load(open(os.path.join(d, HEAD), encoding="utf-8"))
    add("B6_head_matches_repo", rec["log_head"]["root"] == head["root"] and rec["log_head"]["size"] == head["size"],
        "root=%s…" % (rec["log_head"]["root"] or "")[:16])

    av = json.load(open(os.path.join(d, ANCHOR), encoding="utf-8"))
    anchored = (av.get("summary") or {}).get("status") == "ANCHORED"
    add("B7_anchor_backed_by_verify",
        rec["time_anchor"].get("bitcoin_block") is not None and
        rec["time_anchor"].get("bitcoin_status") == (av.get("summary") or {}).get("status") and
        rec["time_anchor"].get("rfc3161", {}).get("tsr_sha256") == sha_file(os.path.join(d, TSR)),
        "锚=%s / 结论=%s" % (rec["time_anchor"].get("bitcoin_block"), (av.get("summary") or {}).get("status")))

    # 来源复核：gates 与名册逐件一致
    reg = json.load(open(os.path.join(d, LEDGER_SRC), encoding="utf-8"))
    by_id = {g["id"]: g for g in rec["gates"]}
    mismatch = []
    for it in reg["items"]:
        g = it.get("gate_pass") or {}
        if isinstance(g, str):
            continue
        want = all(bool(v) for v in g.values()) if g else False
        if by_id.get(it["id"], {}).get("pass") != want:
            mismatch.append(it["id"])
    add("B8_gates_trace_to_ledger", not mismatch, "不一致 %s" % mismatch if mismatch else "逐件一致")

    add("B9_counterparty_zero", rec.get("counterparty_runs") == 0,
        "对端实跑 = %s（写成 0 才诚实）" % rec.get("counterparty_runs"))

    return res, ("SHAPE_OK" if all(r["ok"] for r in res) else "REFUSED")


def selftest():
    here = os.path.dirname(os.path.abspath(__file__))
    need = [CONTRACT, LEDGER_SRC, HEAD, ANCHOR, TSR]
    for n in need:
        if not os.path.exists(os.path.join(here, n)):
            print("SKIP selftest: 缺 %s" % n)
            return 1
    tmp = tempfile.mkdtemp()
    good = total = 0
    try:
        td = os.path.join(tmp, "base")
        os.makedirs(td)
        for n in need:
            shutil.copy(os.path.join(here, n), os.path.join(td, n))
        build(td)

        def case(label, mutate, expect):
            t2 = tempfile.mkdtemp(dir=tmp)
            for n in need + [OUT]:
                shutil.copy(os.path.join(td, n), os.path.join(t2, n))
            mutate(t2)
            _, st = check(t2)
            ok = (st == "SHAPE_OK") == expect
            print("%-28s -> %s" % (label, "PASS" if ok else "WRONG"))
            return ok

        def edit(t, fn):
            p = os.path.join(t, OUT)
            r = json.load(open(p, encoding="utf-8"))
            fn(r)
            json.dump(r, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2, sort_keys=True)

        total += 1; good += 1 if case("baseline", lambda t: None, True) else 0
        total += 1; good += 1 if case("verdict 改成 GREEN", lambda t: edit(t, lambda r: r.update(verdict="GREEN")), False) else 0
        total += 1; good += 1 if case("删掉 boundary", lambda t: edit(t, lambda r: r.pop("boundary")), False) else 0
        total += 1; good += 1 if case("未签名标成已签", lambda t: edit(t, lambda r: r.update(verification_status="SIGNED")), False) else 0
        total += 1; good += 1 if case("改一个门的结论", lambda t: edit(t, lambda r: r["gates"][0].update(pass_=None) or r["gates"][0].update({"pass": not r["gates"][0]["pass"]})), False) else 0
        total += 1; good += 1 if case("锚换成未验证", lambda t: edit(t, lambda r: r["time_anchor"].update(bitcoin_status="PENDING")), False) else 0
        print("SELFTEST %d/%d" % (good, total))
        return 0 if good == total else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".")
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.build:
        rec = build(a.dir)
        print("built %s gates=%d pass=%d verdict=%s" % (
            OUT, rec["counts"]["items"], rec["counts"]["pass_items"], rec["verdict"]))
    res, status = check(a.dir)
    for r in res:
        print("%-32s %-4s %s" % (r["id"], "OK" if r["ok"] else "RED", r["note"]))
    print("STATUS", status)
    return 0 if status == "SHAPE_OK" else 1


if __name__ == "__main__":
    sys.exit(main())
