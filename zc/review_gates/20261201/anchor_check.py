#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""anchor_check.py —— 外部时间戳记录不许悄悄变味

为什么会需要这个：`mlog_head_20261202d.json.ots` 只是证明文件，本身不说明
它对应哪个头。头或证明被替换、被重算，肉眼看不出来。这一条只做三件事：

  T1 被提交的那个头文件存在，且 sha256 与记录里写的一致
  T2 证明文件存在，且 sha256 与记录里写的一致
  T3 证明里至少有一条 attestation，且能读出状态（pending / bitcoin）

它不做：不联网、不升级证明、不判断这份时间戳够不够格当"外部时间锚"。
状态页面对外部时间锚的计数仍然是 0，直到升级成功。

用法：python anchor_check.py --dir . [--selftest]
退出码：0 全过 / 1 有不过的项
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, tempfile

HEAD = "mlog_head_20261202d.json"
PROOF = "mlog_head_20261202d.json.ots"
DOC = "TIMESTAMP_20261202.md"
HEAD_SHA = "61eb56f78829addb2b5073058498e3411e73747761bde140b7756f28e344f228"
PROOF_SHA = "085ec37d47501d5ee3f8037c55d0f794135aadd40c482b806250523a3959e4e0"


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def proof_state(proof_path):
    """读 .ots 的 attestation；不依赖 ots 命令行，直接解析序列化字节里的 URL 与状态标记。"""
    raw = open(proof_path, "rb").read()
    cats = sorted(set(re.findall(rb"https://[a-z0-9.\-]+\.(?:org|com)", raw)))
    bitcoin = b"\x05\x88" in raw  # BitcoinBlockHeaderAttestation 标签
    return {"calendars": [c.decode() for c in cats], "has_bitcoin_attestation": bool(bitcoin),
            "bytes": len(raw)}


def check(d):
    res = []
    hp, pp = os.path.join(d, HEAD), os.path.join(d, PROOF)
    res.append({"id": "T1_head_matches",
                "ok": os.path.exists(hp) and sha256(hp) == HEAD_SHA,
                "detail": "缺少" if not os.path.exists(hp) else ("一致" if sha256(hp) == HEAD_SHA else "不一致")})
    res.append({"id": "T2_proof_matches",
                "ok": os.path.exists(pp) and sha256(pp) == PROOF_SHA,
                "detail": "缺少" if not os.path.exists(pp) else ("一致" if sha256(pp) == PROOF_SHA else "不一致")})
    if os.path.exists(pp):
        st = proof_state(pp)
        ok3 = bool(st["calendars"])
        res.append({"id": "T3_attestation_readable", "ok": ok3,
                    "detail": "日历 %d 家；bitcoin=%s" % (len(st["calendars"]), st["has_bitcoin_attestation"])})
    else:
        res.append({"id": "T3_attestation_readable", "ok": False, "detail": "无证明文件"})
    # T4：文档在，且仍然写的是"提交记录"，没被改成"已完成"
    dp = os.path.join(d, DOC)
    ok4 = os.path.exists(dp)
    if ok4:
        md = open(dp, encoding="utf-8").read()
        ok4 = ("pending" in md.lower() or "等待" in md) and "0 external time anchors" in md
    res.append({"id": "T4_doc_still_says_pending", "ok": ok4, "detail": "文档缺失或已被改写" if not ok4 else "仍未称完成"})
    return res


def selftest():
    here = os.path.dirname(os.path.abspath(__file__))
    need = [HEAD, PROOF, DOC]
    for n in need:
        if not os.path.exists(os.path.join(here, n)):
            print("SKIP selftest: 缺 %s" % n)
            return 1
    tmp = tempfile.mkdtemp()
    good = total = 0
    try:
        for n in need:
            shutil.copy(os.path.join(here, n), os.path.join(tmp, n))
        def run(label, mutate, expect):
            td = tempfile.mkdtemp(dir=tmp)
            for n in need:
                shutil.copy(os.path.join(tmp, n), os.path.join(td, n))
            mutate(td)
            ok = all(c["ok"] for c in check(td)) == expect
            print("%-26s -> %s" % (label, "PASS" if ok else "WRONG"))
            return ok
        total += 1; good += 1 if run("baseline", lambda t: None, True) else 0
        total += 1; good += 1 if run("头文件多一字节", lambda t: open(os.path.join(t, HEAD), "ab").write(b"\n"), False) else 0
        total += 1; good += 1 if run("证明被替换", lambda t: open(os.path.join(t, PROOF), "wb").write(b"\x00" * 10), False) else 0
        total += 1; good += 1 if run(
            "文档改成已完成",
            lambda t: open(os.path.join(t, DOC), "w", encoding="utf-8").write(
                "# done\n\nThe tree head is now anchored.\n"), False) else 0
        print("SELFTEST %d/%d" % (good, total))
        return 0 if good == total else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    res = check(a.dir)
    for c in res:
        print("%-28s %s  %s" % (c["id"], "OK  " if c["ok"] else "FAIL", c["detail"]))
    ok = all(c["ok"] for c in res)
    print("RESULT %s" % ("PASS" if ok else "FAIL"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
