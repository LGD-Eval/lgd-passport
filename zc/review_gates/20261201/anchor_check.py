#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""anchor_check.py —— 外部时间戳记录不许悄悄变味

证明文件本身不说明它对应哪个头。头或证明被替换、被重算、文档被改口径，肉眼看不出来。
这一条只做五件事（离线、不升级证明、不联网）：

  T1 被提交的头文件存在，且 sha256 与记录一致
  T2 证明文件存在，且 sha256 与记录一致
  T3 证明里带比特币区块头证明（不是只有日历承诺）
  T4 文档写明区块高度与默克尔根（与链上属实的那两个值一致）
  T5 文档保留边界句：时间戳锚的是字节串，不是主张

它不做：不判断这份时间戳够不够格（那是 anchor_verify.py 联网做的），也不改任何数字。

用法：python anchor_check.py --dir . [--selftest]
退出码：0 全过 / 1 有不过的项
"""
import argparse, hashlib, os, re, shutil, sys, tempfile

HEAD = "mlog_head_20261202d.json"
PROOF = "mlog_head_20261202d.json.ots"
DOC = "TIMESTAMP_20261202.md"
HEAD_SHA = "61eb56f78829addb2b5073058498e3411e73747761bde140b7756f28e344f228"
PROOF_SHA = "5cf67f1276b08e066f56151016da79bc7ad463bd8f198276978baddbaf729608"
BLOCK = "978436"
MERKLE = "33bd4f6bc3ed96c77279df715d64e7797ffe52a790c138c70cd81d6b3e402f9b"


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def proof_state(proof_path):
    """不依赖 ots 命令行，直接看序列化字节里的日历 URL 与比特币证明标签。"""
    raw = open(proof_path, "rb").read()
    cats = sorted(set(re.findall(rb"https://[a-z0-9.\-]+\.(?:org|com)", raw)))
    bitcoin = b"\x05\x88" in raw  # BitcoinBlockHeaderAttestation 标签字节
    return {"calendars": [c.decode() for c in cats], "has_bitcoin_attestation": bool(bitcoin),
            "bytes": len(raw)}


def check(d):
    res = []
    hp, pp = os.path.join(d, HEAD), os.path.join(d, PROOF)

    ok1 = os.path.exists(hp) and sha256(hp) == HEAD_SHA
    res.append({"id": "T1_head_matches", "ok": ok1,
                "detail": "缺少" if not os.path.exists(hp) else ("一致" if ok1 else "不一致")})

    ok2 = os.path.exists(pp) and sha256(pp) == PROOF_SHA
    res.append({"id": "T2_proof_matches", "ok": ok2,
                "detail": "缺少" if not os.path.exists(pp) else ("一致" if ok2 else "不一致")})

    if os.path.exists(pp):
        st = proof_state(pp)
        res.append({"id": "T3_bitcoin_attestation_present", "ok": st["has_bitcoin_attestation"],
                    "detail": "日历 %d 家；bitcoin=%s；%d B" % (
                        len(st["calendars"]), st["has_bitcoin_attestation"], st["bytes"])})
    else:
        res.append({"id": "T3_bitcoin_attestation_present", "ok": False, "detail": "无证明文件"})

    dp = os.path.join(d, DOC)
    ok4 = ok5 = False
    if os.path.exists(dp):
        md = open(dp, encoding="utf-8").read()
        ok4 = (BLOCK in md) and (MERKLE in md)
        low = md.lower()
        ok5 = ("not a claim" in low) or ("不是主张" in md)
    res.append({"id": "T4_doc_names_block_and_root", "ok": ok4,
                "detail": ("写明 %s / %s…" % (BLOCK, MERKLE[:8])) if ok4 else "文档缺区块高度或默克尔根"})
    res.append({"id": "T5_doc_keeps_boundary", "ok": ok5,
                "detail": "边界句在" if ok5 else "文档缺边界句（锚字节串非主张）"})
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
            print("%-30s -> %s" % (label, "PASS" if ok else "WRONG"))
            return ok

        total += 1; good += 1 if run("baseline", lambda t: None, True) else 0
        total += 1; good += 1 if run(
            "头文件多一字节", lambda t: open(os.path.join(t, HEAD), "ab").write(b"\n"), False) else 0
        total += 1; good += 1 if run(
            "证明被换掉", lambda t: open(os.path.join(t, PROOF), "wb").write(b"\x00" * 10), False) else 0
        total += 1; good += 1 if run(
            "文档去掉区块号",
            lambda t: open(os.path.join(t, DOC), "w", encoding="utf-8").write(
                "# anchored\n\nIt is done. A timestamp anchors a byte string, not a claim.\n"),
            False) else 0
        total += 1; good += 1 if run(
            "文档改称已通过全部门",
            lambda t: open(os.path.join(t, DOC), "w", encoding="utf-8").write(
                "# anchored\n\nblock %s root %s. All gates passed. Every row is green now.\n" % (BLOCK, MERKLE)),
            False) else 0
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
        print("%-32s %s  %s" % (c["id"], "OK  " if c["ok"] else "FAIL", c["detail"]))
    ok = all(c["ok"] for c in res)
    print("RESULT %s" % ("PASS" if ok else "FAIL"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
