#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ots_verify_any.py —— 任意 (文件, .ots) 对的时间锚独立核验

与 anchor_verify.py 同一套判据（V0–V7），但不再写死文件名，可以拿来验任何一份
OpenTimestamps 证明，包括 UIBC 仓里的 .ots。用途只有一个：让别人能在自己的产物上
跑同一条链，而不是只信我们那一个头文件。

  python ots_verify_any.py --file <被锚文件> --proof <证明.ots> [--no-network]

判据：
  V0 两文件都在  V1 证明可反序列化  V2 根消息=文件 sha256  V3 有比特币证明
  V4 被见证消息 32 B  V5 取到区块头  V6 头部 dSHA256=区块哈希  V7 头内 merkle=被见证消息
七条全过才 ANCHORED。
"""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import shutil
import urllib.request

EXPLORER = "https://blockstream.info/api"


def dsha256(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(65536), b""):
            h.update(c)
    return h.hexdigest()


def http(url, timeout=40):
    req = urllib.request.Request(url, headers={"User-Agent": "ots-verify-any/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def load_proof(path):
    from opentimestamps.core.timestamp import DetachedTimestampFile
    from opentimestamps.core.serialize import BytesDeserializationContext
    return DetachedTimestampFile.deserialize(BytesDeserializationContext(open(path, "rb").read()))


def bitcoin_atts(ts):
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    return sorted((int(a.height), m) for (m, a) in ts.all_attestations()
                  if isinstance(a, BitcoinBlockHeaderAttestation))


def verify(file_p, proof_p, network=True, upgrade=True):
    res = []

    def add(k, ok, note=""):
        res.append({"id": k, "ok": ok, "note": note})

    import os
    if not (os.path.exists(file_p) and os.path.exists(proof_p)):
        add("V0_files", False, "缺被锚文件或证明")
        return res, {"status": "REFUSED", "reason": "输入缺件"}
    add("V0_files", True, "两件都在")
    digest = sha256_file(file_p)

    with tempfile.TemporaryDirectory() as td:
        tmp = os.path.join(td, "p.ots")
        shutil.copyfile(proof_p, tmp)
        if upgrade:
            subprocess.run(["ots", "upgrade", tmp], capture_output=True, text=True, timeout=150)
        try:
            dtf = load_proof(tmp)
            add("V1_proof_parses", True, "证明可反序列化")
        except Exception as e:  # noqa: BLE001
            add("V1_proof_parses", False, repr(e)[:90])
            return res, {"status": "REFUSED", "reason": "证明解析失败（可能不是 OTS 字节）"}

        add("V2_root_is_file_digest", dtf.timestamp.msg == bytes.fromhex(digest),
            "根消息%s 等于文件 sha256" % (" " if dtf.timestamp.msg == bytes.fromhex(digest) else "不"))
        atts = bitcoin_atts(dtf.timestamp)
        add("V3_has_bitcoin_attestation", bool(atts), "比特币证明 %d 条" % len(atts))
        if not atts:
            return res, {"status": "PENDING", "reason": "证明里没有比特币确认"}
        height, msg = atts[0]
        add("V4_attested_msg_is_root", len(msg) == 32, "被见证消息 32 字节")

        if not network:
            return res, {"status": "PARTIAL", "bitcoin_block": height, "merkle_root_in_proof": msg.hex()}
        block_hash = http(EXPLORER + "/block-height/%d" % height).decode().strip()
        header_hex = http(EXPLORER + "/block/%s/header" % block_hash).decode().strip()
        add("V5_header_from_explorer", True, "区块 %d = %s…" % (height, block_hash[:16]))
        calc = dsha256(bytes.fromhex(header_hex))[::-1].hex()
        add("V6_header_hash_matches", calc == block_hash, "头部 dSHA256=%s…" % calc[:16])
        raw = bytes.fromhex(header_hex)
        add("V7_root_matches_header", raw[36:68] == msg,
            "头内 root=%s…" % raw[36:68][::-1].hex()[:16])
        ok = all(r["ok"] for r in res)
        return res, {"status": "ANCHORED" if ok else "REFUSED", "bitcoin_block": height,
                     "block_hash": block_hash, "file_sha256": digest,
                     "merkle_root_attested_hex": msg.hex(),
                     "merkle_root_header_le_hex": raw[36:68].hex(),
                     "merkle_root_header_display_hex": raw[36:68][::-1].hex(),
                     "note": "attested/le 为头内字节序；display 为常见显示序，两者互为字节反转"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--proof", required=True)
    ap.add_argument("--no-network", action="store_true")
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    res, s = verify(a.file, a.proof, network=not a.no_network)
    for r in res:
        print("%-26s %-4s %s" % (r["id"], "OK" if r["ok"] else "RED", r["note"]))
    print("STATUS", s.get("status"))
    if a.json:
        json.dump({"checks": res, "summary": s}, open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    return 0 if s.get("status") == "ANCHORED" else 1


if __name__ == "__main__":
    sys.exit(main())
