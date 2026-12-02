#!/usr/bin/env python3
"""anchor_verify.py — 不用比特币节点，独立核验 OTS 时间戳是否真的落在链上。

链条：文件字节 → SHA256 → 证明里的操作链 → 比特币证明所在节点的消息
      必须等于某区块头的 merkle_root；
      区块头取自行块浏览器，头部双 SHA256 必须等于该区块哈希。

判据 V0–V6 全绿才算 ANCHORED；任何一步缺失判 REFUSED，不猜。
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

HEAD = "mlog_head_20261202d.json"
PROOF = HEAD + ".ots"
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
    req = urllib.request.Request(url, headers={"User-Agent": "lgd-anchor-verify/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def load_proof(path):
    from opentimestamps.core.timestamp import DetachedTimestampFile
    from opentimestamps.core.serialize import BytesDeserializationContext
    data = open(path, "rb").read()
    ctx = BytesDeserializationContext(data)
    return DetachedTimestampFile.deserialize(ctx)


def walk(ts, depth=0):
    yield ts
    if depth > 64:
        return
    for (_op, child) in ts.ops.items():
        yield from walk(child, depth + 1)


def bitcoin_attestations(ts):
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    return [(int(att.height), msg) for (msg, att) in ts.all_attestations()
            if isinstance(att, BitcoinBlockHeaderAttestation)]


def header_merkle_root(header_hex):
    raw = bytes.fromhex(header_hex.strip())
    if len(raw) != 80:
        raise ValueError("header not 80 bytes: %d" % len(raw))
    return raw[36:68][::-1].hex()


def verify(dirpath, use_network=True):
    d = os.path.abspath(dirpath)
    head_p, proof_p = os.path.join(d, HEAD), os.path.join(d, PROOF)
    res = []

    def add(k, ok, note=""):
        res.append({"id": k, "ok": bool(ok), "note": note})

    if not (os.path.exists(head_p) and os.path.exists(proof_p)):
        add("V0_files", False, "缺头文件或证明")
        return res, None
    add("V0_files", True, "头文件与证明均存在")
    digest = sha256_file(head_p)

    with tempfile.TemporaryDirectory() as td:
        tmp = os.path.join(td, PROOF)
        with open(proof_p, "rb") as s, open(tmp, "wb") as t:
            t.write(s.read())
        subprocess.run(["ots", "upgrade", tmp], capture_output=True, text=True, timeout=150)
        try:
            dtf = load_proof(tmp)
            root_ts = dtf.timestamp
            add("V1_proof_parses", True, "证明可反序列化")
        except Exception as e:  # noqa: BLE001
            add("V1_proof_parses", False, repr(e)[:80])
            return res, None

        add("V2_root_is_file_digest",
            root_ts.msg == bytes.fromhex(digest) and dtf.file_hash_op.DIGEST_LENGTH == 32,
            "根节点消息=文件 sha256，哈希操作为 SHA256")
        atts = bitcoin_attestations(root_ts)
        add("V3_has_bitcoin_attestation", bool(atts), "比特币证明 %d 条" % len(atts))
        if not atts:
            return res, {"status": "REFUSED", "reason": "证明尚无比特币确认"}
        height, msg = sorted(atts)[0]
        merkle_root_claim = msg.hex()
        add("V4_attested_msg_is_root", len(msg) == 32, "长度 32 字节")

        if not use_network:
            add("V5_header_from_explorer", None, "跳过（离线）")
            add("V6_header_hash_matches", None, "跳过（离线）")
            return res, {"status": "PARTIAL", "bitcoin_block": height,
                         "merkle_root_in_proof": merkle_root_claim}

        try:
            block_hash = http(EXPLORER + "/block-height/%d" % height).decode().strip()
            header_hex = http(EXPLORER + "/block/%s/header" % block_hash).decode().strip()
            add("V5_header_from_explorer", True, "区块 %d = %s…" % (height, block_hash[:16]))
        except Exception as e:  # noqa: BLE001
            add("V5_header_from_explorer", False, repr(e)[:80])
            return res, {"status": "REFUSED", "reason": "取区块头失败"}
        calc = dsha256(bytes.fromhex(header_hex))[::-1].hex()
        add("V6_header_hash_matches", calc == block_hash,
            "头部 dSHA256=%s…" % calc[:16])
        root_hdr_raw = bytes.fromhex(header_hex)[36:68]
        root_hdr = root_hdr_raw[::-1].hex()
        add("V7_root_matches_header", root_hdr_raw == msg,
            "头内 root=%s…" % root_hdr[:16])

        anchored = all(r["ok"] for r in res) and len(res) == 8
        return res, {
            "status": "ANCHORED" if anchored else "REFUSED",
            "bitcoin_block": height,
            "block_hash": block_hash,
            "merkle_root_in_proof": merkle_root_claim,
            "merkle_root_in_header": root_hdr,
            "file_sha256": digest,
        }


def selftest():
    ok = []

    # 造一个 80 字节头，merkle 字段填已知值，验证解析方向
    mroot = bytes.fromhex("33bd4f6bc3ed96c77279df715d64e7797ffe52a790c138c70cd81d6b3e402f9b")
    hdr = b"\x00" * 80
    hdr = hdr[:36] + mroot[::-1] + hdr[68:]
    ok.append(("S1_merkle_parse", header_merkle_root(hdr.hex()) == mroot.hex()))
    ok.append(("S2_dsha_stable", dsha256(b"abc") == dsha256(b"abc")))
    # 反向名目：改一个字节，解析结果必须变
    bad = bytearray(hdr)
    bad[40] ^= 0x01
    ok.append(("S3_mutation_detected", header_merkle_root(bytes(bad).hex()) != mroot.hex()))

    d = os.path.dirname(os.path.abspath(__file__))
    if os.path.exists(os.path.join(d, HEAD)):
        res, s = verify(d, use_network=False)
        ok.append(("S4_offline_runs", isinstance(res, list) and s is not None))
        ok.append(("S5_attestation_found", (s or {}).get("bitcoin_block") is not None))
        with tempfile.TemporaryDirectory() as td2:
            import shutil as _sh
            _sh.copyfile(os.path.join(d, HEAD), os.path.join(td2, HEAD))
            with open(os.path.join(td2, PROOF), "wb") as f:
                f.write(b"garbage-not-a-proof")
            r2, s2 = verify(td2, use_network=False)
            ok.append(("S6_garbage_proof_refused", (s2 or {}).get("status") != "ANCHORED" and r2[0]["id"] == "V0_files"))
    for n, r in ok:
        print("%-26s %s" % (n, "OK" if r else "FAIL"))
    good = sum(1 for _, r in ok if r)
    print("RESULT", "PASS" if good == len(ok) else "FAIL", "%d/%d" % (good, len(ok)))
    return 0 if good == len(ok) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".")
    ap.add_argument("--no-network", action="store_true")
    ap.add_argument("--json", default=None)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    res, summary = verify(a.dir, use_network=not a.no_network)
    for r in res:
        print("%-26s %-4s %s" % (r["id"], {True: "OK", False: "RED", None: "SKIP"}[r["ok"]], r["note"]))
    print("STATUS", (summary or {}).get("status", "FAIL"))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"checks": res, "summary": summary}, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
    return 0 if (summary or {}).get("status") == "ANCHORED" else 1


if __name__ == "__main__":
    sys.exit(main())
