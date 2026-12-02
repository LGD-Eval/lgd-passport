#!/usr/bin/env python3
"""rekor_verify.py — 验别人的 Sigstore Rekor 条目：包含证明 + SET 签名 + 检查点自洽。

用途：我们自己的证明被第三方验，反过来也要能验第三方的证明。
本脚本只依赖标准库 + openssl 命令行；不调 Rekor 的 SDK，也不信任对方返回的布尔值，
所有结论都自己算。

三个可判项：
  R2 包含证明：leaf = SHA256(0x00 || body)，按 logIndex 的比特fold，得到 root 必须等于条目声明的 rootHash。
  R3 SET 签名：对 canonical JSON（body 原样 base64 字符串 + integratedTime + logID + logIndex，键排序、紧凑）
              用已发布的 log 公钥做 ECDSA-SHA256 验签。
  R4 检查点：只核对正文里的 treeSize/root 与包含证明是否一致；签名用 SET 公钥验不通的，记 UNVERIFIED，
            不因为"看起来对"就算它过。

退出码：0 全部 PASS；2 有 FAIL；3 有 UNVERIFIED（无 FAIL）。

用法：
  python3 rekor_verify.py --log-index 2 --out REKOR_VERIFY.json
  python3 rekor_verify.py --uuid <uuid> --out ...
  python3 rekor_verify.py --selftest          # 三条投毒，必须全部被抓到
"""
import argparse
import base64
import binascii
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

REKOR = "https://rekor.sigstore.dev"
UA = {"User-Agent": "lgd-rekor-verify/1.0"}


def http_get(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def leaf_hash(body_bytes):
    return hashlib.sha256(b"\x00" + body_bytes).digest()


def node_hash(a, b):
    return hashlib.sha256(b"\x01" + a + b).digest()


def proof_root(leaf, index, tree_size, hashes_hex):
    """RFC 6962 包含证明（CT 里的 fn/sn 位折叠）。

    注意：只按 index 的比特位做简单折叠，在「树规模不是 2 的幂、且叶子落在右侧不完整子树」时
    会算错 —— 我在 logIndex 4163000 / 4163430 上踩过，两个都被误判成 FAIL。
    正确做法是同时跟踪 fn（叶子内偏移）与 sn（子树内最右偏移）：
    兄弟在左当且仅当 fn 最低位为 1，或 fn 已等于 sn（当前子树到此不完整）。
    折叠完 sn 必须归 0，否则说明这份证明不足以到达树头。返回 None 表示证明不足。
    """
    fn = index
    sn = tree_size - 1
    h = leaf
    for sib_hex in hashes_hex:
        sib = bytes.fromhex(sib_hex)
        if (fn & 1) or fn == sn:
            h = node_hash(sib, h)
            while (fn % 2 == 0) and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            h = node_hash(h, sib)
        fn >>= 1
        sn >>= 1
    return h if sn == 0 else None


def set_payload(entry):
    obj = {
        "body": entry["body"],
        "integratedTime": entry["integratedTime"],
        "logID": entry["logID"],
        "logIndex": entry["logIndex"],
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def verify_ecdsa(pubkey_pem, sig_der, payload):
    """openssl dgst -sha256 -verify；返回 (ok, 文本)。"""
    with tempfile.TemporaryDirectory() as td:
        p_pem = os.path.join(td, "pub.pem")
        p_sig = os.path.join(td, "sig.der")
        p_dat = os.path.join(td, "payload.bin")
        with open(p_pem, "wb") as f:
            f.write(pubkey_pem.encode())
        with open(p_sig, "wb") as f:
            f.write(sig_der)
        with open(p_dat, "wb") as f:
            f.write(payload)
        r = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", p_pem, "-signature", p_sig, p_dat],
            capture_output=True,
            text=True,
        )
        txt = (r.stdout + r.stderr).strip()
        return r.returncode == 0, txt


def check_entry(entry, pubkey_pem, key_fingerprint):
    body = base64.b64decode(entry["body"])
    ip = entry["verification"]["inclusionProof"]
    res = {
        "uuid_logIndex": entry.get("logIndex"),
        "logID": entry.get("logID"),
        "integratedTime": entry.get("integratedTime"),
        "body_bytes": len(body),
        "treeSize": ip.get("treeSize"),
        "checks": {},
    }

    # R2 包含证明
    calc_h = proof_root(leaf_hash(body), ip["logIndex"], ip["treeSize"], ip["hashes"])
    calc = calc_h.hex() if calc_h else None
    claim = ip["rootHash"].lower()
    res["checks"]["R2_inclusion"] = {
        "verdict": "PASS" if calc == claim else "FAIL",
        "computed_root": calc,
        "claimed_root": claim,
        "proof_path_len": len(ip["hashes"]),
        "leaf_hash": leaf_hash(body).hex(),
        "note": None if calc_h else "proof too short to reach the tree head (sn != 0 after folding)",
    }

    # R3 SET
    sig = base64.b64decode(entry["verification"]["signedEntryTimestamp"])
    ok, txt = verify_ecdsa(pubkey_pem, sig, set_payload(entry))
    res["checks"]["R3_set_signature"] = {
        "verdict": "PASS" if ok else "FAIL",
        "openssl": txt,
        "log_pubkey_sha256_16": key_fingerprint,
        "signed_payload": "canonical JSON of {body(base64), integratedTime, logID, logIndex}, keys sorted, compact",
    }

    # R4 检查点：只做自洽核对；签名未验通的记 UNVERIFIED
    cp = ip.get("checkpoint", "")
    cp_lines = cp.rstrip("\n").split("\n")
    cp_ok = False
    cp_note = ""
    if len(cp_lines) >= 3:
        try:
            size = int(cp_lines[1])
            root_b = base64.b64decode(cp_lines[2])
            cp_ok = size == ip["treeSize"] and root_b.hex() == ip["rootHash"].lower()
            cp_note = "checkpoint body root/size match the inclusion proof"
        except Exception as e:  # noqa: BLE001
            cp_note = "checkpoint unparsable: %s" % e
    sig_line = cp_lines[-1] if cp_lines else ""
    cp_sig_verified = None
    hint_in_note = ""
    hint_matches = None
    if sig_line.startswith("\u2014") or sig_line.startswith("—"):
        # 形如：— <name> <6 字密钥短哈希与 base64 签名直接连写>
        # 这里一定要把前 6 字切掉再解 base64；整段解码会得到一个伪签名，然后所有验签都失败，
        # 看起来像"检查点不可验"，其实是切错了（我第一版就这么错的）。
        rest = sig_line.split(" ", 2)[2] if len(sig_line.split(" ", 2)) >= 3 else ""
        hint_in_note, sig_b64 = rest[:6], rest[6:]
        if hint_in_note:
            cand = []
            for form in (pubkey_pem.strip() + "\n", pubkey_pem.strip(), ""):
                for nm in (hint_in_note, "rekor.sigstore.dev"):
                    txt = (nm + "\n" + form) if form else nm
                    cand.append(base64.b32encode(hashlib.sha256(txt.encode()).digest()[:4]).decode().lower().rstrip("="))
            hint_matches = hint_in_note.lower() in [c.lower() for c in cand]
        try:
            cp_sig = base64.b64decode(sig_b64 + "=" * (-len(sig_b64) % 4))
            payload = ("\n".join(cp_lines[:3]) + "\n").encode()
            cp_sig_verified, cp_txt = verify_ecdsa(pubkey_pem, cp_sig, payload)
        except (binascii.Error, ValueError) as e:
            cp_sig_verified, cp_txt = False, "sig decode error: %s" % e
    else:
        cp_txt = "no signature line found"

    verdict = "PASS" if (cp_ok and cp_sig_verified) else ("UNVERIFIED" if cp_ok else "FAIL")
    res["checks"]["R4_checkpoint"] = {
        "verdict": verdict,
        "body_selfconsistent": cp_ok,
        "note": cp_note,
        "checkpoint_key_hint_in_note": hint_in_note,
        "hint_matches_published_key": hint_matches,
        "signature_verified_with_set_pubkey": cp_sig_verified,
        "signature_note": cp_txt,
    }

    return res


def fetch_entry(log_index=None, uuid=None):
    if uuid:
        raw = http_get("%s/api/v1/log/entries/%s" % (REKOR, uuid))
        data = json.loads(raw)
        k = list(data)[0]
        return k, data[k]
    raw = http_get("%s/api/v1/log/entries?logIndex=%d" % (REKOR, log_index))
    data = json.loads(raw)
    k = list(data)[0]
    return k, data[k]


def key_pem():
    return http_get("%s/api/v1/log/publicKey" % REKOR).decode()


def selftest(entry, pubkey_pem, fp):
    """三条投毒：改 proof 中的一个哈希、改 body 一个字节、改 logIndex。全部必须被抓到。"""
    out = []
    base = check_entry(entry, pubkey_pem, fp)
    out.append(("clean", base["checks"]["R2_inclusion"]["verdict"], "PASS"))

    import copy

    e2 = copy.deepcopy(entry)
    h0 = e2["verification"]["inclusionProof"]["hashes"][0]
    e2["verification"]["inclusionProof"]["hashes"][0] = ("00" if h0[:2] != "00" else "11") + h0[2:]
    out.append(("tamper_proof_hash", check_entry(e2, pubkey_pem, fp)["checks"]["R2_inclusion"]["verdict"], "FAIL"))

    e3 = copy.deepcopy(entry)
    b = bytearray(base64.b64decode(e3["body"]))
    b[0] ^= 0x01
    e3["body"] = base64.b64encode(bytes(b)).decode()
    r3 = check_entry(e3, pubkey_pem, fp)
    out.append(("tamper_body", r3["checks"]["R2_inclusion"]["verdict"], "FAIL"))
    out.append(("tamper_body_set", r3["checks"]["R3_set_signature"]["verdict"], "FAIL"))

    e4 = copy.deepcopy(entry)
    e4["verification"]["inclusionProof"]["logIndex"] = entry["verification"]["inclusionProof"]["logIndex"] + 1
    out.append(("tamper_index", check_entry(e4, pubkey_pem, fp)["checks"]["R2_inclusion"]["verdict"], "FAIL"))

    cases = [{"case": n, "got": g, "expected": w, "ok": g == w} for n, g, w in out]
    return {"cases": cases, "all_caught": all(c["ok"] for c in cases)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log-index", type=int, action="append", default=None)
    ap.add_argument("--uuid", default=None)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    pk = key_pem()
    fp = hashlib.sha256(pk.encode()).hexdigest()[:16]
    report = {
        "tool": "rekor_verify.py",
        "log_public_key_sha256_16": fp,
        "log_public_key_source": REKOR + "/api/v1/log/publicKey",
        "what_counts": {
            "R2": "inclusion proof recomputed here, not trusted from the server",
            "R3": "ECDSA-SHA256 over canonical {body,integratedTime,logID,logIndex}",
            "R4": "checkpoint body vs proof (self-consistency only); signature reported separately",
        },
        "entries": [],
    }

    targets = []
    if args.log_index:
        targets = [{"log_index": i} for i in args.log_index]
    elif args.uuid:
        targets = [{"uuid": args.uuid}]
    else:
        targets = [{"log_index": 2}]

    worst = 0
    for t in targets:
        try:
            uuid, entry = fetch_entry(log_index=t.get("log_index"), uuid=t.get("uuid"))
        except Exception as e:  # noqa: BLE001
            report["entries"].append({"target": t, "error": str(e)})
            worst = max(worst, 2)
            continue
        r = check_entry(entry, pk, fp)
        r["uuid"] = uuid
        report["entries"].append(r)
        if any(c["verdict"] == "FAIL" for c in r["checks"].values()):
            worst = max(worst, 2)
        elif any(c["verdict"] == "UNVERIFIED" for c in r["checks"].values()):
            worst = max(worst, 3)

    if args.selftest and report["entries"] and "error" not in report["entries"][0]:
        _, entry = fetch_entry(log_index=report["entries"][0].get("uuid_logIndex") or 2)
        report["selftest"] = selftest(entry, pk, fp)
        if not report["selftest"]["all_caught"]:
            worst = max(worst, 2)

    summary = {
        "entries_total": len([e for e in report["entries"] if "error" not in e]),
        "entries_all_R2_R3_pass": all(
            e["checks"]["R2_inclusion"]["verdict"] == "PASS" and e["checks"]["R3_set_signature"]["verdict"] == "PASS"
            for e in report["entries"]
            if "error" not in e
        ),
        "checkpoint_signature": "UNVERIFIED with the published SET key (see R4 signature_note); body self-consistency checked only",
        "exit_hint": {0: "all PASS", 2: "FAIL present", 3: "UNVERIFIED present"}[worst],
    }
    report["summary"] = summary

    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)
    sys.exit(worst)


if __name__ == "__main__":
    main()
