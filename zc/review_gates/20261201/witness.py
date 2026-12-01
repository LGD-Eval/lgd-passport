#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""witness.py — 最小"见证人签名"工具（Ed25519）。

为什么要有它：透明日志光会算不够。Rekor / Sigsum 这类东西把"树头有没有被第三方看过"当硬门槛。
缺的那一环不是代码，而是"有人愿意用自己的密钥签你的树头"。这个工具把那一环的成本压到三条命令：

    python witness.py keygen --out my-witness-key.json
    python witness.py sign   --head mlog_head_20261202c.json --key my-witness-key.json --out my-witness-sig.json
    python witness.py verify --head mlog_head_20261202c.json --sig my-witness-sig.json

签的是「哪个日志、第几条、根是多少」三件事。签名与日志条目无关，所以见证人不必下载任何条目。

严谨边界（写在代码里，不是口号）：
  · 能证明：这个公钥签过这个树头，且 size/root 与头一致；
  · 不能证明：签名的人跟运营方没关系 —— 那要靠人（关系声明、可核查身份），脚本判不了；
  · 本仓自带的 demo 签名用的是运营方自己的密钥，只算演示，不算外部见证。
"""
import argparse, base64, json, sys

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    from cryptography.hazmat.primitives import serialization
    HAVE = True
except Exception:
    HAVE = False

ALG = "Ed25519"


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def pub_hex(pub) -> str:
    return pub.public_bytes(serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw).hex()


def keygen(name: str) -> dict:
    sk = Ed25519PrivateKey.generate()
    seed = sk.private_bytes(serialization.Encoding.Raw,
                            serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())
    return {"alg": ALG, "witness_name": name,
            "seed_b64": b64e(seed), "public_key_hex": pub_hex(sk.public_key()),
            "note": "seed_b64 是私钥，别外发；只把 public_key_hex 给别人"}


def sign_head(head: dict, key: dict, signed_at: str, extra: dict = None) -> dict:
    sk = Ed25519PrivateKey.from_private_bytes(b64d(key["seed_b64"]))
    msg = {"log_id": head.get("log_id", "lgd-passport-main"),
           "size": head["size"], "root": head["root"]}
    sig = sk.sign(canon(msg))
    out = dict(msg, alg=ALG, witness_name=key.get("witness_name", ""),
               public_key_hex=pub_hex(sk.public_key()), signed_at=signed_at,
               signature_b64=b64e(sig))
    if extra:
        out.update(extra)
    return out


def verify_sig(head: dict, sig: dict) -> list:
    v = []
    for k in ("size", "root"):
        if head.get(k) != sig.get(k):
            v.append("签名里的 %s 与头里的 %s 不符" % (k, k))
    if sig.get("alg") != ALG:
        v.append("算法字段不是 %s" % ALG)
    for k in ("witness_name", "public_key_hex", "signature_b64", "signed_at"):
        if not sig.get(k):
            v.append("签名缺字段 %s" % k)
    if v:
        return v
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig["public_key_hex"]))
        msg = {"log_id": sig.get("log_id", "lgd-passport-main"),
               "size": sig["size"], "root": sig["root"]}
        pk.verify(b64d(sig["signature_b64"]), canon(msg))
    except Exception as e:
        v.append("签名验不过（%s）" % type(e).__name__)
    return v


def selftest() -> int:
    ok = total = 0

    def chk(c, n):
        nonlocal ok, total
        total += 1
        ok += 1 if c else 0
        print(("  OK   " if c else "  BAD  ") + n)

    if not HAVE:
        print("  缺 cryptography")
        return 1
    head = {"log_id": "lgd-passport-main", "size": 12,
            "root": "b70151378d53a4e91e5039fc145ce4e461b17bfdd79df3ac4318fb33e0e5ca52"}
    ka, kb = keygen("alice-demo"), keygen("bob-demo")
    sig = sign_head(head, ka, "2026-12-02")

    chk(verify_sig(head, sig) == [], "签→验：正常一对通过")
    t = dict(sig); t["root"] = "00" * 32
    chk(verify_sig(head, t) != [], "投毒1：签名里的根被改 → 判红")
    h2 = dict(head); h2["size"] = 13
    chk(verify_sig(h2, sig) != [], "投毒2：树头 size 被改（重放旧签名）→ 判红")
    t = dict(sig); t["public_key_hex"] = kb["public_key_hex"]
    chk(verify_sig(head, t) != [], "投毒3：换公钥冒充 → 判红")
    t = dict(sig); t["signature_b64"] = b64e(b"x" * 64)
    chk(verify_sig(head, t) != [], "投毒4：签名串随机替换 → 判红")
    chk(verify_sig(head, {"size": 12, "root": head["root"]}) != [], "投毒5：缺字段的签名 → 判红")
    chk(len(ka["public_key_hex"]) == 64 and ka["public_key_hex"] != kb["public_key_hex"],
        "两把钥匙各自独立（64 位 hex 公钥）")
    print("自测结论：%d/%d 通过" % (ok, total))
    return 0 if ok == total else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", nargs="?", choices=["keygen", "sign", "verify"])
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--out"); ap.add_argument("--head"); ap.add_argument("--key")
    ap.add_argument("--sig"); ap.add_argument("--name", default="witness")
    ap.add_argument("--at", default="")
    a = ap.parse_args()
    if a.selftest or not a.cmd:
        return selftest()
    if a.cmd == "keygen":
        k = keygen(a.name)
        json.dump(k, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        print("pubkey=%s… 私钥留在 %s（别外发）" % (k["public_key_hex"][:16], a.out))
        return 0
    if a.cmd == "sign":
        head = json.load(open(a.head, encoding="utf-8"))
        key = json.load(open(a.key, encoding="utf-8"))
        s = sign_head(head, key, a.at or "2026-12-02")
        json.dump(s, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        print("signed size=%s root=%s…" % (s["size"], s["root"][:16]))
        return 0
    if a.cmd == "verify":
        head = json.load(open(a.head, encoding="utf-8"))
        sig = json.load(open(a.sig, encoding="utf-8"))
        v = verify_sig(head, sig)
        print("witness=%s verify=%s" % (sig.get("witness_name"), "FAIL" if v else "OK"))
        for x in v:
            print(" - " + x)
        return 1 if v else 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
