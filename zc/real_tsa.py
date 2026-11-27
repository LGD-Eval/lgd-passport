"""real_tsa.py —— 取一枚真的 RFC 3161 时间戳，自己验它，交回 zc/time-v1

为什么不用现成库验签：`rfc3161ng.check_timestamp` 只按 PKCS#1 v1.5 验，
而 FreeTSA 2026-03 之后改用 ECDSA P-384 —— 用它会报"验签失败"，但那不是 token 的问题。
所以这里自己解析 CMS、自己验 ECDSA。
"""
from __future__ import annotations
import argparse
import hashlib
import json
import pathlib

import rfc3161ng
from asn1crypto import cms, tsp
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding

TSA_URL = "https://freetsa.org/tsr"
TSA_CERT = "tsa.crt"


def make_payload(chain_sha256: str, run_time_commit: str) -> bytes:
    return json.dumps({"chain_sha256": chain_sha256, "run_time_commit": run_time_commit,
                       "profile": "zc/time-v1"}, sort_keys=True, separators=(",", ":")).encode()


def verify_token(tok: bytes, cert: x509.Certificate, payload: bytes) -> dict:
    ci = tsp.ContentInfo.load(tok)
    sd = ci["content"]
    if not isinstance(sd, cms.SignedData):
        sd = cms.SignedData.load(sd)
    eci = sd["encap_content_info"]
    c = eci["content"]
    tst = getattr(c, "parsed", None)
    if not isinstance(tst, tsp.TSTInfo):
        tst = tsp.TSTInfo.load(c.native if isinstance(c.native, bytes) else c.dump())
    tst_bytes = tst.dump()
    si = sd["signer_infos"][0]

    imprint = tst["message_imprint"]["hashed_message"].native.hex()
    gen_time = str(tst["gen_time"].native)
    serial = tst["serial_number"].native
    digest_name = si["digest_algorithm"]["algorithm"].native       # e.g. sha384
    sig_name = si["signature_algorithm"]["algorithm"].native       # e.g. ecdsa

    res = {"imprint": imprint, "gen_time": gen_time, "serial": serial,
           "digest_alg": digest_name, "sig_alg": sig_name, "signer": cert.subject.rfc4514_string()}

    # 1) 提交的字节与 token 里的 imprint 必须一致
    res["imprint_matches_payload"] = hashlib.sha256(payload).hexdigest() == imprint

    # 2) 有签名属性时，先核内容摘要，再按 SET OF 重新编码（CMS 把 [0] 隐式标签变 SET）
    attrs = si["signed_attrs"]
    if len(attrs):
        to_sign = attrs.dump()
        if to_sign[0] == 0xA0:
            to_sign = b"\x31" + to_sign[1:]
        md = None
        for a in attrs:
            if a["type"].native == "message_digest":
                md = a["values"][0].native
        hcls = getattr(hashes, digest_name.upper())
        content_digest = hashlib.new(digest_name, tst_bytes).digest()
        res["message_digest_matches"] = (md == content_digest)
    else:
        to_sign = tst_bytes
        res["message_digest_matches"] = None

    # 3) 验签：按算法分派，不再假定 RSA
    sig = bytes(si["signature"].native)
    pub = cert.public_key()
    hcls = getattr(hashes, digest_name.upper())
    try:
        if sig_name.startswith("ecdsa") or isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig, to_sign, ec.ECDSA(hcls()))
        elif sig_name.startswith("rsa") or isinstance(pub, type(pub)) and "rsa" in str(type(pub)).lower():
            pub.verify(sig, to_sign, padding.PKCS1v15(), hcls())
        else:
            res["signature_verified"] = None
            res["why"] = "未支持的签名算法: " + sig_name
        res.setdefault("signature_verified", True)
    except Exception as e:
        res["signature_verified"] = False
        res["why"] = f"{type(e).__name__}: {e}"
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", required=True)
    ap.add_argument("--rtc", required=True)
    ap.add_argument("--out", default="out")
    a = ap.parse_args()

    payload = make_payload(a.chain, a.rtc)
    outdir = pathlib.Path(a.out); outdir.mkdir(exist_ok=True)
    (outdir / "tsa_payload_20261127.json").write_bytes(payload)

    rt = rfc3161ng.RemoteTimestamper(TSA_URL, hashname="sha256", include_tsa_certificate=True)
    tok = rt.timestamp(data=payload)
    (outdir / "tsa_token_20261127.tsr").write_bytes(tok)

    cert = x509.load_pem_x509_certificate(pathlib.Path(TSA_CERT).read_bytes())
    v = verify_token(tok, cert, payload)

    ok = bool(v["imprint_matches_payload"]) and v["signature_verified"] is True and v["message_digest_matches"] in (True, None)
    rec = {
        "profile": "zc/time-v1",
        "anchor": {"kind": "rfc3161", "status": "confirmed" if ok else "pending",
                   "digest": v["imprint"], "issuer": "FreeTSA", "tsa_url": TSA_URL,
                   "gen_time": v["gen_time"], "serial": v["serial"],
                   "token_file": "out/tsa_token_20261127.tsr",
                   "payload_file": "out/tsa_payload_20261127.json"},
        "checks": {"imprint_matches_payload": v["imprint_matches_payload"],
                   "signature_verified": v["signature_verified"],
                   "message_digest_matches": v["message_digest_matches"],
                   "sig_alg": v["sig_alg"], "digest_alg": v["digest_alg"],
                   "signer": v["signer"],
                   "payload_carries_commitment": a.chain.encode() in payload and a.rtc.encode() in payload},
        "limits": ("token 绑定的是**提交给 TSA 的字节**；这些字节里含 chain_sha256 与 run_time_commit，"
                   "锚与证据之间因此有一条可复算的桥。它不证明该 ts 之外的任何事。"),
    }
    (outdir / "tsa_receipt_20261127.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1), encoding="utf-8")
    for k, val in rec["checks"].items():
        print(f"  {k}: {val}")
    print("gen_time:", v["gen_time"], "| serial:", v["serial"], "| imprint:", v["imprint"][:16] + "…")
    print("TSA", "OK" if ok else "FAIL")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
