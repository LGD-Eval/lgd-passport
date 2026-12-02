# -*- coding: utf-8 -*-
"""outsider_intake.py —— 把「外人交回来的东西」变成可被 G5/S9 检验的候选件

为什么要有这个：G5 卡的不是「有没有文件」，而是「这份文件是不是与我没有关系的人跑的」。
以前这一步靠我手工摆字段，等于把判据写在我脑子里。这个脚本把判据搬到代码里，
让「收件」变成一次可复算的检查，而不是一次人情往来。

它只做**预检**，不代替评审机上的判器；输出的 `external_<id>.json` 是候选件，
最终是否入台账由判器决定。

目录约定（外人交回来的一个包 = 一个目录）：
  <pack>/
    who.json        身份与关系声明（必填）
    files/          他产出的产物（可多个）
    sig.json        可选，Ed25519 签名（pubkey / sig / msg）

判据（转写自判器文档里的 S9 条款，本机无法重新读取判器源码，故此处只做预检）：
  I1 runner 非空，且不在 owner 三账号内
  I2 evidence_class 非 self-run；relationship ∈ {none, unrelated, no-relation}；
     relationship_source 以 http 开头
  I3 run_date 形如 20xx-xx-xx；host 非空
  I4 who.json 声明的每个文件的 sha256 与 files/ 里实际文件一致（前 16 位或全 64 位均可）
  I5 有 sig.json 时验签必须通过；没签名不算错，但要如实记 signature="absent"

用法：
  python outsider_intake.py --pack <dir> --id OUT-EXTERNAL-01 [--out external_01.json]
  python outsider_intake.py --selftest
"""
import json, os, sys, re, hashlib, argparse, tempfile, shutil

OWNER_ACCOUNTS = ("zhaoxinghua09-cell", "LGD-Eval", "stevenzhao07")
REL_OK = ("none", "unrelated", "no-relation")


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def check(pack):
    reasons = []
    who_p = os.path.join(pack, "who.json")
    if not os.path.isfile(who_p):
        return None, ["I0 缺 who.json"]
    who = json.loads(open(who_p, encoding="utf-8").read())

    runner = (who.get("runner") or "").strip()
    if not runner:
        reasons.append("I1 runner 为空")
    if any(o.lower() == runner.lower() for o in OWNER_ACCOUNTS):
        reasons.append("I1 runner 属于 owner 账号：%s" % runner)
    blob = json.dumps(who, ensure_ascii=False).lower()
    for o in OWNER_ACCOUNTS:
        if o.lower() in blob and o.lower() != runner.lower():
            reasons.append("I1 声明里出现 owner 账号：%s" % o)

    ec = (who.get("evidence_class") or "").strip()
    if ec == "self-run" or not ec:
        reasons.append("I2 evidence_class 不能为空或 self-run（现为 %r）" % ec)
    rel = (who.get("relationship") or "").strip()
    if rel not in REL_OK:
        reasons.append("I2 relationship 不在允许集合：%r" % rel)
    src = (who.get("relationship_source") or "").strip()
    if not src.lower().startswith("http"):
        reasons.append("I2 relationship_source 必须以 http 开头（现为 %r）" % src)

    rd = (who.get("run_date") or "").strip()
    if not re.match(r"^20\d\d-\d\d-\d\d$", rd):
        reasons.append("I3 run_date 形状不对：%r" % rd)
    host = (who.get("host") or "").strip()
    if not host:
        reasons.append("I3 host 为空")

    items = []
    declared = who.get("files") or []
    if isinstance(declared, dict):
        declared = [{"name": k, "sha256": v} for k, v in declared.items()]
    declared = [d for d in declared if isinstance(d, dict)]
    if not declared:
        reasons.append("I4 未声明任何产物")
    for d in declared:
        name = d.get("name")
        want = (d.get("sha256") or "").lower()
        fp = os.path.join(pack, "files", name or "")
        if not name or not os.path.isfile(fp):
            reasons.append("I4 缺文件 %r" % name)
            continue
        got = sha256(fp)
        if not want:
            reasons.append("I4 %s 未给 sha256" % name)
            continue
        ok = got.startswith(want) if len(want) in (16, 64) else False
        if not ok:
            reasons.append("I4 %s 哈希不符（声明 %s，实算 %s）" % (name, want[:16], got[:16]))
        else:
            items.append({"name": name, "sha256_16": got[:16], "bytes": os.path.getsize(fp)})

    sig_state = "absent"
    sig_p = os.path.join(pack, "sig.json")
    if os.path.isfile(sig_p):
        import base64
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            s = json.loads(open(sig_p, encoding="utf-8").read())
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(s["pubkey"]))
            pub.verify(base64.b64decode(s["sig"]), s["msg"].encode())
            sig_state = "verified"
        except Exception as e:  # 验签失败一律红，不降级
            sig_state = "invalid"
            reasons.append("I5 验签失败：%s" % type(e).__name__)

    rec = {
        "gate_hint": "G5 / S9",
        "run_by": runner,
        "runner": runner,
        "operator": runner,
        "evidence_class": ec,
        "relationship": rel,
        "relationship_source": src,
        "run_date": rd,
        "host": host,
        "items": len(items),
        "files": items,
        "signature": sig_state,
        "intake_precheck": "ACCEPT_CANDIDATE" if not reasons else "REFUSE",
        "note": "本文件为收件预检产物；是否满足 G5 由评审机判器决定。",
    }
    return rec, reasons


def selftest():
    tmp = tempfile.mkdtemp()
    good = total = 0

    def make(name, **over):
        d = os.path.join(tmp, name)
        os.makedirs(os.path.join(d, "files"), exist_ok=True)
        open(os.path.join(d, "files", "run.log"), "w").write("ok\n")
        who = {"runner": "外部甲", "evidence_class": "third-party", "relationship": "none",
               "relationship_source": "https://example.org/who", "run_date": "2026-12-02",
               "host": "unknown host",
               "files": [{"name": "run.log", "sha256": sha256(os.path.join(d, "files", "run.log"))}]}
        who.update(over)
        open(os.path.join(d, "who.json"), "w", encoding="utf-8").write(json.dumps(who, ensure_ascii=False))
        return d

    cases = [
        ("合格包应过", make("a"), True),
        ("runner 是我", make("b", runner="zhaoxinghua09-cell"), False),
        ("自称第三方仍是 self-run", make("c", evidence_class="self-run"), False),
        ("关系来源不是 URL", make("d", relationship_source="口头说的"), False),
        ("日期形状错", make("e", run_date="2026/12/02"), False),
    ]
    for label, d, want in cases:
        _, rs = check(d)
        got = not rs
        total += 1
        good += 1 if got == want else 0
        print("%-26s want=%-5s got=%-5s %s" % (label, "PASS" if want else "REFUSE",
                                               "PASS" if got else "REFUSE", "OK" if got == want else "FAIL"))

    # 篡改哈希
    d = make("f")
    who = json.loads(open(os.path.join(d, "who.json")).read())
    who["files"][0]["sha256"] = "0" * 64
    open(os.path.join(d, "who.json"), "w").write(json.dumps(who, ensure_ascii=False))
    _, rs = check(d)
    total += 1
    got = not rs
    good += 1 if not got else 0
    print("%-26s want=REFUSE got=%-5s %s" % ("改哈希", "PASS" if got else "REFUSE", "OK" if not got else "FAIL"))

    # 签名两例：真签过、签后被改
    try:
        import base64
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.generate()
        pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        d = make("g")
        msg = "run.log:" + json.loads(open(os.path.join(d, "who.json")).read())["files"][0]["sha256"][:16]
        sig = key.sign(msg.encode())
        open(os.path.join(d, "sig.json"), "w").write(json.dumps({
            "pubkey": base64.b64encode(pub).decode(), "sig": base64.b64encode(sig).decode(), "msg": msg}))
        rec, rs = check(d)
        total += 1
        got = (not rs) and rec["signature"] == "verified"
        good += 1 if got else 0
        print("%-26s want=verified got=%-5s %s" % ("真签名", rec["signature"] if rec else "?", "OK" if got else "FAIL"))

        s2 = json.loads(open(os.path.join(d, "sig.json")).read())
        s2["msg"] = s2["msg"] + "x"
        open(os.path.join(d, "sig.json"), "w").write(json.dumps(s2))
        _, rs2 = check(d)
        total += 1
        got2 = bool(rs2)
        good += 1 if got2 else 0
        print("%-26s want=REFUSE got=%-5s %s" % ("签名后再改内容", "REFUSE" if got2 else "PASS", "OK" if got2 else "FAIL"))
    except ImportError:
        print("skip 签名两例（无 cryptography）")

    shutil.rmtree(tmp, ignore_errors=True)
    print("SELFTEST %d/%d" % (good, total))
    return 0 if good == total else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pack")
    ap.add_argument("--id")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    rec, rs = check(a.pack)
    if rec is not None:
        rec["id"] = a.id
    print(json.dumps({"id": a.id, "verdict": "ACCEPT_CANDIDATE" if not rs else "REFUSE",
                      "reasons": rs}, ensure_ascii=False, indent=2))
    if a.out and rec is not None:
        open(a.out, "w", encoding="utf-8").write(json.dumps(rec, ensure_ascii=False, indent=2))
        print("written", a.out)
    sys.exit(0 if not rs else 1)


if __name__ == "__main__":
    main()
