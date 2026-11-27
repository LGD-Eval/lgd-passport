"""derivation_binding.py —— 派生绑定：把"派生"这件事说清楚（profile zc/derive-v1）

来历：第七遍判读 `draft-le-scitt-derived-subjects-01`。它把派生写成可核的东西：
「This profile fixes a binding encoding, SHA-256 derivation, Subject text syntax,
and a procedure for comparing a …」，并明写一句——
「Core derivation conformance alone does not establish source mapping」。
我方 `combine_graph.py` 的 `derived-from` 只比两个 statement 的聚合状态，
说不出"按什么规则派生"，等于默认"点了名就认"。

本件补三样，缺一不可：
  1. 派生域（domain）：不声明域，就无法判断两次派生是否同一个规则
  2. 绑定编码（encoding）：必须在封闭词表内，且**要能复算**
  3. 分离声明：conformance（按规则算对了）≠ mapping（确实映射到那个源）

规则 D1–D6：
  D1 domain 必填非空
  D2 encoding 在 {utf8-canonical-json, utf8-nfc, raw-bytes}
  D3 derived_sha256 必须等于 sha256(encode(domain, derived_subject)) —— 复算
  D4 给了 source_subject 时，source_sha256 同样要复算一致
  D5 conformance_passed 只证明"按规则算对"，不得据此声称 mapping_established
  D6 缺 source 时结论只能落 Unestablished，不许 Passed

用法：python derivation_binding.py --check d.json [--json] / --selftest / --demo
退出码：0 = 通过；2 = 拒；3 = 自检失败
"""
import argparse, hashlib, json, pathlib, sys, unicodedata

PROFILE = "zc/derive-v1"
ENCODINGS = {"utf8-canonical-json", "utf8-nfc", "raw-bytes"}


def _canon(o):
    return json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def encode(encoding, domain, subject):
    if encoding == "utf8-canonical-json":
        return _canon({"domain": domain, "subject": subject}).encode()
    if encoding == "utf8-nfc":
        return (domain + "\x1f" + unicodedata.normalize("NFC", subject)).encode()
    if encoding == "raw-bytes":
        return bytes(subject, "utf-8")
    raise ValueError("未知编码")


def expect(encoding, domain, subject):
    return hashlib.sha256(encode(encoding, domain, subject)).hexdigest()


def check(rec):
    d = rec.get("derivation") or {}
    errs, notes = [], []
    domain, enc = d.get("domain"), d.get("encoding")

    if not domain:
        errs.append({"rule": "D1", "msg": "未声明派生域，无法判断两次派生是否同一规则"})
    if enc not in ENCODINGS:
        errs.append({"rule": "D2", "msg": f"绑定编码不在封闭词表: {enc!r}"})
    if not d.get("derived_subject"):
        errs.append({"rule": "D3", "msg": "缺 derived_subject"})

    if domain and enc in ENCODINGS and d.get("derived_subject"):
        want = expect(enc, domain, d["derived_subject"])
        if d.get("derived_sha256") != want:
            errs.append({"rule": "D3", "msg": "derived_sha256 复算不符",
                         "declared": (d.get("derived_sha256") or "")[:16], "computed": want[:16]})

    src = d.get("source_subject")
    if src:
        if enc in ENCODINGS and domain:
            want = expect(enc, domain, src)
            if d.get("source_sha256") != want:
                errs.append({"rule": "D4", "msg": "source_sha256 复算不符",
                             "declared": (d.get("source_sha256") or "")[:16], "computed": want[:16]})
        else:
            errs.append({"rule": "D4", "msg": "有源主体但无域/编码，无法复算"})
    else:
        notes.append({"rule": "D6", "msg": "无 source_subject：结论只能是 Unestablished，不得 Passed"})

    if d.get("mapping_established") is True and d.get("conformance_passed") is True and not src:
        errs.append({"rule": "D5", "msg": "只有合规通过却声称映射成立（conformance ≠ mapping）"})
    if d.get("mapping_established") is True and d.get("conformance_passed") is not True:
        errs.append({"rule": "D5", "msg": "合规都没过却声称映射成立"})

    verdict = "REJECT" if errs else ("UNESTABLISHED" if not src else "OK")
    return {"profile": PROFILE, "verdict": verdict, "errors": errs, "notes": notes,
            "conformance_only": bool(d.get("conformance_passed")) and not d.get("mapping_established"),
            "limits": "本件只判派生绑定是否可复算一致；不判源主体本身的真实性"}


def _rec(domain="gate/v1", enc="utf8-canonical-json", dsub="gate:result:A", ssub=None,
         conform=True, mapping=False, bad_derived=False, bad_source=False):
    d = {"domain": domain, "encoding": enc, "derived_subject": dsub,
         "derived_sha256": expect(enc, domain, dsub) if enc in ENCODINGS and domain else "0" * 64}
    if bad_derived:
        d["derived_sha256"] = "1" * 64
    if ssub:
        d["source_subject"] = ssub
        d["source_sha256"] = expect(enc, domain, ssub) if enc in ENCODINGS and domain else "0" * 64
        if bad_source:
            d["source_sha256"] = "2" * 64
    if conform:
        d["conformance_passed"] = True
    if mapping:
        d["mapping_established"] = True
    return {"derivation": d}


def selftest():
    cases = [
        ("域+编码+可复算，且给源 → OK", _rec(ssub="asset:raw:A", mapping=True), "OK"),
        ("只合规、未声称映射 → OK（但 conformance_only 置真）", _rec(ssub="asset:raw:A"), "OK"),
        ("缺派生域 → REJECT（D1）", _rec(domain=""), "REJECT"),
        ("编码不在词表 → REJECT（D2）", _rec(enc="sha256-plain"), "REJECT"),
        ("derived_sha256 复算不符 → REJECT（D3）", _rec(bad_derived=True, ssub="asset:raw:A"), "REJECT"),
        ("source_sha256 复算不符 → REJECT（D4）", _rec(ssub="asset:raw:A", bad_source=True), "REJECT"),
        ("无源却声称映射成立 → REJECT（D5）", _rec(mapping=True), "REJECT"),
        ("无源 → UNESTABLISHED（不许 Passed，D6）", _rec(), "UNESTABLISHED"),
        ("utf8-nfc 编码口径复算一致 → OK", _rec(enc="utf8-nfc", ssub="x"), "OK"),
    ]
    ok = 0
    for name, rec, want in cases:
        got = check(rec)["verdict"]
        good = got == want
        print(("[PASS] " if good else "[FAIL] ") + f"{name} -> {got}（应 {want}）")
        ok += good
    total = len(cases)
    print(f"selftest {ok}/{total}")
    return 0 if ok == total else 3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check"); ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.check:
        ap.print_help(); return 1
    rec = json.loads(pathlib.Path(a.check).read_text(encoding="utf-8"))
    r = check(rec)
    print(json.dumps(r, ensure_ascii=False, indent=1))
    return 0 if r["verdict"] in ("OK", "UNESTABLISHED") else 2


if __name__ == "__main__":
    sys.exit(main())
