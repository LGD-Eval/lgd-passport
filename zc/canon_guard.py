"""zc/canon-v1 规范 JSON 的严格性判据（C1–C5）

依据 draft-moore-scitt-ciris-ceg-04（CIRIS CEG）的几条硬规矩：
  "Every array inside refs is a set, and a set out of order is refused."
  "An empty refs is refused: absence is its one encoding."
  "no float or null"
  "Waiting never becomes Valid by default and is never counted."

其中前三句是**编码层**的判据：不是我方新发明，是别人已经踩出来的坑。
我方此前的 canonical JSON 约定只写了"键排序、无空格、hex 小写"，
没写"空集与缺字段必须区分""不许浮点""集合乱序即拒"——这三条漏着。
"""
from __future__ import annotations
import argparse
import json
import re

PROFILE = "zc/canon-v1"
FLOAT_LIT = re.compile(r"(?<![\w.\"-])-?\d+\.\d+(?:[eE][+-]?\d+)?")
EXP_LIT = re.compile(r"(?<![\w.\"-])-?\d+[eE][+-]?\d+")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
NULL_TOK = re.compile(r":\s*null|\[\s*null|,\s*null")


def canon(o) -> bytes:
    return json.dumps(o, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def check(text: str, spec: dict | None = None) -> dict:
    spec = spec or {}
    set_keys = set(spec.get("set_keys") or [])
    reasons, problems = [], []
    try:
        doc = json.loads(text)
    except Exception as e:
        # 不可解析 ≠ 判定为否。给不出结论就是给不出结论：
        # 依 P10 "HALT, with no epistemic verdict" 与 CEG 的 HALT/REJECT 之分，
        # 这里必须是 Unestablished，不许写成 Failed（那等于"我看懂了并判它错"）。
        return {"profile": PROFILE, "aggregate": "Unestablished", "reasons": ["PARSE_ERROR"],
                "problems": [f"C1 不可解析（HALT，不给结论）: {e}"]}

    # C1 不许 null：缺就是缺，null 不许顶替
    if NULL_TOK.search(text):
        problems.append("C1 出现 null：缺席只能由缺字段表达")
        reasons.append("NULL_PRESENT")

    # C2 不许浮点：跨语言序列化不一致，canonical 会裂
    if FLOAT_LIT.search(text) or EXP_LIT.search(text):
        problems.append("C2 出现浮点字面量：canonical JSON 不许浮点")
        reasons.append("FLOAT_PRESENT")

    # C3/C4 声明为集合的数组：非空、有序、无重复
    def walk(o, path=""):
        if isinstance(o, dict):
            for k, v in o.items():
                p = f"{path}.{k}" if path else k
                if k in set_keys:
                    if not isinstance(v, list) or not v:
                        problems.append(f"C4 {p} 为空集合：空不等于没有，缺字段才是没有")
                        reasons.append("EMPTY_SET")
                    else:
                        items = [canon(x) for x in v]
                        if items != sorted(items):
                            problems.append(f"C3 {p} 集合未按规范序：乱序即拒")
                            reasons.append("SET_UNORDERED")
                        if len(set(items)) != len(items):
                            problems.append(f"C3 {p} 集合有重复元素")
                            reasons.append("SET_DUPLICATE")
                walk(v, p)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, f"{path}[{i}]")

    walk(doc)

    # C6 canonicalization 版本门（P1-3）
    # 依据：`draft-moore-scitt-ciris-ceg-04` §4.1「验签名必须验收到的字节，不验重编码」——
    # 一个 canonicalization 标识失效（缺席/未知/已撤）时，"同一份规范 JSON"就不再唯一，
    # 此时任何"摘要一致"的结论都建立在一个不再成立的约定上。故 fail closed。
    CURRENT_VER = {"jcs-v1", "jcs-v2"}
    REVOKED_VER = {"jcs-n", "jcs-0"}
    ver = doc.get("canonicalization_id") if isinstance(doc, dict) else None
    if ver is None:
        if spec.get("require_version"):
            problems.append("C6 缺 canonicalization_id：声明了版本要求却没有，拒")
            reasons.append("CANON_VERSION_ABSENT")
    elif not isinstance(ver, str):
        problems.append("C6 canonicalization_id 不是字符串：拒")
        reasons.append("CANON_VERSION_ABSENT")
    elif ver in REVOKED_VER:
        problems.append(f"C6 canonicalization_id={ver} 已撤：拒")
        reasons.append("CANON_VERSION_REVOKED")
    elif ver not in CURRENT_VER:
        problems.append(f"C6 canonicalization_id={ver} 未登记：拒")
        reasons.append("CANON_VERSION_UNKNOWN")

    # C5 hex 承诺字段：64 位小写
    def hexwalk(o, path=""):
        if isinstance(o, dict):
            for k, v in o.items():
                p = f"{path}.{k}" if path else k
                if (k.endswith("_sha256") or k.endswith("_hex")) and isinstance(v, str):
                    if not HEX64.match(v) and k != "pubkey_hex":
                        problems.append(f"C5 {p} 非 64 位小写 hex")
                        reasons.append("HEX_MALFORMED")
                hexwalk(v, p)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                hexwalk(v, f"{path}[{i}]")

    hexwalk(doc)
    agg = "Failed" if reasons else "Passed"
    return {"profile": PROFILE, "aggregate": agg, "reasons": sorted(set(reasons)),
            "problems": problems,
            "canon_sha256": __import__("hashlib").sha256(canon(doc)).hexdigest()}


def selftest() -> int:
    good = '{"edges":[{"from":"a","to":"b"}],"statements":[{"id":"s1"}],"x_sha256":"%s"}' % ("a" * 64)
    cases = [
        ("C 合规", good, {"set_keys": ["edges", "statements"]}, "Passed", []),
        ("C1 null", '{"edges":[{"from":"a","to":null}]}', {"set_keys": ["edges"]}, "Failed", ["NULL_PRESENT"]),
        ("C2 浮点", '{"edges":[{"w":1.0}]}', {"set_keys": ["edges"]}, "Failed", ["FLOAT_PRESENT"]),
        ("C3 乱序集合", '{"edges":[{"from":"b"},{"from":"a"}]}', {"set_keys": ["edges"]}, "Failed", ["SET_UNORDERED"]),
        ("C4 空集合", '{"edges":[]}', {"set_keys": ["edges"]}, "Failed", ["EMPTY_SET"]),
        ("C5 hex", '{"x_sha256":"ABC"}', {}, "Failed", ["HEX_MALFORMED"]),
        ("C3 重复", '{"edges":[{"from":"a"},{"from":"a"}]}', {"set_keys": ["edges"]}, "Failed", ["SET_DUPLICATE"]),
    ]
    bad = 0
    for name, t, spec, exp, exp_r in cases:
        r = check(t, spec)
        ok = r["aggregate"] == exp and set(exp_r) <= set(r["reasons"])
        bad += 0 if ok else 1
        print(f"[{'PASS' if ok else 'FAIL'}] {name:12s} {r['aggregate']:7s} {r['reasons']}")
    print(f"canon_guard {len(cases)-bad}/{len(cases)}")
    return 1 if bad else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--text")
    a = ap.parse_args()
    if a.selftest:
        raise SystemExit(selftest())
    if a.text:
        print(json.dumps(check(open(a.text, encoding="utf-8").read()), ensure_ascii=False, indent=1))
