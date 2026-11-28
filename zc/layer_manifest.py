# -*- coding: utf-8 -*-
"""层归属清单：把 selftest 的每条用例归到"由哪一层判"，并断言没有空层。
对齐 APS 一致性套件的纪律：某层没有用例 / 没有结果 → 不得默认过，应判失败。
本脚本只读源码、只出清单，不改任何判定。

用法：python zc/layer_manifest.py [--json out.json]
退出码：0 = 清单自洽（每条有层、每层 ≥1 条、每个负控有期望码或理由）
"""
import ast, json, pathlib, re, sys

REPO = pathlib.Path(__file__).resolve().parent.parent
SRC = REPO / "src" / "lgd_passport" / "__init__.py"

# 层定义：谁负责拒
LAYERS = {
    "L-STRUCT": "结构与编码（JCS 规范化、字段必填、typ 检查、指纹计算）",
    "L-CRYPTO": "密码学（签名、密钥、篡改后完整性）",
    "L-PASSPORT": "护照本身（过期、iat 未来、签发方信任根）",
    "L-CHAIN": "委派链（逐跳单调、root_jti 锚定、链末主体）",
    "L-REQUEST": "请求绑定（content-digest、方法/URI、签名覆盖、新鲜度窗口）",
    "L-STATE": "运行期状态（撤销清单、状态列表位）",
}
FN_LAYER = {
    "jcs": "L-STRUCT", "jwk_thumbprint": "L-STRUCT", "jwt_decode": "L-STRUCT",
    "jwt_sig_only": "L-CRYPTO", "verify_passport": "L-PASSPORT",
    "verify_chain": "L-CHAIN", "verify_request": "L-REQUEST",
    "check_revoked": "L-STATE", "verify_status_list": "L-STATE",
    "status_list_check": "L-STATE", "verify_revocation_list": "L-STATE",
}
NAME_HINTS = [
    ("篡改", "L-CRYPTO"), ("签名", "L-CRYPTO"), ("指纹", "L-CRYPTO"), ("冒充", "L-CRYPTO"),
    ("过期", "L-PASSPORT"), ("iat", "L-PASSPORT"), ("信任根", "L-PASSPORT"),
    ("扩权", "L-CHAIN"), ("root_jti", "L-CHAIN"), ("链", "L-CHAIN"),
    ("content-digest", "L-REQUEST"), ("新鲜度", "L-REQUEST"), ("窗口", "L-REQUEST"),
    ("撤销", "L-STATE"), ("状态列表", "L-STATE"),
    ("JCS", "L-STRUCT"), ("字段", "L-STRUCT"), ("规范化", "L-STRUCT"), ("typ", "L-STRUCT"),
]


def calls_in(node):
    out = []
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.id if isinstance(f, ast.Name) else getattr(f, "attr", None)
            if name:
                out.append(name)
    return out


def main():
    tree = ast.parse(SRC.read_text(encoding="utf-8"))
    rows = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Name) and f.id == "case"):
            continue
        if not node.args:
            continue
        name = node.args[0].value if isinstance(node.args[0], ast.Constant) else None
        if not isinstance(name, str):
            continue
        expect = None
        for kw in node.keywords:
            if kw.arg == "expect_reject" and isinstance(kw.value, ast.Constant):
                expect = kw.value.value
        # 前三个位置参数：name, fn, expect_reject
        if expect is None and len(node.args) >= 3 and isinstance(node.args[2], ast.Constant):
            expect = node.args[2].value
        code = next((kw.value.value for kw in node.keywords
                     if kw.arg == "code" and isinstance(kw.value, ast.Constant)), None)
        want = next((kw.value.value for kw in node.keywords
                     if kw.arg == "want" and isinstance(kw.value, ast.Constant)), None)

        fn_names = calls_in(node.args[1]) if len(node.args) > 1 else []
        layer = next((FN_LAYER[x] for x in fn_names if x in FN_LAYER), None)
        if not layer:
            layer = next((L for hint, L in NAME_HINTS if hint in name), None)
        if not layer:
            layer = "L-REQUEST" if "verify_request" in fn_names else "L-STRUCT"
        rows.append({"name": name, "expect_reject": bool(expect), "code": code,
                     "want": want, "layer": layer,
                     "via": sorted({x for x in fn_names if x in FN_LAYER})})

    # 若给了最近一次 selftest 的结构化输出，就把"实际拒绝码"并进清单：
    # 源码里只有 3 条负控声明了期望码，其余只能靠观测——如实区分，不假装都声明过。
    obs = {}
    obs_layer = {}
    if "--codes" in sys.argv:
        cf = pathlib.Path(sys.argv[sys.argv.index("--codes") + 1])
        if cf.is_file():
            raw = cf.read_text(encoding="utf-8", errors="replace")
            i = raw.find("{")
            data, _ = json.JSONDecoder().raw_decode(raw[i:]) if i >= 0 else ({}, 0)
            for c in data.get("cases", []):
                m = re.search(r"如期拒绝\[([A-Z_]+)\]", c.get("detail") or "")
                if m:
                    obs[c["name"]] = m.group(1)
                if c.get("layer"):
                    obs_layer[c["name"]] = c["layer"]
    # 声明层优先（运行时 rows 里的 layer=），AST 推断值保留做对照
    mism = []
    for r in rows:
        r["layer_inferred"] = r["layer"]
        decl = obs_layer.get(r["name"])
        r["layer_declared"] = decl
        if decl:
            r["layer"] = decl
            if decl != r["layer_inferred"]:
                mism.append("%s：声明 %s，AST 推断 %s" % (r["name"], decl, r["layer_inferred"]))
        r["layer_source"] = "declared" if decl else "inferred"

    per = {k: [r for r in rows if r["layer"] == k] for k in LAYERS}
    negs = [r for r in rows if r["expect_reject"]]
    for r in negs:
        r["observed_code"] = obs.get(r["name"])
        r["code_source"] = ("declared" if r["code"] else ("observed" if r["observed_code"] else None))

    fails = []
    for k in LAYERS:
        if not per[k]:
            fails.append("空层：%s 无用例，按纪律不得默认通过" % k)
        if not [r for r in per[k] if r["expect_reject"]]:
            fails.append("层内无负控：%s 只有正向用例，无法证明该层会拒" % k)
    for r in negs:
        if not r["code"] and not r["want"] and not r["observed_code"]:
            fails.append("负控既无声明码也无观测码：%s" % r["name"])

    declared = len([r for r in negs if r["code"]])
    observed_only = len([r for r in negs if not r["code"] and r["observed_code"]])
    layer_declared = len([r for r in rows if r.get("layer_source") == "declared"])
    payload = {
        "manifest": "selftest-layers", "version": 2,
        "layers": LAYERS,
        "codes_source": ("selftest_rows" if obs else "declared-only"),
        "negatives": len(negs), "declared_code": declared, "observed_only": observed_only,
        "layer_declared": layer_declared, "layer_inferred_only": len(rows) - layer_declared,
        "inferred_mismatch": mism,
        "counts": {k: {"total": len(per[k]), "negatives": len([r for r in per[k] if r["expect_reject"]])}
                   for k in LAYERS},
        "rows": rows, "problems": fails,
        "verdict": "LAYERS-OK %d 条 / %d 层（负控 %d：声明码 %d，仅观测码 %d）"
                   % (len(rows), len(LAYERS), len(negs), declared, observed_only)
                   if not fails else "LAYERS-FAIL %d 项" % len(fails),
    }
    if "--json" in sys.argv:
        pathlib.Path(sys.argv[sys.argv.index("--json") + 1]).write_text(
            json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    for k in LAYERS:
        c = payload["counts"][k]
        print("%-10s total=%-3d neg=%-3d %s" % (k, c["total"], c["negatives"], LAYERS[k]))
    for p in fails:
        print("PROBLEM", p)
    print(payload["verdict"])
    print("声明的期望码 %d 条；只有观测码 %d 条（这些负控只判'拒了'，未源码声明'为什么拒'）" % (declared, observed_only))
    print("层由用例自己声明 %d 条 / 靠 AST 推断 %d 条；声明与推断不一致 %d 条"
          % (layer_declared, len(rows) - layer_declared, len(mism)))
    for x in mism:
        print("  DIFF", x)
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
