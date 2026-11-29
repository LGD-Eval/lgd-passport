# -*- coding: utf-8 -*-
"""把"同一批语料 + 两套独立判器 + 期望结论"打成一个外人可直接取回的包。

打包集合不是"zc 目录全收"，而是从 conformance_run.py 出发解析 import 的**闭包**
——少一个模块包就在别人机器上跑不起来，多收一堆脚本又会让包变大且边界不清。

包内只用标准库（Python 3.11+ / Node 18+），不依赖 pip 装包、不联网。
产物：zip + 同名 .sha256 + 包内 MANIFEST.sha256 + expectations.json。

用法：python zc/build_conformance_bundle.py [--out PATH] [--list]
"""
import ast, hashlib, json, pathlib, sys, zipfile

REPO = pathlib.Path(__file__).resolve().parent.parent
ZC = REPO / "zc"
CONF = ZC / "conformance"
JS = ZC / "conformance_js"
EXPECT_SRC = ZC / "out" / "run_all_py.json"
ROOTS = [ZC, ZC / "v2_candidates", REPO / "src"]
ENTRY = "conformance_run"  # 模块名，不带 .py
STD = set(sys.stdlib_module_names)

README = """# conformance bundle · 106 案例（两套独立判器 + 期望结论）

这个包的目的只有一个：让**任何人**在一台没装本项目的机器上，跑同一批语料，
用自己的实现对照 `expectations.json` 里的期望结论。

## 跑法

Python 侧（只用标准库，Python ≥ 3.11）：

    python conformance_run.py --dir conformance --json out_py.json

Node 侧（只用 node:crypto，Node ≥ 18，无 npm 依赖）：

    node conformance_js/verify.mjs --dir conformance --json out_js.json

两侧 JSON 里都有 `rows`（逐例 id + ok）与 `passed/total`。

## 判定口径

- 条数相等、**逐例 id 序列完全相同**、**每条 ok 与 expectations.json 相同**，三条都成立才算 MATCH；
- 只比条数不算通过：条数相同但第 3 与第 9 条互换结论，也属于分歧。

## 负控

把任一条 `expect` 改掉后再跑，必须变红。改 `expect` 仍全绿，说明判器没真读到 expect，这个包不算数。

## 边界

- 两侧判器是**同一作者**的两份代码：消除的是"单一实现的自身 bug"，**不消除"规则本身想错"**；
- 本包证明的是**实现自洽 + 语料可独立复算**，不是协议互认，也不是第三方实测；
- 只有别人取回本包跑出的回执才算外人实测；包内期望结论只代表作者当时的判定。
"""


def find_mod(name):
    for r in ROOTS:
        base = r.joinpath(*name.split("."))
        if base.with_suffix(".py").is_file():
            return base.with_suffix(".py")
        if (base / "__init__.py").is_file():
            return base
    return None


def imports_of(path):
    t = ast.parse(path.read_text(encoding="utf-8"))
    out = []
    for n in ast.walk(t):
        if isinstance(n, ast.Import):
            out += [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            out.append(n.module)
    return out


def closure():
    """从 ENTRY 出发收集依赖闭包；包（有 __init__.py）则收整目录。"""
    seen, todo, files = set(), [ENTRY], []
    while todo:
        name = todo.pop()
        top = name.split(".")[0]
        if top in STD or name in seen:
            continue
        seen.add(name)
        p = find_mod(name)
        if p is None:
            if "." in name:
                continue
            print("  [缺] %s（不在 %s 中，跳过）" % (name, [str(r) for r in ROOTS]))
            continue
        if p.is_dir():
            for f in sorted(p.rglob("*.py")):
                files.append(f)
                todo += imports_of(f)
                seen.add(f.stem)
        else:
            files.append(p)
            todo += imports_of(p)
    return files


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def main():
    out = pathlib.Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv \
        else (REPO / "out" / "conformance_bundle.zip")
    out.parent.mkdir(parents=True, exist_ok=True)

    dep_files = closure()
    # 平铺到根目录：同名冲突要暴露，不能静默覆盖
    names = {}
    keep = []
    for f in dep_files:
        if f.name in names:
            print("  [冲突] %s：%s 与 %s，保留后者，前者不收" % (f.name, names[f.name], f))
        names[f.name] = str(f)
        keep.append(f)

    cases = sorted(p.name for p in CONF.glob("*.json"))
    exp = json.loads(EXPECT_SRC.read_text(encoding="utf-8"))
    rows = exp.get("rows") or []
    if not rows:
        print("没有 run_all_py.json 的 rows，先跑 python zc/run_all.py")
        return 2

    expectations = {
        "manifest": "conformance-expectations", "version": 1,
        "side": "python(conformance_run.py)", "cases": len(rows),
        "criteria": "条数相等 + 逐例 id 序列相同 + 每条 ok 相同",
        "rows": [{"id": r.get("id"), "ok": bool(r.get("ok"))} for r in rows],
    }

    if "--list" in sys.argv:
        for f in keep:
            print("  dep", f)
        print("cases", len(cases), "| rows", len(rows))
        return 0

    files = [(CONF / p, "conformance/" + p) for p in cases]
    files += [(f, f.name) for f in keep]
    files += [(p, "conformance_js/" + p.name) for p in sorted(JS.glob("*.mjs"))]

    manifest_lines = ["expectations.json " + sha256_bytes(
        json.dumps(expectations, ensure_ascii=False, indent=1).encode("utf-8"))]

    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.md", README)
        z.writestr("expectations.json", json.dumps(expectations, ensure_ascii=False, indent=1))
        for src, arc in files:
            z.write(src, arc)
            manifest_lines.append("%s %s" % (arc, hashlib.sha256(src.read_bytes()).hexdigest()))
        z.writestr("MANIFEST.sha256", "\n".join(manifest_lines) + "\n")

    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    (out.with_suffix(out.suffix + ".sha256")).write_text(digest + "  " + out.name + "\n", encoding="utf-8")
    print("bundle   %s" % out)
    print("bytes    %d" % out.stat().st_size)
    print("entries  %d（语料 %d + 依赖 %d + mjs %d + 3 件说明/期望/清单）"
          % (len(files) + 3, len(cases), len(keep), len(list(JS.glob('*.mjs')))))
    print("cases    %d" % len(rows))
    print("sha256   %s" % digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
