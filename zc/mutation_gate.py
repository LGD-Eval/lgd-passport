# -*- coding: utf-8 -*-
"""变异门（最小版）：证明 selftest 本身会红，而不只是"跑一遍全绿"。
做法：把源码复制到临时目录，逐种变异，断言 selftest 因此失败；
未变异时断言 selftest 全绿且用例数不低于 MIN_CASES（防"偷偷减用例"换绿）。
任一变异"没让 selftest 变红"即判此门不合格。

用法：python zc/mutation_gate.py [--json out.json]
退出码：0 = MUTATION-GATE OK n/n
"""
import json, os, re, shutil, subprocess, sys, tempfile, pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
SRC = REPO / "src" / "lgd_passport" / "__init__.py"
MIN_CASES = 33  # 基线条数下限；加用例不必改，删用例会在此处被挡

MUTANTS = [
    ("M1-摘要不校", "if req.get(\"content-digest\") != digest_header(body):",
     "if False and req.get(\"content-digest\") != digest_header(body):",
     "'改实体'负控应失败（content-digest 不再比对）"),
    ("M2-新鲜度放宽", "MAX_FRESHNESS = 300", "MAX_FRESHNESS = 30000",
     "'窗口 600s > 300s'负控应失败"),
    ("M3-验签直通", "def verify_request(", "def verify_request(*a, **k):\n    return None\n\n\ndef _orig_verify_request(",
     "验签整体短路，12 项负控应失败"),
    ("M4-包涵恒真", "return set(child_scopes).issubset(set(parent_scopes))", "return True",
     "把 scope 包涵判定改成恒真（签发期与验证期同时失效），'扩权'负控应失败"),
    ("M5-请求越权不拦", "if not scope_covers(cur_scope, request_scope):",
     "if False and not scope_covers(cur_scope, request_scope):",
     "'请求越权'负控应失败（请求层单独一道，签发期不覆盖它）"),
    ("M6-错误码吞掉", "self.code = code", "self.code = \"X\"",
     "把所有拒绝码统一改写，凡带期望错误码的负控应因码不符而失败"),
    ("M7-撤销不查", "        if e in ids:", "        if False and e in ids:",
     "撤销清单命中不再拒绝，撤主体/撤根负控应失败"),
    ("M8-过期不拦", "    if int(body.get(\"exp\", 0)) <= now:",
     "    if False and int(body.get(\"exp\", 0)) <= now:",
     "过期令牌不再拒绝，所有过期类负控应失败"),
]


def run_selftest(py_src_root):
    env = dict(os.environ)
    env.pop("LP_DEBUG", None)
    code = ("import sys;sys.path.insert(0,%r);"
            "import lgd_passport as m;print('MODFILE '+m.__file__);"
            "sys.exit(m.main(['selftest']))") % str(py_src_root)
    p = subprocess.run([sys.executable, "-c", code],
                       capture_output=True, text=True, env=env, timeout=300,
                       cwd=str(pathlib.Path(tempfile.gettempdir())))
    out = p.stdout + p.stderr
    fails = len(re.findall(r"^FAIL", out, re.M))
    modline = next((l for l in out.splitlines() if l.startswith("MODFILE ")), "")
    return p.returncode, fails, ([l for l in out.strip().splitlines() if l.strip()][-1:] + [modline])


def build_tree(mutation=None):
    root = pathlib.Path(tempfile.mkdtemp(prefix="lp_mut_"))
    # 整包复制（含 __main__.py 与其它模块），否则 `python -m` 会在变异生效前就失败
    shutil.copytree(REPO / "src", root / "src")
    text = SRC.read_text(encoding="utf-8")
    if mutation:
        old, new = mutation
        if old not in text:
            shutil.rmtree(root, ignore_errors=True)
            raise SystemExit("变异点不存在：%r" % old)
        text = text.replace(old, new, 1)
    (root / "src" / "lgd_passport" / "__init__.py").write_text(text, encoding="utf-8")
    return root


def _baseline_ok(rc, fails, tail):
    """基线判据：退出 0、无 FAIL 行、输出里的 N/N 两数相等且 N ≥ MIN_CASES。"""
    if rc != 0 or fails != 0:
        return False
    m = re.search(r"RESULT: (\d+)/(\d+)", "".join(tail))
    if not m:
        return False
    a, b = int(m.group(1)), int(m.group(2))
    return a == b and b >= MIN_CASES


def main():
    results = []
    # 基线
    root = build_tree()
    rc, fails, tail = run_selftest(root / "src")
    results.append({"id": "M0-基线", "rc": rc, "fails": fails, "tail": tail,
                    "expected_red": False,
                    "red_ok": _baseline_ok(rc, fails, tail)})
    shutil.rmtree(root, ignore_errors=True)

    for name, old, new, note in MUTANTS:
        root = build_tree((old, new))
        rc, fails, tail = run_selftest(root / "src")
        # 变异生效判据：非 0 退出，或出现 FAIL 行（两者任一即"红了"）
        red = (rc != 0) or (fails > 0)
        results.append({"id": name, "rc": rc, "fails": fails, "tail": tail,
                        "expected_red": True, "red_ok": red, "note": note})
        shutil.rmtree(root, ignore_errors=True)

    ok = sum(1 for r in results if r["red_ok"])
    passed = ok == len(results)
    payload = {"gate": "mutation", "version": "minimal-4", "checked_at_epoch": int(__import__("time").time()),
               "baseline_ok": results[0]["red_ok"], "mutants": len(MUTANTS),
               "red_detected": sum(1 for r in results[1:] if r["red_ok"]),
               "results": results, "verdict": "MUTATION-GATE OK %d/%d" % (ok, len(results))}
    out_json = None
    if "--json" in sys.argv:
        out_json = sys.argv[sys.argv.index("--json") + 1]
        pathlib.Path(out_json).write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")

    for r in results:
        print("%-14s rc=%-3s fails=%-3s %s  %s" % (r["id"], r["rc"], r["fails"],
                                                   "OK " if r["red_ok"] else "BAD", r["tail"][0] if r["tail"] else ""))
    print(payload["verdict"])
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
