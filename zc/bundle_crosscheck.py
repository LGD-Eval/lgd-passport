# -*- coding: utf-8 -*-
"""同一件 A+B：从一个 zip 包里，用两套独立实现各判一遍，逐例比对。

为什么单独一个门：之前 A（匿名复现）与 B（第二实现重算）各自成立，却不是同一件。
本门把语料、两套判器、期望结论装进同一个包，再**从包里解压到临时目录**跑，
这样 A 与 B 落在同一份实体上，可被任何人重做。

判据（缺一即 FAIL）：
  A  Python 侧跑包内语料 → passed/total 全过，且 rows 与 expectations 逐例 id+ok 相同
  B  Node  侧跑同一语料 → passed/total 全过，且 rows 与 Python rows 逐例 id+ok 相同
  N  负控：把包内一条 expect 改掉后重跑，必须变红（否则判器没真读 expect）

边界：两套判器是同一作者的另一份代码；本门证"实现自洽 + 语料可独立复算"，
不是协议互认、不是第三方实测。

用法：python zc/bundle_crosscheck.py --zip <path> [--json out.json]
退出码：0 = BUNDLE-AB OK 3/3
"""
import hashlib, json, pathlib, shutil, subprocess, sys, tempfile, zipfile

REPO = pathlib.Path(__file__).resolve().parent.parent


def run(cmd, cwd, timeout=600):
    p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def rows_of(path):
    d = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    return [{"id": str(r.get("id")), "ok": bool(r.get("ok"))} for r in (d.get("rows") or [])], d


def main():
    if "--zip" not in sys.argv:
        print("用法：python zc/bundle_crosscheck.py --zip <path> [--json out.json]")
        return 2
    zp = pathlib.Path(sys.argv[sys.argv.index("--zip") + 1])
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="lgd_bundle_"))
    items = []
    try:
        with zipfile.ZipFile(zp) as z:
            z.extractall(tmp)
        # 包完整性：包内 MANIFEST 逐件核对（不信任解压结果）
        man_bad = []
        man = (tmp / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        for line in man:
            if not line.strip():
                continue
            name, digest = line.rsplit(" ", 1)
            p = tmp / name
            if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != digest:
                man_bad.append(name)
        items.append({"id": "P-包内清单", "ok": not man_bad, "checked": len(man), "bad": man_bad,
                      "note": "解压后逐件重算 sha256，与包内 MANIFEST 比对"})

        exp = json.loads((tmp / "expectations.json").read_text(encoding="utf-8"))
        exp_rows = exp["rows"]

        # A：Python 侧
        rc, out = run([sys.executable, "conformance_run.py", "--dir", "conformance", "--json", "out_py.json"], tmp)
        py_rows, pyj = rows_of(tmp / "out_py.json")
        a_ok = (rc == 0 and py_rows == exp_rows and pyj.get("passed") == pyj.get("total") == len(exp_rows))
        items.append({"id": "A-Python 侧", "ok": a_ok, "passed": pyj.get("passed"), "total": pyj.get("total"),
                      "rows_match_expect": py_rows == exp_rows, "notes": "从包里解压后跑，未用仓库内副本"})

        # B：Node 侧
        node = shutil.which("node") or shutil.which("node.exe")
        if not node:
            items.append({"id": "B-Node 侧", "ok": False, "notes": "找不到 node"})
        else:
            rc, out = run([node, str(tmp / "conformance_js" / "verify.mjs"),
                           "--dir", "conformance", "--json", "out_js.json"], tmp)
            js_rows, jsj = rows_of(tmp / "out_js.json")
            b_ok = (rc == 0 and js_rows == py_rows and jsj.get("passed") == jsj.get("total") == len(py_rows))
            items.append({"id": "B-Node 侧", "ok": b_ok, "passed": jsj.get("passed"), "total": jsj.get("total"),
                          "rows_match_python": js_rows == py_rows,
                          "first_diff": next(({"i": i, "py": p, "js": j} for i, (p, j)
                                              in enumerate(zip(py_rows, js_rows)) if p != j), None)})

        # N：负控——改一条 expect，必须变红
        ncase = None
        conf = tmp / "conformance"
        for f in sorted(conf.glob("*.json")):
            d = json.loads(f.read_text(encoding="utf-8"))
            cs = d if isinstance(d, list) else (d.get("cases") or d.get("rows") or [])
            for c in cs:
                if isinstance(c.get("expect"), dict) and "aggregate" in c["expect"]:
                    c["expect"]["aggregate"] = "NOT-THIS-VALUE"
                    ncase = (f, c.get("id"))
                    f.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
                    break
            if ncase:
                break
        if not ncase:
            items.append({"id": "N-负控", "ok": False, "notes": "语料里没找到可改的 aggregate 期望"})
        else:
            rc, out = run([sys.executable, "conformance_run.py", "--dir", "conformance", "--json", "out_neg.json"], tmp)
            negj = json.loads((tmp / "out_neg.json").read_text(encoding="utf-8")) if (tmp / "out_neg.json").is_file() else {}
            red = rc != 0 and negj.get("passed") != negj.get("total")
            items.append({"id": "N-负控", "ok": red, "case": ncase[1], "rc": rc,
                          "passed": negj.get("passed"), "total": negj.get("total"),
                          "notes": "改掉一条 expect 后期望必须变红"})
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    good = sum(1 for i in items if i["ok"])
    verdict = ("BUNDLE-AB OK %d/%d" % (good, len(items))) if good == len(items) \
        else ("BUNDLE-AB FAIL %d/%d" % (good, len(items)))
    payload = {
        "manifest": "bundle-crosscheck", "version": 1,
        "zip": str(zp), "zip_bytes": zp.stat().st_size,
        "zip_sha256": hashlib.sha256(zp.read_bytes()).hexdigest(),
        "boundary": "两套判器=同作者另一份代码；本门证实现自洽+语料可独立复算，不是协议互认，不是第三方实测",
        "executed_by": "我方（匿名态取回同一 zip 后执行）；不记作外人实测",
        "items": items, "verdict": verdict,
    }
    if "--json" in sys.argv:
        pathlib.Path(sys.argv[sys.argv.index("--json") + 1]).write_text(
            json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    for i in items:
        print("%-3s %-14s %s" % ("OK" if i["ok"] else "BAD", i["id"],
                                 {k: v for k, v in i.items() if k not in ("id", "ok", "note", "notes")}))
    print(verdict)
    return 0 if good == len(items) else 1


if __name__ == "__main__":
    sys.exit(main())
