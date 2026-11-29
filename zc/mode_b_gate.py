# -*- coding: utf-8 -*-
"""Mode B 门：证明"同一批语料由第二套独立实现重算后结论一致"。
判据（三条，缺一即 FAIL）：
  1) run_all.py 双侧全量对跑 → 末行 VERDICT MATCH，且打印 CASE-LEVEL N/N agree；
  2) chain_crosscheck.mjs → 六层全 OK，且 node 与 py 的 chain_sha256 同值；
  3) outsider_js.mjs → X1–X6 全 OK，verdict ACCEPT。

边界：这里的"第二实现"是同一作者的另一份代码（Node），它消除"单一实现的自身 bug"，
不能消除"规则本身想错"，更不能算"外部第三方实测"。

用法：python zc/mode_b_gate.py [--json out.json]
退出码：0 = MODE-B OK 3/3
"""
import json, pathlib, re, subprocess, sys

REPO = pathlib.Path(__file__).resolve().parent.parent
ZC = REPO / "zc"
JS = ZC / "conformance_js"


def run(cmd, cwd):
    p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=900)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def main():
    items = []

    # 1) 双侧全量
    rc, out = run([sys.executable, "run_all.py"], ZC)
    m_agree = re.search(r"CASE-LEVEL (\d+)/(\d+) agree", out)
    m_sides = re.search(r"PY (\d+)/(\d+) \| JS (\d+)/(\d+)", out)
    ok = (rc == 0 and "VERDICT MATCH" in out and m_agree
          and m_agree.group(1) == m_agree.group(2)
          and m_sides and m_sides.group(1) == m_sides.group(3))
    items.append({
        "id": "B1-双侧全量对跑", "ok": bool(ok),
        "agree": f"{m_agree.group(1)}/{m_agree.group(2)}" if m_agree else None,
        "py": f"{m_sides.group(1)}/{m_sides.group(2)}" if m_sides else None,
        "js": f"{m_sides.group(3)}/{m_sides.group(4)}" if m_sides else None,
        "verdict": "MATCH" if "VERDICT MATCH" in out else ("MISMATCH" if "VERDICT MISMATCH" in out else "INCOMPLETE"),
        "note": "逐例 id 序列相同 + 每条 ok 相同，才判 MATCH",
    })

    # 2) 整链 L1–L6 双实现
    rc, out = run(["node", str(JS / "chain_crosscheck.mjs")], ZC)
    layers = re.findall(r"OK  (L\d [^\n]+)", out)
    m_chain = re.search(r"node chain ([0-9a-f]{8,})", out)
    m_py = re.search(r"py chain ([0-9a-f]{8,})", out)
    ok = (rc == 0 and len(layers) == 6 and m_chain and m_py
          and m_chain.group(1) == m_py.group(1) and "verdict OK" in out)
    items.append({
        "id": "B2-整链 L1–L6 复算", "ok": bool(ok), "layers_ok": len(layers),
        "chain_node": m_chain.group(1) if m_chain else None,
        "chain_py": m_py.group(1) if m_py else None,
        "same": bool(m_chain and m_py and m_chain.group(1) == m_py.group(1)),
        "note": "node 按同一口径重算 chain_sha256，与 Python 值逐字节比",
    })

    # 3) 外人包 X1–X6
    rc, out = run(["node", str(JS / "outsider_js.mjs")], ZC)
    xs = re.findall(r"OK  (X\d [^\n]+)", out)
    m_v = re.search(r'"verdict":"([A-Z]+)"', out)
    ok = (rc == 0 and len(xs) == 6 and m_v and m_v.group(1) == "ACCEPT")
    items.append({
        "id": "B3-外人包 X1–X6", "ok": bool(ok), "checks_ok": len(xs),
        "verdict": m_v.group(1) if m_v else None,
        "note": "Node 复核 outsider_bundle：签名/不可延展/包含/一致性/结论边界",
    })

    n = len(items)
    good = sum(1 for i in items if i["ok"])
    verdict = ("MODE-B OK %d/%d" % (good, n)) if good == n else ("MODE-B FAIL %d/%d" % (good, n))
    payload = {
        "manifest": "mode-b", "version": 1,
        "generated_at": subprocess.run(["powershell", "-NoProfile", "-Command",
                                        "Get-Date -Format o"], capture_output=True, text=True).stdout.strip(),
        "boundary": "第二实现=同作者另一份代码（Node 22）；只消单一实现 bug，不算外部第三方实测，也不是协议互认",
        "items": items, "ok": good, "total": n, "verdict": verdict,
    }
    if "--json" in sys.argv:
        pathlib.Path(sys.argv[sys.argv.index("--json") + 1]).write_text(
            json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    for i in items:
        print("%-3s %-22s %s" % ("OK" if i["ok"] else "BAD", i["id"],
                                 {k: v for k, v in i.items() if k not in ("id", "ok", "note")}))
    print(verdict)
    return 0 if good == n else 1


if __name__ == "__main__":
    sys.exit(main())
