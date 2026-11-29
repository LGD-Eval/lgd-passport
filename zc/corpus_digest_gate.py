#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""corpus_digest_gate —— 语料整包摘要作硬门：摘要不符就"拒绝打分"，而不是照跑出错例。

借鉴来源：W3C public-agentprotocol 2026-10-24 上 Aicent-Stack 的独立 runner
（Agent-Authority-Conformance/aps-conformance-suite PR #180/#187）把 revision-2 向量
整包 sha256 当硬门——"the runner refuses to score anything else"，并做过负验证：
篡改副本在打分前被拒。本门把同一语义装到我方 bundle 上。

摘要算法（任何人可复算）：
  取包内语料文件（conformance/cases_*.json 与 expectations.json），逐件算 sha256，
  拼成按相对路径升序的行文本 "<relpath>\\t<sha256>\\n"，再对这一整段文本取 sha256。

判据（缺一即 FAIL）：
  D0 现场复算摘要 == pin 文件里的摘要
  D1 原包过门后能打分：rc 0、passed == total == 106、逐例与 expectations 相同
  D2 篡改一个语料字节后过门 → rc == 3、文本含"拒绝打分"、且**没有产出打分文件**（不是跑出错例）
  D3 换回原包过门 → 又能打分（证明门只拦坏包，不是死路）

边界：本门证"包没被动过 + 坏包不被打分"；不证语料本身正确，也不构成第三方实测。
"""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

CORPUS = ("expectations.json",)


def sha256_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def corpus_files(root):
    root = Path(root)
    fs = list(sorted(root.glob("conformance/cases_*.json")))
    fs += [root / f for f in CORPUS if (root / f).is_file()]
    return sorted(fs, key=lambda p: p.relative_to(root).as_posix())


def corpus_digest(root):
    root = Path(root)
    lines = []
    for p in corpus_files(root):
        rel = p.relative_to(root).as_posix()
        lines.append("%s\t%s\n" % (rel, sha256_file(p)))
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest(), len(lines)


def unzip(bundle, dest):
    d = Path(dest)
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    with zipfile.ZipFile(bundle) as z:
        names = z.namelist()
        if any(n.startswith("/") or ".." in n for n in names):
            raise SystemExit("包内含可疑路径，拒解压")
        z.extractall(d)
    sub = [p for p in d.iterdir() if p.is_dir()]
    if len(sub) == 1 and not (d / "MANIFEST.sha256").is_file():
        return sub[0]
    return d


def run_scorer(root):
    code = Path(root) / "conformance_run.py"
    out_json = Path(root) / "out_py.json"
    if out_json.exists():
        out_json.unlink()
    r = subprocess.run([sys.executable, str(code), "--dir", "conformance", "--json", str(out_json)],
                       cwd=str(root), capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=600)
    j = None
    if out_json.is_file():
        try:
            j = json.loads(out_json.read_text(encoding="utf-8"))
        except Exception:
            j = None
    return r.returncode, (r.stdout or "") + (r.stderr or ""), j, out_json.exists()


def rows_of(j):
    if not j:
        return None
    rows = j.get("rows") or j.get("cases") or []
    return [(str(r.get("id") or r.get("case")), bool(r.get("ok"))) for r in rows]


def guarded_score(bundle, pinned, dest):
    """过摘要门再打分。摘要不符 → 不调用打分器，返回 rc 3。"""
    root = unzip(bundle, dest)
    digest, n = corpus_digest(root)
    if digest != pinned:
        return 3, ("CORPUS-DIGEST MISMATCH：现场 %s… ≠ 冻结 %s…（%d 件语料）；"
                   "拒绝打分，未调用 conformance_run.py" % (digest[:16], pinned[:16], n)), None, root, digest, False
    rc, out, j, wrote = run_scorer(root)
    return rc, out, j, root, digest, wrote


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--pin", default="")
    ap.add_argument("--write-pin", action="store_true")
    args = ap.parse_args()

    pin_path = Path(args.pin) if args.pin else Path(str(args.bundle) + ".corpus_digest.json")
    tmp = Path(tempfile.mkdtemp(prefix="cdigest-"))
    items = []
    try:
        if args.write_pin:
            root = unzip(args.bundle, tmp / "pin")
            digest, n = corpus_digest(root)
            pin_path.write_text(json.dumps({
                "algorithm": "sha256 over sorted '<relpath>\\t<sha256>\\n' lines of conformance/cases_*.json + expectations.json",
                "digest": digest, "corpus_files": n,
                "bundle": Path(args.bundle).name, "bundle_sha256": sha256_file(args.bundle)}, ensure_ascii=False, indent=2),
                encoding="utf-8")
            print("PINNED %s -> %s（%d 件语料）" % (digest, pin_path, n))
            return 0

        pinned = json.loads(pin_path.read_text(encoding="utf-8"))["digest"]

        # D0 + D1：原包
        rc, out, j, root, digest, wrote = guarded_score(args.bundle, pinned, tmp / "orig")
        items.append({"id": "D0-摘要与pin一致", "ok": digest == pinned,
                      "recomputed": digest, "pinned": pinned, "corpus_files": corpus_digest(root)[1]})
        exp = json.loads((root / "expectations.json").read_text(encoding="utf-8"))
        items.append({"id": "D1-原包可打分106/106", "ok": rc == 0 and j and j.get("passed") == j.get("total") == 106
                      and rows_of(j) == rows_of(exp),
                      "rc": rc, "passed": (j or {}).get("passed"), "total": (j or {}).get("total"),
                      "rows_match_expect": rows_of(j) == rows_of(exp)})

        # D2：篡改一位 → 必须拒绝打分（rc 3、含"拒绝打分"、无打分产物）
        bad_src = tmp / "bad.zip"
        src = Path(args.bundle)
        with zipfile.ZipFile(src) as z:
            names = z.namelist()
        with zipfile.ZipFile(bad_src, "w", zipfile.ZIP_DEFLATED) as zout:
            with zipfile.ZipFile(src) as zin:
                for n in names:
                    data = zin.read(n)
                    if n.endswith("cases_canon.json") or (n.startswith("conformance/cases_") and "cases_canon" in n):
                        b = bytearray(data)
                        if b:
                            b[-1] = b[-1] ^ 0x01  # 翻最后一位
                        data = bytes(b)
                    zout.writestr(n, data)
        rcb, outb, jb, rootb, digb, wroteb = guarded_score(bad_src, pinned, tmp / "bad")
        items.append({"id": "D2-篡改后拒绝打分", "ok": rcb == 3 and ("拒绝打分" in outb) and jb is None and not wroteb,
                      "rc": rcb, "bad_digest": digb[:16], "produced_score_file": wroteb,
                      "note": outb.strip().splitlines()[0][:140] if outb.strip() else ""})

        # D3：换回原包 → 仍可打分
        rc3, out3, j3, root3, dig3, wrote3 = guarded_score(args.bundle, pinned, tmp / "again")
        items.append({"id": "D3-原包仍可打分", "ok": rc3 == 0 and (j3 or {}).get("passed") == 106,
                      "rc": rc3, "passed": (j3 or {}).get("passed")})
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    ok = sum(1 for i in items if i["ok"])
    for i in items:
        print("%s %-20s %s" % ("OK  " if i["ok"] else "FAIL", i["id"],
                              json.dumps({k: v for k, v in i.items() if k not in ("id", "ok")}, ensure_ascii=False)[:220]))
    verdict = "CORPUS-DIGEST %s %d/%d" % ("OK" if ok == len(items) else "FAIL", ok, len(items))
    print("\n" + verdict)
    outj = Path(__file__).resolve().parent / "out" / "CORPUS_DIGEST_GATE.json"
    outj.parent.mkdir(parents=True, exist_ok=True)
    outj.write_text(json.dumps({"verdict": verdict, "items": items}, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if ok == len(items) else 3


if __name__ == "__main__":
    sys.exit(main())
