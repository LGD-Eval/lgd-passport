#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""outsider_return.py —— 第三方交回来的包，一步判成「可入台账的候选」还是「退回」。

为什么要有这个：人真把包交回来那一刻，最容易出的不是造假，而是**错位**——
他填的 runner 和回执里跑的人不一致、他签的产物哈希是被自己改过的、
他交的 result.json 是上一次试跑的残留。这几种都不该让人肉眼看，应该机器判。

判据：
  A1 包结构齐：who.json / result.json / files/ / expert_<id>.json
  A2 收件预检（outsider_intake.py）通过 → ACCEPT_CANDIDATE
  A3 result.json：verdict=PASS、exit=0，且 run_by 与 who.json 的 runner 一致
     （防「拿别人跑的回执来交」）
  A4 result.json 里带 machine / python（他确实在自己机器上跑过）
  A5 签字件（expert_sign_check.py）通过：reviewer 非空、independent=true、六步齐、日期可解析、
     产物 sha256 与包内文件相符

输出 admission_<id>.json：status 只有两种 —— ADMISSIBLE_CANDIDATE / REJECTED。
**ADMISSIBLE_CANDIDATE 不等于已经被接受**：最终由判器判 G5/G10/G11。

用法：
  python outsider_return.py --pack <目录或 zip> --id OUT-20261124-16
  python outsider_return.py --selftest
"""
import argparse, json, os, shutil, subprocess, sys, tempfile, zipfile

def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="ignore")
    return p.returncode, (p.stdout or "") + (p.stderr or "")

def sha16(p):
    import hashlib
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()[:16]

def judge(pack, item_id):
    reasons, notes = [], []
    # A1
    need = ["who.json", "result.json", "expert_%s.json" % item_id]
    for n in need:
        if not os.path.isfile(os.path.join(pack, n)):
            reasons.append("A1 缺 %s" % n)
    if not os.path.isdir(os.path.join(pack, "files")):
        reasons.append("A1 缺 files/ 目录")
    if reasons:
        return {"status": "REJECTED", "reasons": reasons}

    who = json.load(open(os.path.join(pack, "who.json"), encoding="utf-8"))
    res = json.load(open(os.path.join(pack, "result.json"), encoding="utf-8"))

    # A2 收件预检（与包同一目录约定，故先按「包 = files/ 的父目录」调用）
    rc, out = run([sys.executable, "outsider_intake.py", "--pack", pack, "--id", item_id,
                   "--out", os.path.join(pack, "_intake.json")])
    if rc != 0:
        reasons.append("A2 收件预检判红：%s" % out.strip().splitlines()[-1][:160])
    else:
        notes.append("A2 收件预检：ACCEPT_CANDIDATE")

    # A3 回执是不是他本人跑的
    if res.get("verdict") != "PASS" or res.get("exit") != 0:
        reasons.append("A3 回执 verdict=%r exit=%r（需 PASS/0）" % (res.get("verdict"), res.get("exit")))
    rby = (res.get("run_by") or "").strip()
    wr = (who.get("runner") or "").strip()
    if not rby:
        reasons.append("A3 回执没有 run_by：匿名干跑不能当外人证据")
    elif rby != wr:
        reasons.append("A3 回执 run_by=%r 与 who.runner=%r 不一致" % (rby, wr))
    else:
        notes.append("A3 回执 run_by 与声明一致：%s" % rby)

    # A4 机器信息
    if not (res.get("machine") and res.get("python")):
        reasons.append("A4 回执缺 machine/python：看不出在谁的机器上跑")

    # A5 签字件
    rc, out = run([sys.executable, "expert_sign_check.py", "--sign",
                   os.path.join(pack, "expert_%s.json" % item_id), "--dir", pack])
    if rc != 0:
        reasons.append("A5 签字件判红：%s" % out.strip().splitlines()[-1][:200])
    else:
        notes.append("A5 签字件通过：reviewer=%s" % who.get("runner"))

    return {"status": "REJECTED" if reasons else "ADMISSIBLE_CANDIDATE",
            "reasons": reasons, "notes": notes,
            "evidence": {"runner": wr, "relationship": who.get("relationship"),
                         "files": {n: sha16(os.path.join(pack, "files", n))
                                   for n in os.listdir(os.path.join(pack, "files"))
                                   if os.path.isfile(os.path.join(pack, "files", n))}},
            "caveat": "ADMISSIBLE_CANDIDATE 只表示「可入台账候选」，不等于已通过 G5/G10/G11；门由判器判。"}


def selftest():
    ok = tot = 0
    def chk(c, n):
        nonlocal ok, tot
        tot += 1; ok += 1 if c else 0
        print(("  OK   " if c else "  BAD  ") + n)

    td = tempfile.mkdtemp(prefix="ret_")
    kit = os.path.join(td, "kit")
    run([sys.executable, "outsider_kit.py", "--id", "OUT-T-01", "--out", kit])

    def filled(name, runner="第三方甲", verdict="PASS", exit_=0, tamper=None, sign=True):
        d = os.path.join(td, name)
        shutil.copytree(kit, d)
        w = json.load(open(os.path.join(d, "who.json"), encoding="utf-8"))
        w.update({"runner": runner, "relationship": "none", "relationship_source": "https://example.org/x",
                  "run_date": "2026-12-02", "host": "other-host", "evidence_class": "third-party-run"})
        json.dump(w, open(os.path.join(d, "who.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        json.dump({"exit": exit_, "verdict": verdict, "run_by": runner, "machine": "Linux-6.8", "python": "3.11",
                   "stdout_tail": ["RESULT PASS"]}, open(os.path.join(d, "result.json"), "w", encoding="utf-8"),
                  ensure_ascii=False, indent=2)
        s = json.load(open(os.path.join(d, "expert_OUT-T-01.json"), encoding="utf-8"))
        s.update({"reviewer": runner if sign else "", "independent": True, "signed_at": "2026-12-02",
                  "verdict": "pass"})
        s["steps_note"] = {k: "做" for k in s["sequence"]}
        json.dump(s, open(os.path.join(d, "expert_OUT-T-01.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        if tamper:
            fp = os.path.join(d, "files", tamper)
            open(fp, "a", encoding="utf-8").write(" ")
        return d

    r = judge(filled("good"), "OUT-T-01")
    chk(r["status"] == "ADMISSIBLE_CANDIDATE", "F1 填齐的包 → ADMISSIBLE_CANDIDATE")
    r = judge(kit, "OUT-T-01")
    chk(r["status"] == "REJECTED", "F2 空模板（没人跑、没签）→ REJECTED")
    r = judge(filled("mismatch", runner="第三方甲"), "OUT-T-01")
    w = json.load(open(os.path.join(td, "mismatch", "who.json"), encoding="utf-8")); w["runner"] = "第三方乙"
    json.dump(w, open(os.path.join(td, "mismatch", "who.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    chk(judge(os.path.join(td, "mismatch"), "OUT-T-01")["status"] == "REJECTED",
        "F3 回执 run_by 与 runner 不一致 → REJECTED")
    r = judge(filled("failres", verdict="FAIL", exit_=1), "OUT-T-01")
    chk(r["status"] == "REJECTED", "F4 回执 FAIL → REJECTED")
    r = judge(filled("tamper", tamper="mlog_20261202d.jsonl"), "OUT-T-01")
    chk(r["status"] == "REJECTED", "F5 产物被改动 → 签字哈希不符 → REJECTED")
    r = judge(filled("nosign", sign=False), "OUT-T-01")
    chk(r["status"] == "REJECTED", "F6 没签字 → REJECTED")
    print("SELFTEST %d/%d" % (ok, tot))
    shutil.rmtree(td, ignore_errors=True)
    return 0 if ok == tot else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pack"); ap.add_argument("--id"); ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    if not (a.pack and a.id):
        ap.error("需要 --pack 与 --id，或 --selftest")
    pack = a.pack
    td = None
    if pack.lower().endswith(".zip"):
        td = tempfile.mkdtemp(prefix="return_")
        zipfile.ZipFile(pack).extractall(td)
        pack = td
    r = judge(pack, a.id)
    r["item"] = a.id
    out = a.out or ("admission_%s.json" % a.id)
    json.dump(r, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(json.dumps(r, ensure_ascii=False, indent=2))
    print("ADMISSION %s -> %s" % (r["status"], out))
    sys.exit(0 if r["status"] == "ADMISSIBLE_CANDIDATE" else 1)


if __name__ == "__main__":
    main()
