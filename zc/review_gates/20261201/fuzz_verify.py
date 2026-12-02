# -*- coding: utf-8 -*-
"""fuzz_verify.py —— 对核验器做随机破坏：200 次改动，必须「判红且不崩」

为什么要这个：核验器是给陌生人用的。陌生人不会只喂干净文件；真出问题时，输入可能
是残缺的、被截断的、字段缺的。一个核验器如果遇到怪输入直接抛异常，等于把「说不清」
伪装成「没问题」。所以要求两条：
  1) 任何改动都要被判 False（不能误放）
  2) 任何改动都不能抛异常（要给出可读的结论）
改动清单固定 12 类，随机抽样 200 次，随机种子固定（可复现）。
"""
import json, os, random, shutil, sys, tempfile, traceback

import outsider_verify as ov

SEED = 20261202
N = 200


def load_names(tmp):
    return {k: os.path.join(tmp, v) for k, v in {
        "log": "mlog_20261202d.jsonl", "head": "mlog_head_20261202d.json",
        "proofs": "mlog_proofs_20261202d.json", "prefixes": "mlog_prefix_heads_20261202d.json"}.items()}


def jload(p):
    return json.load(open(p, encoding="utf-8"))


def jdump(p, o):
    json.dump(o, open(p, "w", encoding="utf-8"), ensure_ascii=False)


def flip_hex(s):
    return ("0" if s[0] != "0" else "1") + s[1:]


def m_proof_char(f):
    p = jload(f["proofs"]); it = random.choice(p["proofs"])
    if it["path"]:
        it["path"][0] = flip_hex(it["path"][0])
    jdump(f["proofs"], p); return "proof 一个十六进制字符"


def m_proof_drop(f):
    p = jload(f["proofs"]); it = random.choice(p["proofs"])
    if it["path"]: it["path"].pop()
    jdump(f["proofs"], p); return "proof 少一节"


def m_proof_add(f):
    p = jload(f["proofs"]); it = random.choice(p["proofs"])
    it["path"].append("ab" * 32)
    jdump(f["proofs"], p); return "proof 多一节"


def m_proof_swap(f):
    p = jload(f["proofs"]); it = random.choice(p["proofs"])
    if len(it["path"]) >= 2: it["path"][0], it["path"][1] = it["path"][1], it["path"][0]
    jdump(f["proofs"], p); return "proof 两节对调"


def m_index(f):
    p = jload(f["proofs"]); it = p["proofs"][0]
    old = it.get("index")
    it["index"] = (old + 1 + random.randrange(0, 8)) % 32
    jdump(f["proofs"], p); return "proof 的 index 改成别的值"


def m_psize(f):
    p = jload(f["proofs"]); it = p["proofs"][0]
    it["size"] = random.choice([x for x in (1, 7, 14, 16, 31) if x != it.get("size")])
    jdump(f["proofs"], p); return "proof 的 size 改成别的值"


def m_root(f):
    h = jload(f["head"]); h["root"] = flip_hex(h["root"])
    jdump(f["head"], h); return "头 root 改一位"


def m_hsize(f):
    h = jload(f["head"]); h["size"] = h["size"] + random.choice([-1, 1])
    jdump(f["head"], h); return "头 size 改一"


def m_trunc(f):
    lines = open(f["log"], encoding="utf-8").read().strip().split("\n")
    k = random.randrange(1, 4)
    open(f["log"], "w", encoding="utf-8").write("\n".join(lines[:-k]) + "\n")
    return "日志截掉尾部 %d 条" % k


def m_empty(f):
    open(f["log"], "w", encoding="utf-8").write("")
    return "日志清空"


def m_badjson(f):
    lines = open(f["log"], encoding="utf-8").read().strip().split("\n")
    i = random.randrange(len(lines))
    lines[i] = lines[i][:-5] + "}"
    open(f["log"], "w", encoding="utf-8").write("\n".join(lines) + "\n")
    return "某条记录 JSON 被截断"


def m_prefix(f):
    p = jload(f["prefixes"]); it = random.choice(p["heads"])
    it["root"] = flip_hex(it["root"])
    jdump(f["prefixes"], p); return "某个前缀根改一位"


def m_prefix_drop(f):
    p = jload(f["prefixes"]); p["heads"].pop()
    jdump(f["prefixes"], p); return "前缀少一个"


MUTATORS = [m_proof_char, m_proof_drop, m_proof_add, m_proof_swap, m_index, m_psize,
            m_root, m_hsize, m_trunc, m_empty, m_badjson, m_prefix, m_prefix_drop]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    names = ["mlog_20261202d.jsonl", "mlog_head_20261202d.json",
             "mlog_proofs_20261202d.json", "mlog_prefix_heads_20261202d.json"]
    for n in names:
        if not os.path.exists(os.path.join(here, n)):
            print("SKIP: need the real d-gen files beside this script")
            return 1

    rnd = random.Random(SEED)
    base_tmp = tempfile.mkdtemp()
    crashes, passed, judged = [], 0, 0
    covered = set()
    try:
        src = {k: os.path.join(base_tmp, n) for k, n in zip(
            ["log", "head", "proofs", "prefixes"], names)}
        for n in names:
            shutil.copy(os.path.join(here, n), os.path.join(base_tmp, n))
        r = ov.verify(base_tmp, "d")
        print("baseline -> %s（期望 PASS）" % ("PASS" if r["ok"] else "FAIL"))
        if not r["ok"]:
            return 1

        for i in range(N):
            tmp = tempfile.mkdtemp()
            try:
                for k, n in zip(["log", "head", "proofs", "prefixes"], names):
                    shutil.copy(os.path.join(here, n), os.path.join(tmp, n))
                f = {k: os.path.join(tmp, n) for k, n in zip(["log", "head", "proofs", "prefixes"], names)}
                fn = rnd.choice(MUTATORS)
                label = fn(f)
                covered.add(label)
                try:
                    res = ov.verify(tmp, "d")
                    if res["ok"]:
                        passed += 1
                        print("!! 被放过：%s" % label)
                    else:
                        judged += 1
                except Exception as e:
                    crashes.append((label, type(e).__name__, str(e)[:60]))
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
    finally:
        shutil.rmtree(base_tmp, ignore_errors=True)

    print("改动类别 %d 类；样本 %d 次" % (len(MUTATORS), N))
    print("判红 %d 次、被放过 %d 次、崩溃 %d 次" % (judged, passed, len(crashes)))
    if crashes:
        for c in crashes[:5]:
            print("  崩溃样例：%s -> %s: %s" % c)
    ok = passed == 0 and len(crashes) == 0 and judged == N
    print("RESULT %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
