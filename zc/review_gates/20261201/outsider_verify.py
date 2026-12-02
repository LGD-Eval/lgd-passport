# -*- coding: utf-8 -*-
"""outsider_verify.py —— 给「局外人」的一文件核验工具（只用标准库，不 import 本项目任何脚本）

为什么单独做这个：G5 / G8 / C8 / C9 这几格要的是「无关系第三方本人跑一遍、本人签」。
原来的自测脚本对熟人够用，对陌生人门槛太高——要装依赖、要知道跑哪几个、要读懂 --
这里把它压成一条命令：

    python3 outsider_verify.py --dir . --gen d --run-by "你的名字或账号"

它会：读发布的日志与证明 → 自己重算树根 → 逐条重建包含证明 → 重算全部前缀根，
然后打印结论，并把一份回执写到 OUTSIDER_VERIFY_RECEIPT.json（含机器、系统、Python
版本、每个输入文件的 sha256、结论）。你可以把这份 JSON 连同签名一起交回。

它不做什么（写死）：
  * 不验一致性证明（本工具不含该逻辑）
  * 不替你判断「这份日志值得信」——它只回答「公开的那些哈希，是不是按 RFC 6962
    的规则从那些记录算出来的」
  * 不签名、不代表任何机构

退出码：0 = 全过且填了 --run-by；2 = 全过但没填运行者（回执会标注匿名干跑）；1 = 没过
自测：python3 outsider_verify.py --selftest
"""
import argparse, hashlib, json, os, platform, sys, tempfile, shutil, datetime

H = hashlib.sha256
NAME_PREFIX = "mlog_20261202"
HEAD_NAME = "mlog_head_20261202"
PROOF_NAME = "mlog_proofs_20261202"
PREFIX_NAME = "mlog_prefix_heads_20261202"


def leaf_hash(d):
    return H(b"\x00" + d).digest()


def node_hash(a, b):
    return H(b"\x01" + a + b).digest()


def canon(e):
    return json.dumps(e, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def merge_root(leaves):
    """逐层归并：每层两两合并，落单的原样上提。"""
    if not leaves:
        return H(b"").digest()
    cur = list(leaves)
    while len(cur) > 1:
        nxt = []
        i = 0
        while i + 1 < len(cur):
            nxt.append(node_hash(cur[i], cur[i + 1]))
            i += 2
        if i < len(cur):
            nxt.append(cur[i])
        cur = nxt
    return cur[0]


def range_root(leaves, lo, hi):
    return merge_root(leaves[lo:hi])


def expected_chain(index, size, leaves):
    """自底向上应出现的兄弟节点：用最大二次幂切分定位。"""
    out = []
    lo, hi = 0, size
    while hi - lo > 1:
        span = hi - lo
        k = 1
        while k * 2 < span:
            k *= 2
        if index < lo + k:
            out.append(range_root(leaves, lo + k, hi))
            hi = lo + k
        else:
            out.append(range_root(leaves, lo, lo + k))
            lo = lo + k
    return out[::-1]


def rebuild(leaf, index, size, proof):
    """只用 index 与右边界判定左右，独立于上一种写法。"""
    fn, sn = index, size - 1
    r = leaf
    for p in proof:
        if (fn & 1) or fn == sn:
            r = node_hash(p, r)
            while fn and not (fn & 1):
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def sha16(path):
    h = H()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16].upper()


def verify(dirpath, gen):
    """对外入口：任何异常都必须变成「判红 + 说明」，不能把崩掉当成通过。"""
    try:
        return _verify_inner(dirpath, gen)
    except Exception as e:  # 输入残缺 / JSON 截断 / 字段缺失
        return {"ok": False, "checks": [{"check": "输入可解析", "expected": "四个文件都能解析",
                                        "got": "%s: %s" % (type(e).__name__, str(e)[:80]), "ok": False}],
                "reason": "unparseable input"}


def _verify_inner(dirpath, gen):
    suf = "" if gen == "v1" else gen
    paths = {
        "log": os.path.join(dirpath, NAME_PREFIX + suf + ".jsonl"),
        "head": os.path.join(dirpath, HEAD_NAME + suf + ".json"),
        "proofs": os.path.join(dirpath, PROOF_NAME + suf + ".json"),
        "prefixes": os.path.join(dirpath, PREFIX_NAME + suf + ".json"),
    }
    checks = []
    missing = [k for k, v in paths.items() if not os.path.exists(v)]
    if missing:
        return {"ok": False, "reason": "missing " + ",".join(missing), "checks": [], "paths": paths}

    entries = [json.loads(l) for l in open(paths["log"], encoding="utf-8") if l.strip()]
    leaves = [leaf_hash(canon(e)) for e in entries]
    head = json.load(open(paths["head"], encoding="utf-8"))
    proofs = json.load(open(paths["proofs"], encoding="utf-8"))
    plist = proofs["proofs"] if isinstance(proofs, dict) else proofs
    prefixes = json.load(open(paths["prefixes"], encoding="utf-8"))

    root = merge_root(leaves).hex()
    checks.append({"check": "根：记录数与根哈希",
                   "expected": "%d 条 / %s" % (head["size"], head["root"][:16]),
                   "got": "%d 条 / %s" % (len(entries), root[:16]),
                   "ok": (len(entries) == head["size"] and root == head["root"])})

    chain_bad, rebuild_bad = [], []
    for item in plist:
        idx, size = item.get("index"), item.get("size")
        if not isinstance(idx, int) or not isinstance(size, int) or not isinstance(item.get("path"), list):
            chain_bad.append(idx)
            continue
        try:
            given = [bytes.fromhex(x) if isinstance(x, str) else bytes(x) for x in item["path"]]
        except Exception:
            chain_bad.append(idx)
            continue
        if size != head["size"] or idx >= len(leaves):
            chain_bad.append(idx)
            continue
        if given != expected_chain(idx, size, leaves):
            chain_bad.append(idx)
            continue
        r = rebuild(leaves[idx], idx, size, given)
        if r is None or r.hex() != head["root"]:
            rebuild_bad.append(idx)
    checks.append({"check": "包含证明：兄弟链逐元素 + 还原到根",
                   "expected": "%d 条全部一致" % len(plist),
                   "got": "链不符 %d 条、还原不符 %d 条" % (len(chain_bad), len(rebuild_bad)),
                   "ok": not chain_bad and not rebuild_bad and len(plist) == len(entries)})

    bad_prefix = []
    phs = prefixes["heads"] if isinstance(prefixes, dict) else prefixes
    for h in phs:
        if merge_root(leaves[:h["size"]]).hex() != h["root"]:
            bad_prefix.append(h["size"])
    checks.append({"check": "前缀根 1..n",
                   "expected": "%d 个" % len(phs),
                   "got": "不符 %d 个" % len(bad_prefix),
                   "ok": not bad_prefix and len(phs) == len(entries)})

    ok = all(c["ok"] for c in checks)
    files = {k: {"name": os.path.basename(v), "bytes": os.path.getsize(v), "sha256_16": sha16(v)} for k, v in paths.items()}
    return {"ok": ok, "checks": checks, "files": files, "gen": gen,
            "size": len(entries), "root": root}


def selftest():
    good = total = 0
    tmp = tempfile.mkdtemp()
    try:
        base = "mlog_20261202d"
        for ext in (".jsonl", ".json"):
            pass
        # 用仓库里真实的 d 版文件做基线
        here = os.path.dirname(os.path.abspath(__file__))
        for n in ("mlog_20261202d.jsonl", "mlog_head_20261202d.json",
                  "mlog_proofs_20261202d.json", "mlog_prefix_heads_20261202d.json"):
            src = os.path.join(here, n)
            if not os.path.exists(src):
                print("SKIP selftest: need real d-gen files next to this script")
                return 1
            shutil.copy(src, os.path.join(tmp, n))

        def check(label, expect_ok):
            nonlocal_good = verify(tmp, "d")["ok"]
            print("%-22s -> %s" % (label, "PASS" if nonlocal_good == expect_ok else "WRONG"))
            return nonlocal_good == expect_ok

        total += 1; good += 1 if check("baseline", True) else 0

        # 投毒 1：改一条 proof 元素
        p = json.load(open(os.path.join(tmp, "mlog_proofs_20261202d.json"), encoding="utf-8"))
        p["proofs"][0]["path"][0] = "00" * 32
        json.dump(p, open(os.path.join(tmp, "mlog_proofs_20261202d.json"), "w", encoding="utf-8"))
        total += 1; good += 1 if check("改 proof 元素", False) else 0

        shutil.copy(os.path.join(here, "mlog_proofs_20261202d.json"), os.path.join(tmp, "mlog_proofs_20261202d.json"))
        # 投毒 2：改头 root
        h = json.load(open(os.path.join(tmp, "mlog_head_20261202d.json"), encoding="utf-8"))
        h["root"] = "f" * 64
        json.dump(h, open(os.path.join(tmp, "mlog_head_20261202d.json"), "w", encoding="utf-8"))
        total += 1; good += 1 if check("改头 root", False) else 0

        shutil.copy(os.path.join(here, "mlog_head_20261202d.json"), os.path.join(tmp, "mlog_head_20261202d.json"))
        # 投毒 3：删一条记录
        lines = open(os.path.join(tmp, "mlog_20261202d.jsonl"), encoding="utf-8").read().strip().split("\n")
        open(os.path.join(tmp, "mlog_20261202d.jsonl"), "w", encoding="utf-8").write("\n".join(lines[:-1]) + "\n")
        total += 1; good += 1 if check("删一条记录", False) else 0

        print("SELFTEST %d/%d" % (good, total))
        return 0 if good == total else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".")
    ap.add_argument("--gen", default="d", help="v1 / b / c / d")
    ap.add_argument("--run-by", default="", help="运行者姓名或账号；留空则回执标为匿名干跑")
    ap.add_argument("--out", default="OUTSIDER_VERIFY_RECEIPT.json")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())

    res = verify(a.dir, a.gen)
    if not res.get("checks"):
        print("FAIL: " + res.get("reason", "unknown"))
        sys.exit(1)
    print("== gen %s（%d 条）" % (a.gen, res["size"]))
    for c in res["checks"]:
        print("  %-28s %s  期望 %s / 实得 %s" % (c["check"], "OK" if c["ok"] else "FAIL", c["expected"], c["got"]))
    print("RESULT %s" % ("PASS" if res["ok"] else "FAIL"))

    now = datetime.datetime.now(datetime.timezone.utc).astimezone()
    receipt = {
        "schema": "lgd-outsider-verify/1",
        "when_local": now.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "when_utc": now.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_by": a.run_by,
        "anonymous": not bool(a.run_by.strip()),
        "host": platform.node(),
        "os": platform.platform(),
        "python": platform.python_version(),
        "gen": res["gen"],
        "entries": res["size"],
        "root": res["root"],
        "checks": res["checks"],
        "files": res["files"],
        "pass": res["ok"],
        "does_not_cover": ["consistency proofs", "whether the log operator is trustworthy", "any signature"],
        "note": "这是本机读数，不是我方署名；请自行核对文件 sha256 后再决定是否采信",
    }
    with open(os.path.join(a.dir, a.out) if not os.path.isabs(a.out) else a.out, "w", encoding="utf-8") as f:
        json.dump(receipt, f, ensure_ascii=False, indent=2)
    print("receipt -> %s（run_by=%s）" % (a.out, a.run_by or "（空，记为匿名干跑）"))
    if not res["ok"]:
        sys.exit(1)
    sys.exit(0 if a.run_by.strip() else 2)


if __name__ == "__main__":
    main()
