#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""one_check.py (v3) —— 一条命令的自检入口，判词从二元改五档（stdlib only）

v3 只加一件：第七步 `suites`，把 2026-12-02 逐个接进来的七个外部一致性套件
收成一条命令（`run_suites.py`，287 例）。加它的理由不是凑数——此前"287/287、
0 分歧"这个数字是在七个不同驱动里各算一次得来的，七个形状就有七种漂法；
现在这一个数字每次都由同一次运行算出，且该运行自带"喂坏验器必须被抓"的自测。

改动的由来：2026-12-02 复盘了 `aos-standard/catalog` 在 tag `anchors-verify-v0.4` 上
的 `anchors_verify.py`。它把结果分成五档，各自独立 exit code，并在规范正文里明写
"不得把 PARTIAL / UNATTESTED / UNPINNED 当作 OK"。我们此前的 one_check 只有
OK / REFUSE 两档，"验了一部分"和"没验"挤在同一个红字里，读的人分不出来。

五档（exit code 与那份规范对齐，便于两边对话时指同一档）：

  OK          0  全部步骤绿，且时间锚由**钉住的信任根**验过（本机钉：区块头来源 +
                 RFC 3161 根指纹），第二时间源也验过
  PARTIAL     3  主体绿，但只验到一个时间源（"验了，没验全"）
  UNATTESTED  2  主体绿，但位置绑定没做（offline 跳过锚，等于没绑定）
  UNPINNED    4  主体绿，但没给钉住的信任根（--no-pin），判词不可作为锚定证据引用
  FAILED      1  任一步 RED / TIMEOUT / 缺件

仍然只有一句话的地基：**这是"本机自检通过"，不是"第三方验证"**。
"""
import argparse
import os
import subprocess
import sys

EXIT = {"OK": 0, "FAILED": 1, "UNATTESTED": 2, "PARTIAL": 3, "UNPINNED": 4}

STEPS = [
    ("registry", ["registry_second_check.py", "--dir", "."]),
    ("anchor", ["anchor_verify.py", "--dir", "."]),
    ("rfc3161", ["rfc3161_stamp.py", "--check"]),
    ("interop", ["interop_bridge.py", "--check", "--dir", "."]),
    ("matrix", ["matrix_page_check.py", "--dir", "."]),
    ("readme", ["readme_check.py", "--dir", "."]),
    ("suites", ["run_suites.py", "--quiet", "--json-out", "SUITES_ALL_20261202.json"]),
]

# 钉住的信任根：改这里等于换信任根，属外发前须复核的改动。
PIN = {
    "chain": "bitcoin:blockstream.info",
    "timestamp": "rfc3161:DigiCert Trusted Root G4 sha256:552F7BDCF1A7AF9E…",
}


def run(script, args, d):
    p = os.path.join(d, script)
    if not os.path.exists(p):
        return ("SKIP", "缺 %s" % script), ""
    try:
        r = subprocess.run([sys.executable, p] + args, cwd=d, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return ("TIMEOUT", ""), ""
    out = (r.stdout or "") + (r.stderr or "")
    tail = [l for l in out.strip().splitlines() if l.strip()]
    return ("OK" if r.returncode == 0 else "RED", tail[-1] if tail else ""), out


CORE = ("registry", "anchor", "interop", "matrix", "readme", "suites")


def decide(rows, *, offline, pinned):
    """五档判定，单独抽出来是为了能自测，不必真的跑六步。

    分级口径：主体步骤（CORE）任一红 → FAILED；第二时间源单独红 → PARTIAL，
    因为"有一个源证成了"和"两个源都证成了"不是同一句话，但不该把整条判死。
    """
    for name, s, _ in rows:
        if s == "OFFLINE":
            continue
        if name == "rfc3161":
            # 第二时间源：红记 PARTIAL（见下），拿不到/超时等于缺件，仍判 FAILED
            if s in ("TIMEOUT", "SKIP"):
                return "FAILED", "%s 步 %s" % (name, s)
            continue
        if s in ("RED", "TIMEOUT", "SKIP"):
            return "FAILED", "%s 步 %s" % (name, s)
    if not pinned:
        return "UNPINNED", "--no-pin：信任根取自流本身，不可作为锚定证据"
    if offline:
        return "UNATTESTED", "锚步骤未执行：没有任何位置绑定"
    if any(name == "rfc3161" and s != "OK" for name, s, _ in rows):
        return "PARTIAL", "第二时间源未验通：只验到一个源"
    return "OK", "两源皆验、信任根已钉"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--no-pin", action="store_true", help="故意不给钉住的信任根，用来复现 UNPINNED")
    ap.add_argument("--selftest", action="store_true", help="用合成行集验五档判定")
    a = ap.parse_args()

    if a.selftest:
        cases = [
            ([("a", "OK", ""), ("anchor", "OK", ""), ("rfc3161", "OK", "")], False, True, "OK"),
            ([("a", "OK", ""), ("anchor", "OK", ""), ("rfc3161", "RED", "")], False, True, "PARTIAL"),
            ([("a", "OK", ""), ("anchor", "OFFLINE", ""), ("rfc3161", "OFFLINE", "")], True, True, "UNATTESTED"),
            ([("a", "OK", ""), ("anchor", "OK", ""), ("rfc3161", "OK", "")], False, False, "UNPINNED"),
            ([("a", "RED", ""), ("anchor", "OK", ""), ("rfc3161", "OK", "")], False, True, "FAILED"),
            ([("a", "TIMEOUT", ""), ("anchor", "OK", ""), ("rfc3161", "OK", "")], False, True, "FAILED"),
            ([("suites", "RED", "")], False, True, "FAILED"),
        ]
        bad = 0
        for rows, offline, pinned, want in cases:
            got, why = decide(rows, offline=offline, pinned=pinned)
            ok = got == want
            bad += 0 if ok else 1
            print("%-4s want=%-10s got=%-10s %s" % ("PASS" if ok else "FAIL", want, got, why))
        print("SELFTEST", "OK" if not bad else "RED", "7/7" if not bad else "%d 例不符" % bad)
        return 0 if not bad else 1

    rows = []
    for name, cmd in STEPS:
        if a.offline and name in ("anchor", "rfc3161"):
            rows.append((name, "OFFLINE", "offline 模式不取链/不验时间戳"))
            continue
        (st, last), _ = run(cmd[0], cmd[1:], a.dir)
        rows.append((name, st, last))

    for n, s, note in rows:
        print("%-9s %-4s %s" % (n, s, note[:110]))
    verdict, why = decide(rows, offline=a.offline, pinned=not a.no_pin)
    print("VERDICT", verdict, "|", why)
    print("PIN     chain=%s  timestamp=%s" % (PIN["chain"], PIN["timestamp"]))
    print("SCOPE   本机自检；不等同第三方验证，不等同 12 门全绿。")
    if verdict != "OK":
        print("NOTE    不得把 %s 当作 OK 引用。" % verdict)
    return EXIT[verdict]


if __name__ == "__main__":
    sys.exit(main())
