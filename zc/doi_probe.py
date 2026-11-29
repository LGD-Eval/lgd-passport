#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""doi_probe —— 对外材料里的 DOI 全量直达核验（DNS 直查 + 内容匹配，不是"能打开就算"）。

背景：本机 DNS 把 zenodo.org 解成 0.0.0.0（污染），所以过去所有 Zenodo 检查都判"不可达"。
实测 8.8.8.8 直查能拿到真 IP（188.185.x.x），HTTPS 走域名校验可通。本门把这个结论固化成可复跑判据。

判据（每个 DOI 三项全过才算 pass）：
  H  doi.org/api/handles/<doi>     → 200 且 JSON responseCode == 1（handle 存在）
  D  api.datacite.org/dois/<doi>   → 200 且 attributes.doi == 请求的 doi（不是"任何 DOI 都 200"）
  Z  zenodo.org/api/records/<后缀> → 200 且 record id == DOI 后缀数字（记录真实存在）
外加一条反例：
  N  一个不存在的 DOI → 必须 404/responseCode 100（证判据不是"一律通过"）

输入：--docs 目录（默认本目录）。扫 *.md / *.html 里的 "10.5281/zenodo.NNNN" 全量，
    分母由文档实际内容决定，不许手挑。--extra 可补 DOI（逗号分隔）。

边界：本门证"引用可解析到真实记录且记录号对得上"；不证该记录内容与我们的引用语义一致
     （后者要人读，或另做 title 关键字断言）。
"""
import argparse
import json
import re
import socket
import struct
import sys
import urllib.error
import urllib.request
from pathlib import Path

DOI_RE = re.compile(r"10\.5281/zenodo\.\d+")
# 占位 DOI：同一数字连续 ≥7 位（如 99999999）。这类串是反例/模板，不是引用；
# 规则可解释、不手挑，且必须逐个报出所在文件与行号。
PLACEHOLDER_RE = re.compile(r"10\.5281/zenodo\.(\d)\1{6,}")
FAKE = "10.5281/zenodo.99999999"


def dns_a(name, server=("8.8.8.8", 53), timeout=6):
    """纯 stdlib 的 UDP DNS A 查询，绕开被污染的本地解析器。"""
    tid = 0x1234
    q = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\x00" + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, server)
        d, _ = s.recvfrom(2048)
    finally:
        s.close()
    i = 12
    while d[i] != 0:
        i += 1 + d[i]
    i += 5
    ips = []
    while i < len(d):
        if d[i] >= 192:
            i += 2
        else:
            while d[i] != 0:
                i += 1 + d[i]
            i += 1
        t = int.from_bytes(d[i:i + 2], "big")
        rd = int.from_bytes(d[i + 8:i + 10], "big")
        if t == 1 and rd == 4:
            ips.append(".".join(str(b) for b in d[i + 10:i + 14]))
        i += 10 + rd
    return ips


def patch_resolver(hosts):
    real = socket.getaddrinfo
    cache = {}

    def patched(host, port, family=0, type=0, proto=0, flags=0):
        h = host.split(":")[0]
        if h in hosts:
            if h not in cache:
                try:
                    ips = dns_a(h)
                except Exception:
                    ips = []
                if not ips:
                    return real(host, port, family, type, proto, flags)
                cache[h] = ips
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (cache[h][0], port))]
        return real(host, port, family, type, proto, flags)
    socket.getaddrinfo = patched
    return cache


def get(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "doi-probe/1.0 (content-matched, not status-only)"})
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        return r.status, r.read(), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:2000], url
    except Exception as e:
        return 0, str(e).encode(), url


def probe(doi):
    suffix = doi.split(".")[-1]
    st, body, _ = get("https://doi.org/api/handles/" + doi)
    h_ok = False
    try:
        h_ok = st == 200 and json.loads(body).get("responseCode") == 1
    except Exception:
        pass

    st2, b2, _ = get("https://api.datacite.org/dois/" + doi)
    d_ok, title = False, ""
    try:
        j = json.loads(b2)
        attrs = j["data"]["attributes"]
        d_ok = st2 == 200 and attrs.get("doi") == doi
        t = (attrs.get("titles") or [{}])[0]
        title = t.get("title") or ""
    except Exception:
        pass

    st3, b3, _ = get("https://zenodo.org/api/records/" + suffix)
    z_ok, rid, cid = False, None, None
    try:
        j = json.loads(b3)
        rid = j.get("id")
        cid = j.get("conceptrecid")
        # concept DOI 时 /api/records/<concept> 返回最新版本：id 是版本号，conceptrecid 才是 DOI 号
        z_ok = st3 == 200 and (str(rid) == str(suffix) or str(cid) == str(suffix))
    except Exception:
        pass

    return {"doi": doi, "handle": h_ok, "datacite": d_ok, "zenodo_id": z_ok,
            "title": title[:110], "id_seen": rid, "concept_id": cid,
            "status": {"doi.org": st, "datacite": st2, "zenodo": st3}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--docs", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--extra", default="")
    args = ap.parse_args()

    patch_resolver({"zenodo.org", "doi.org", "api.datacite.org"})
    ips = {}
    for h in ("zenodo.org", "doi.org", "api.datacite.org"):
        try:
            ips[h] = dns_a(h)
        except Exception:
            ips[h] = []

    dois, ph = set(), []
    root = Path(args.docs)
    EXCL = ("out", "_aps_suite_run", ".git", "node_modules", "_tmp", "发布前审查_20261128")
    for p in list(root.rglob("*.md")) + list(root.rglob("*.html")):
        parts = set(p.relative_to(root).parts[:-1])
        if parts & set(EXCL):
            continue  # 分母只数我方对外材料：对方套件源码/历史镜像里的 DOI 不算我方引用
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        for ln, line in enumerate(txt.splitlines(), 1):
            for m in DOI_RE.finditer(line):
                d = m.group(0)
                if PLACEHOLDER_RE.fullmatch(d):
                    ph.append({"doi": d, "where": "%s:%d" % (p.name, ln)})
                else:
                    dois.add(d)

    if args.extra:
        dois |= {x.strip() for x in args.extra.split(",")
                 if x.strip() and not PLACEHOLDER_RE.fullmatch(x.strip())}

    items = [{"id": "Z0-DNS直查三域", "ok": all(ips[h] for h in ips),
              "ips": {k: (v[:2] if v else []) for k, v in ips.items()},
              "excluded_subdirs": list(EXCL), "placeholder_dois": ph,
              "scanned_docs": sum(
        1 for p in list(root.rglob("*.md")) + list(root.rglob("*.html"))
        if not (set(p.relative_to(root).parts[:-1]) & set(EXCL)))}]
    rows = []
    for doi in sorted(dois):
        r = probe(doi)
        ok = r["handle"] and r["datacite"] and r["zenodo_id"]
        rows.append(dict(r, ok=ok))
    fake = probe(FAKE)
    n_ok = (fake["status"]["doi.org"] == 404) or (not fake["handle"] and not fake["datacite"] and not fake["zenodo_id"])

    items.append({"id": "Z1-每个DOI三项全过", "ok": all(x["ok"] for x in rows) and bool(rows),
                  "total": len(rows), "passed": sum(1 for x in rows if x["ok"])})
    items.append({"id": "Z2-反例不存在DOI被拒", "ok": bool(n_ok), "fake_status": fake["status"]})

    ok = sum(1 for i in items if i["ok"])
    for x in rows:
        print("%s %-34s %s\n     手柄/数据馆/记录 = %s/%s/%s，HTTP %s" % (
            "OK  " if x["ok"] else "FAIL", x["doi"], x["title"] or "(无标题)",
            x["handle"], x["datacite"], x["zenodo_id"],
            " ".join("%s=%s" % (k, v) for k, v in x["status"].items())))
    for i in items:
        print("%s %-24s %s" % ("OK  " if i["ok"] else "FAIL", i["id"],
                               json.dumps({k: v for k, v in i.items() if k not in ("id", "ok")}, ensure_ascii=False)[:200]))
    verdict = "DOI-PROBE %s %d/%d（DOI %d 个：通过 %d）" % (
        "OK" if ok == len(items) else "FAIL", ok, len(items), len(rows), sum(1 for x in rows if x["ok"]))
    print("\n" + verdict)
    out = Path(__file__).resolve().parent / "out" / "DOI_PROBE.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"verdict": verdict, "items": items, "dois": rows, "dns": ips},
                              ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if ok == len(items) else 1


if __name__ == "__main__":
    sys.exit(main())
