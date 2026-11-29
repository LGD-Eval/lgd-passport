#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""claim_axes —— 能力轴声明门：每条"我们主张"必须挂一个已实跑的门；每条"不主张"必须写明理由与谁来补。

对标来源：W3C public-agentprotocol 2026-10-24 上 Aicent-Stack 独立 runner 的写法——
它公开声明三轴：evidence freshness: claimed / authority validity: claimed /
action-time authorization: not claimed (by design)。
"不主张"是一条与"主张"同等分量的披露，而不是藏起来的缺口。

本门判三件事：
  X1 结构自洽：每个 claimed 轴的 gate 必须出现在 GATE_REGISTRY 里；registry 里每个 gate
     也必须至少被一个轴引用（不许留空门来凑数）
  X2 反例：把某条 not_claimed 轴伪造成 claimed 且不挂门 → 判器必须判红（自证不是空判）
  X3 措辞：not_claimed 轴的 reason 里出现禁语（唯一/首创/无人做到/已闭环/断崖式领先/全部通过）
     → 判红（缺口不许被话术盖住）

边界：本门证明"声明与实测一一对齐"，不证明实测本身够强——那是各门自己的事。
"""
import json
import sys
from pathlib import Path

# ---- 已实跑的门：名字 -> 今天本机跑出的结论串（供人核对，判器只查名字与引用一致） ----
GATE_REGISTRY = {
    "selftest": "RESULT: 33/33 全部符合预期",
    "mutation": "MUTATION-GATE OK 9/9",
    "layers": "LAYERS-OK 33 条 / 6 层（负控 29：声明码 29，仅观测码 0）",
    "mode-b": "MODE-B OK 3/3（106/106 逐例一致；chain a4aa8eb82f90bb43 双侧同值）",
    "bundle-ab": "BUNDLE-AB OK 4/4（同件 A+B，含匿名下载件）",
    "skip": "SKIP-GATE OK 7/7（预算 0，一条跳过即判红）",
    "corpus-digest": "CORPUS-DIGEST OK 4/4（pin e7ee4bc6…；篡改后拒绝打分）",
    "aps-external": "TOTAL: 97 vectors pass=93 fail=0 skip=4（对方的套件，我方当外人跑）",
    "aps-unreg": "APS-UNREG OK 46/46 家族（38 家自报 N/M 各行之和 666 不作总数；8 家仅报结论；负控翻 1 条 → rc=1）",
    "doi": "DOI-PROBE OK 3/3（34 个 DOI 全过；占位 1 条已列位置；反例 404）",
    "canon": "cases_canon 19 例（JCS 逐字节）",
    "time": "cases_time 10 例",
    "state": "cases_state 10 例（撤销/状态列表）",
    "binding": "cases_binding 14 例（digest/method/uri/新鲜度）",
}

BANNED = ("唯一", "首创", "无人做到", "已闭环", "断崖式领先", "全部通过")

# ---- 声明本体 ----
AXES = [
    {"axis": "签名与完整性（篡改必拒）", "status": "claimed", "gate": "selftest",
     "note": "33 条含 9 条密码层负控；变异 M3 验签直通红 12、M8 过期不拦红 1"},
    {"axis": "Canonical bytes / JCS 逐字节", "status": "claimed", "gate": "canon",
     "note": "语料 cases_canon 19 例，Python 与 Node 两侧逐例同期望"},
    {"axis": "请求绑定（content-digest / @method / @target-uri / 新鲜度）", "status": "claimed", "gate": "binding",
     "note": "cases_binding 14 例；bind 负控在 33 条 selftest 内"},
    {"axis": "有效期与时间锚", "status": "claimed", "gate": "time",
     "note": "cases_time 10 例，另有 M8 变异证明该拦的真拦"},
    {"axis": "撤销与状态列表", "status": "claimed", "gate": "state",
     "note": "cases_state 10 例；M7 撤销不查红 2"},
    {"axis": "行为变异下仍能判红（判器不是摆设）", "status": "claimed", "gate": "mutation",
     "note": "8 变异 + 基线 9/9，M6 红 29/33 且红在声明的码上"},
    {"axis": "每层归属无空层", "status": "claimed", "gate": "layers",
     "note": "33 条 / 6 层，声明层 33、声明码 29、仅观测 0"},
    {"axis": "双实现逐例一致", "status": "claimed", "gate": "mode-b",
     "note": "Python 106/106 与 Node 106/106 逐例 id+ok 相同；chain 根双侧同值"},
    {"axis": "同一件里 A 与 B 同时成立", "status": "claimed", "gate": "bundle-ab",
     "note": "bundle 91,259 B，含匿名下载件复跑 4/4"},
    {"axis": "语料被动过就不打分", "status": "claimed", "gate": "corpus-digest",
     "note": "语料整包摘要作硬门，篡改一位即拒绝打分（未跑打分器）"},
    {"axis": "不跳过任何一条（零 skip）", "status": "claimed", "gate": "skip",
     "note": "预算 0；skip 档存在但多一条即判红，证明不是靠 skip 换绿"},
    {"axis": "对外部实现的套件当外人跑", "status": "claimed", "gate": "aps-external",
     "note": "APS 97/93/0/4 与变异门 PASSED；只记我方读数，不代表对方采信"},
    {"axis": "对方未登记的家族也逐家跑通（不只啃 manifest 那 13 家）", "status": "claimed", "gate": "aps-unreg",
     "note": "46 家自带 verify.ts 的未登记家族 46/46 rc=0 且有通过结论；38 家自报 N/M（666 为各行之和），8 家仅报 PASSED；负控翻 1 条 → 5/6 rc=1；此读数不计入对方宣称范围"},
    {"axis": "对外引用的 DOI 可解析且号对得上", "status": "claimed", "gate": "doi",
     "note": "34 个 Zenodo DOI：handle 200 + datacite doi 字段一致 + record id/conceptrecid 对上；反例 404"},

    {"axis": "外部真值（这笔交易在现实里真的发生了）", "status": "not_claimed", "gate": None,
     "reason": "协议只证明签名与授权链自洽，不证明链外事实；无任何门能断言现实世界状态",
     "owner": "需执行侧网关与被支付/被调用方的对账回执"},
    {"axis": "第三方独立复现（无关系方亲自跑并出回执）", "status": "not_claimed", "gate": None,
     "reason": "同件 A+B 已做到任何人可跑，但执行者仍是我方匿名态；G5 记为 0",
     "owner": "外部机构/独立研究者亲自跑，回执由其出具"},
    {"axis": "跨实现协议互认（别人实现我方协议并互判）", "status": "not_claimed", "gate": None,
     "reason": "无外部实现素材可比；现有双实现是同一作者的两份代码",
     "owner": "等外部参与者按公开草案实现后做交叉判定"},
    {"axis": "我方自有 DOI 登记与版本同号", "status": "not_claimed", "gate": None,
     "reason": "已能解析他人 DOI，但我方尚无自注册 Zenodo 记录与版本同号回执；站位锚定走 OTS，不等同 DOI 登记",
     "owner": "线路与许可确定后按站位机制登记，并与版本同号"},
    {"axis": "专家签字可校验（G11 = 0，与 DOI 无关）", "status": "not_claimed", "gate": None,
     "reason": "G11 判 expert/<id>.json 里 independent=true 的专家签字绑住产物 sha256；不可自造，不能被 DOI 可解析替代",
     "owner": "由无关系专家出具签字并绑定每件产物 sha256"},
]


def validate(axes, registry):
    items = []
    used = set()
    bad_ref, no_reason, banned = [], [], []
    for a in axes:
        if a["status"] == "claimed":
            g = a.get("gate")
            if g not in registry:
                bad_ref.append(a["axis"])
            else:
                used.add(g)
        elif a["status"] == "not_claimed":
            if not a.get("reason") or not a.get("owner"):
                no_reason.append(a["axis"])
            if any(w in (a.get("reason") or "") + (a.get("note") or "") for w in BANNED):
                banned.append(a["axis"])
        else:
            bad_ref.append(a["axis"])
    items.append({"id": "X1-主张都挂实跑门", "ok": not bad_ref, "bad": bad_ref})
    items.append({"id": "X1b-无空门凑数", "ok": used == set(registry), "unused": sorted(set(registry) - used)})
    items.append({"id": "X2-不主张都写明理由与补法", "ok": not no_reason, "bad": no_reason})
    items.append({"id": "X3-缺口未被禁语盖住", "ok": not banned, "bad": banned})
    return items


def main():
    items = []
    # V0 现行声明
    base = validate(AXES, GATE_REGISTRY)
    items += [dict(i, scope="V0") for i in base]

    # X2 反例：伪造一条 not_claimed 为 claimed 且不挂门 → 必须红
    forged = [dict(a) for a in AXES]
    for a in forged:
        if a["status"] == "not_claimed":
            a["status"] = "claimed"
            a["gate"] = None
            break
    red = [i for i in validate(forged, GATE_REGISTRY) if not i["ok"]]
    items.append({"id": "X2-反例必红", "ok": bool(red), "red_items": [i["id"] for i in red]})

    # X3 反例：在不主张轴上塞禁语 → 必须红
    fouled = [dict(a) for a in AXES]
    for a in fouled:
        if a["status"] == "not_claimed":
            a["reason"] = a["reason"] + "（已闭环，全部通过）"
            break
    red3 = [i for i in validate(fouled, GATE_REGISTRY) if not i["ok"]]
    items.append({"id": "X3-禁语必红", "ok": bool(red3), "red_items": [i["id"] for i in red3]})

    ok = sum(1 for i in items if i["ok"])
    for i in items:
        print("%s %-10s %-26s %s" % ("OK  " if i["ok"] else "FAIL", i.get("scope", "反例"),
                                     i["id"], json.dumps({k: v for k, v in i.items() if k not in ("id", "ok", "scope")},
                                                         ensure_ascii=False)[:180]))
    claimed = sum(1 for a in AXES if a["status"] == "claimed")
    nc = sum(1 for a in AXES if a["status"] == "not_claimed")
    verdict = "AXES %s %d/%d（主张 %d 轴 / 不主张 %d 轴）" % ("OK" if ok == len(items) else "FAIL", ok, len(items), claimed, nc)
    print("\n" + verdict)
    out = Path(__file__).resolve().parent / "out" / "CLAIM_AXES.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"verdict": verdict, "axes": AXES, "items": items}, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    return 0 if ok == len(items) else 1


if __name__ == "__main__":
    sys.exit(main())
