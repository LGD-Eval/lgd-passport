"""completeness_sample.py —— A5「这组是全部吗」的抽样抽检（候选模块，未进主集）

背景（竞品原文给的依据）：
  - `draft-bailey-scitt-agent-session-receipt-00`：光有 head commitment 不够，要点名"尾部截断 / 整库回滚"；
  - `draft-dogru-scitt-disclosure-evidence-08`：`absence of a decision is not a decision`，
    "没给你看的那部分"不能因为"没报错"就算不存在；
  - RFC 6962 / RFC 9162：包含证明只能证"这一条在树里"，**不能**证"你看到的就是整棵树"。

本模块只做一件事：**拿一个挑战（seed + k），要求出示 k 条包含证明，并声明 range；
逐条验到同一个 root，且抽检集必须一条不缺**。缺一条 → 拒；用子集冒充全量 → 拒。

判据码（fail-closed，每码单独记，便于"拒在哪一项"）：
  S1 树头：必须存在、root 为 64 位 hex、Ed25519 验签通过（S<L）
  S2 截断：声明 range_complete=true 时，tree_size 必须等于 range 末端，且不得大于声明的总量
  S3 越界：抽检 index 必须 ∈ [0, tree_size)
  S4 证明：每条必须用 (leaf, index, tree_size, path, root) 验成
  S5 覆盖：证明条数 = k、index 唯一、且集合恰等于由 seed 派生的抽检集
  S6 声明：range 区间必须覆盖全部抽检 index（不许"只声明你看得见的那段"）
  S7 先承诺：plan 必须在场、由审计方签、总量与 k 与本次一致（不许事后换 plan）
  S8 时序：seed 观测时间必须晚于 plan 封存时间；seed 必须 = H(plan_id‖值)

另有一条**结构性**完整性（不是抽样）：链（chain_tag / chain_seq / chain_prev），
做法照 `draft-jangra-scitt-digest-evidence-00 §5`（日志 MUST 拒跳号、拒跨账户复用 tag）：
  C1 链陈述由日志签名，且其 tree_size / root 必须与树头一致
  C2 位次 1..length 连续、不跳号
  C3 每一位出示的记录摘要 = 陈述列出的摘要；tag / seq / prev 自洽
  C4 每条出示记录的包含证明必须验到同一 root
  C5 links_digest 必须能由陈述里逐位 (seq|leaf_index|created_at|digest) 重算出来
  C6 陈述列出、却没人出示的位次 = "被留下的记录" → 拒
  C7 追加阶段：跨账户复用同一 tag、或 seq 不接末位 → 日志拒收

诚实边界（写在这里）：
  - 抽样是**概率性**的。若对方藏起比例 f 的记录，k 次抽检的漏检率 = (1-f)^k。
  - 它证不了"树里没有的东西"（那是 dogru-08 第二主体的事），只证"声明的这段里没有缺"。
  - 本模块**未进 76 条主集**，进主集要改用例族、重跑双侧、重算矩阵、重打包、换冻结根。

用法：
  python v2_candidates/completeness_sample.py --selftest
  python v2_candidates/completeness_sample.py --emit out/completeness_sample_20261127.json
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import merkle_log as ML  # 只读复用冻结判器的 Merkle 与验签，不复制实现


def derive_indices(seed_hex: str, tree_size: int, k: int):
    """由 seed 派生抽检下标：H(seed‖counter) 取前 8 字节，**拒绝采样**去模偏，去重后取前 k 个。

    为什么不用 `x % tree_size`：2^64 一般不是 tree_size 的整数倍，取模会让靠前的下标被多抽中
    （偏差与 tree_size 同量级）。`draft-jangra-scitt-digest-evidence-00 §7` 用的正是拒绝采样：
    `skip if x >= 2^64 - (2^64 mod population)`。
    """
    if tree_size <= 0 or k <= 0:
        return []
    M = 2 ** 64
    limit = M - (M % tree_size)
    out, counter = [], 0
    while len(out) < k and counter < tree_size * 8:
        h = hashlib.sha256(bytes.fromhex(seed_hex) + counter.to_bytes(8, "big")).digest()
        x = int.from_bytes(h[:8], "big")
        counter += 1
        if x >= limit:
            continue                      # 拒绝，避免模偏
        idx = x % tree_size
        if idx not in out:
            out.append(idx)
    return sorted(out)


def make_challenge(log: "ML.Log", k: int, seed_hex: str):
    return {"seed": seed_hex, "k": k, "indices": derive_indices(seed_hex, log.size(), k)}


def seed_of(value: str, plan_id: str) -> str:
    """把"事后公开的随机源值"与 plan_id 绑成一个 seed：换 plan 就换 seed。"""
    return hashlib.sha256(f"{plan_id}|{value}".encode()).hexdigest()


def make_plan(log: "ML.Log", k: int, created_at: str, window_end: str, auditor_priv: str, window_id=""):
    """审计方**先**封 plan（此时还拿不到 seed）：链/总量/样本数/时间窗，签在 plan 里。

    这就是 jangra-00 §7 的做法：先声明"我要在未来某个公开随机点抽多少"，防止应答方看到 seed 再挑记录。
    """
    plan = {"plan_id": hashlib.sha256(f"{log.root_hex()}|{k}|{created_at}|{window_id}".encode()).hexdigest(),
            "population": log.size(), "k": k, "created_at": created_at,
            "window_end": window_end, "seed_source_kind": "public-random-point"}
    return ML.sth_sign(plan, auditor_priv)


def respond(log: "ML.Log", sth: dict, challenge: dict, hide=(), plan=None, seed_source=None):
    """诚实的应答方：按挑战给每条包含证明，并声明 [0, tree_size) 为完整。
    hide 仅用于负向构造（模拟藏起某些记录）。"""
    proofs = []
    for idx in challenge["indices"]:
        if idx in hide:
            continue
        proofs.append({"index": idx, "leaf_b64": base64.b64encode(log.data[idx]).decode(),
                       "path": log.inclusion(idx)})
    out = {"head": sth, "challenge": challenge, "range": [0, log.size()],
           "range_complete": True, "count_claimed": log.size(), "proofs": proofs}
    if plan is not None:
        out["plan"] = plan
    if seed_source is not None:
        out["seed_source"] = seed_source
    return out


def _canon(d) -> bytes:
    return json.dumps(d, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def rec_digest(d: dict) -> str:
    return hashlib.sha256(_canon(d)).hexdigest()


def _records(log: "ML.Log"):
    for b in log.data:
        try:
            yield json.loads(b)
        except Exception:
            continue


def append_chain(log: "ML.Log", tag: str, account: str, body: dict, owner: dict, created_at: str):
    """把一个体追加成链记录；日志侧 fail-closed：跳号拒、tag 被别的账户占用拒。

    owner 是 {tag: account} 的登记表（就地更新）。
    """
    if len(tag) != 64 or any(c not in "0123456789abcdef" for c in tag):
        raise ValueError("C7: chain_tag 必须是 64 位 hex")
    prev_owner = owner.get(tag)
    if prev_owner is not None and prev_owner != account:
        raise ValueError(f"C7: chain_tag 已被账户 {prev_owner} 占用")
    mine = [d for d in _records(log) if isinstance(d, dict) and (d.get("chain") or {}).get("tag") == tag]
    seq = len(mine) + 1
    prev = ("0" * 64) if seq == 1 else None
    for d in mine:
        if int(d["chain"]["seq"]) == seq - 1:
            prev = rec_digest(d)          # 上一条的摘要由记录本体算，不把摘要塞回记录（避免自指）
    rec = {"chain": {"tag": tag, "seq": seq, "prev": prev, "account": account}, "body": body}
    idx, _ = log.append(rec)
    owner[tag] = account
    return {"seq": seq, "leaf_index": idx, "created_at": created_at, "digest": rec_digest(rec)}


def make_chain_statement(log: "ML.Log", tag: str, sth: dict, entries: list, priv: str):
    lines = [f"{e['seq']}|{e['leaf_index']}|{e['created_at']}|{e['digest']}" for e in entries]
    links_digest = hashlib.sha256("\n".join(lines).encode()).hexdigest()
    st = {"kind": "chain", "tag": tag, "length": len(entries),
          "tree_size": sth["tree_size"], "root_hex": sth["root_hex"], "timestamp": sth.get("timestamp"),
          "from": 1, "to": len(entries), "links_digest": links_digest,
          "positions": entries}
    return ML.sth_sign(st, priv)


def verify_chain(st: dict, head: dict, shown: list, log_pub: str):
    """shown: [{record(dict), path}] —— 应把陈述列出的每一位都出示。返回 C1..C6。"""
    failed, detail = [], {}

    def fail(code, why):
        failed.append(code)
        detail.setdefault(code, []).append(why)

    if not st.get("signature"):
        fail("C1", "链陈述未签名")
    else:
        ok, why = ML.sth_verify(st, log_pub)
        if not ok:
            fail("C1", f"链陈述验签不过：{why}")
    if int(st.get("tree_size") or 0) != int(head.get("tree_size") or 0):
        fail("C1", f"陈述 tree_size {st.get('tree_size')} ≠ 树头 {head.get('tree_size')}")
    if str(st.get("root_hex") or "") != str(head.get("root_hex") or ""):
        fail("C1", "陈述 root 与树头 root 不一致")

    pos = st.get("positions") or []
    seqs = [int(p.get("seq") or 0) for p in pos]
    if seqs != list(range(1, len(pos) + 1)):
        fail("C2", f"位次不连续：{[s for s in seqs][:8]}…（必须 1..length 无跳号）")
    if int(st.get("length") or 0) != len(pos):
        fail("C2", f"length {st.get('length')} ≠ 列出的位次 {len(pos)}")

    lines = []
    for p in pos:
        lines.append(f"{p.get('seq')}|{p.get('leaf_index')}|{p.get('created_at')}|{p.get('digest')}")
    if hashlib.sha256("\n".join(lines).encode()).hexdigest() != str(st.get("links_digest") or ""):
        fail("C5", "links_digest 与逐位行不一致（陈述被改过）")

    shown_by_seq = {}
    for s in shown:
        rec = s.get("record") or {}
        c = rec.get("chain") or {}
        if c.get("seq"):
            shown_by_seq[int(c["seq"])] = s

    for p in pos:
        s = shown_by_seq.get(int(p.get("seq") or 0))
        if s is None:
            fail("C6", f"位次 {p.get('seq')} 列出但没人出示（被留下的记录）")
            continue
        rec = s["record"]
        if rec_digest(rec) != str(p.get("digest") or ""):
            fail("C3", f"位次 {p.get('seq')}: 出示记录摘要 {rec_digest(rec)[:12]}… ≠ 陈述 {str(p.get('digest'))[:12]}…")
        c = rec.get("chain") or {}
        if c.get("tag") != st.get("tag"):
            fail("C3", f"位次 {p.get('seq')}: tag 不符")
        if int(c.get("seq") or 0) != int(p.get("seq") or 0):
            fail("C3", f"位次 {p.get('seq')}: 记录自报 seq {c.get('seq')} 不符")
        if int(p.get("seq") or 0) == 1:
            if str(c.get("prev")) != "0" * 64:
                fail("C3", "首位 prev 必须全零")
        else:
            prev_rec = shown_by_seq.get(int(p["seq"]) - 1)
            want_prev = rec_digest(prev_rec["record"]) if prev_rec else str(pos[int(p["seq"]) - 2].get("digest"))
            if str(c.get("prev")) != want_prev:
                fail("C3", f"位次 {p.get('seq')}: chain_prev 与位次 {int(p['seq']) - 1} 的摘要不符")
        ok = ML.verify_inclusion_hash(ML.leaf_hash(_canon(rec)), int(p.get("leaf_index")),
                                      int(head.get("tree_size") or 0), s.get("path") or [],
                                      str(head.get("root_hex") or ""))
        if not ok:
            fail("C4", f"位次 {p.get('seq')}: 包含证明验不过")

    uniq = sorted(set(failed))
    return {"verdict": "ACCEPT" if not uniq else "REJECT", "failed": uniq, "detail": detail}


def verify(resp: dict, pub_hex: str, auditor_pub: str | None = None):
    failed, detail = [], {}

    def fail(code, why):
        failed.append(code)
        detail.setdefault(code, []).append(why)

    head = resp.get("head") or {}
    if not isinstance(head, dict) or not head:
        fail("S1", "无树头")
    else:
        root = str(head.get("root_hex") or "")
        if len(root) != 64 or any(c not in "0123456789abcdef" for c in root.lower()):
            fail("S1", f"root 不是 64 位 hex：{root[:16]}")
        ok, why = ML.sth_verify(head, pub_hex) if head.get("signature") else (False, "无签名")
        if not ok:
            fail("S1", f"树头验签不过：{why}")
    tree_size = int(head.get("tree_size") or 0)
    if tree_size <= 0:
        fail("S2", "tree_size 非正")

    # S7 先承诺：plan 必须在场、由审计方签、总量与 k 与本次一致（不许可事后换 plan）
    plan = resp.get("plan") or {}
    seed_src = resp.get("seed_source") or {}
    if not plan or not plan.get("signature"):
        fail("S7", "缺 plan 或 plan 未签名（无法证明'抽检在 seed 之前就定了'）")
    elif auditor_pub:
        ok_plan, why_plan = ML.sth_verify(plan, auditor_pub)
        if not ok_plan:
            fail("S7", f"plan 验签不过：{why_plan}")
        if int(plan.get("population") or 0) != tree_size:
            fail("S7", f"plan 声明总量 {plan.get('population')} ≠ tree_size {tree_size}")
        ch0 = resp.get("challenge") or {}
        if int(plan.get("k") or 0) != int(ch0.get("k") or 0):
            fail("S7", f"plan 样本数 {plan.get('k')} ≠ 挑战 k {ch0.get('k')}")

    # S8 时序 + 绑定：seed 必须来自 plan 之后看到的公开随机源，且 seed = H(plan_id|value)
    if not seed_src.get("value") or not seed_src.get("observed_at"):
        fail("S8", "缺 seed_source（value / observed_at）")
    else:
        created = str(plan.get("created_at") or "")
        seen = str(seed_src.get("observed_at") or "")
        if not created:
            fail("S8", "plan 没有 created_at，无法判先后")
        elif seen <= created:
            fail("S8", f"seed 观测时间 {seen} 不晚于 plan 封存时间 {created}（可以看到 seed 再挑记录）")
        ch1 = resp.get("challenge") or {}
        want_seed = seed_of(str(seed_src.get("value")), str(plan.get("plan_id") or ""))
        if str(ch1.get("seed") or "") != want_seed:
            fail("S8", "challenge.seed 与 H(plan_id|seed值) 不一致（换过 plan 或换过 seed）")

    ch = resp.get("challenge") or {}
    k = int(ch.get("k") or 0)
    seed = str(ch.get("seed") or "")
    if k <= 0 or len(seed) != 64:
        fail("S5", "挑战缺 k 或 seed")
    want = derive_indices(seed, tree_size, k) if (k > 0 and len(seed) == 64 and tree_size > 0) else []

    rng = resp.get("range") or [0, 0]
    if resp.get("range_complete") is True:
        if not (isinstance(rng, list) and len(rng) == 2):
            fail("S2", "range 形状不对")
        elif int(rng[1]) != tree_size:
            fail("S2", f"声明完整但 range 末端 {rng[1]} ≠ tree_size {tree_size}（截断或子集）")
        claimed = resp.get("count_claimed")
        if claimed is not None and int(claimed) > tree_size:
            fail("S2", f"自报总量 {claimed} > tree_size {tree_size}")

    proofs = resp.get("proofs") or []
    if len(proofs) != k:
        fail("S5", f"证明条数 {len(proofs)} ≠ k {k}（缺 {k - len(proofs)} 条）")
    idxs = [int(p.get("index", -1)) for p in proofs if isinstance(p, dict)]
    if len(set(idxs)) != len(idxs):
        fail("S5", "有重复 index（一条证明被拿来充两个抽检点）")
    if want and set(idxs) != set(want):
        fail("S5", f"证明集与抽检集不一致（多 {sorted(set(idxs) - set(want))[:3]} / 缺 {sorted(set(want) - set(idxs))[:3]}）")

    lo, hi = (int(rng[0]), int(rng[1])) if (isinstance(rng, list) and len(rng) == 2) else (0, 0)
    for i in want:
        if not (lo <= i < hi):
            fail("S6", f"抽检点 {i} 不在声明区间 [{lo},{hi}) 内")
            break
    if want and (min(want) < 0 or max(want) >= tree_size):
        fail("S3", "抽检点越界")

    root = str(head.get("root_hex") or "")
    for p in proofs:
        if not isinstance(p, dict):
            fail("S4", "证明不是对象")
            continue
        i = int(p.get("index", -1))
        if not (0 <= i < tree_size):
            fail("S3", f"index {i} 越界（tree_size {tree_size}）")
            continue
        try:
            leaf = base64.b64decode(p["leaf_b64"])
        except Exception:
            fail("S4", f"index {i}: leaf_b64 解不开")
            continue
        path = p.get("path") or []
        ok = ML.verify_inclusion_hash(ML.leaf_hash(leaf), i, tree_size, path, root)
        if not ok:
            fail("S4", f"index {i}: 包含证明验不过（leaf/path/root 有一处不符）")

    uniq = sorted(set(failed))
    return {"verdict": "ACCEPT" if not uniq else "REJECT", "failed": uniq,
            "detail": detail,
            "checked": {"k": k, "tree_size": tree_size, "proofs": len(proofs),
                        "challenge_indices": want}}


def _demo():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sk = Ed25519PrivateKey.generate()
    priv = sk.private_bytes_raw().hex()
    pub = sk.public_key().public_bytes_raw().hex()
    auditor = Ed25519PrivateKey.generate()
    a_priv = auditor.private_bytes_raw().hex()
    a_pub = auditor.public_key().public_bytes_raw().hex()
    log = ML.Log()
    for i in range(40):
        log.append({"i": i, "what": f"record-{i}"})
    sth = ML.sth_sign({"tree_size": log.size(), "root_hex": log.root_hex(),
                       "timestamp": "2026-11-27T00:00:00Z"}, priv)
    # 先封 plan（这时还没有 seed），之后取公开随机点，再派生 seed —— 三步顺序不能倒
    plan = make_plan(log, k=8, created_at="2026-11-27T00:00:00Z",
                     window_end="2026-11-27T12:00:00Z", auditor_priv=a_priv)
    seed_src = {"kind": "public-random-point", "value": "0f" * 32,
                "observed_at": "2026-11-27T06:00:00Z"}
    seed = seed_of(seed_src["value"], plan["plan_id"])
    ch = make_challenge(log, k=8, seed_hex=seed)
    good = respond(log, sth, ch, plan=plan, seed_source=seed_src)
    return log, sth, ch, good, pub, priv, a_pub


def selftest():
    log, sth, ch, good, pub, priv, a_pub = _demo()
    cases = []

    def run(name, r):
        v = verify(r, pub, a_pub)
        cases.append({"case": name, "verdict": v["verdict"], "failed": v["failed"], "detail": v["detail"]})
        return v

    base = json.loads(json.dumps(good))
    run("正例：诚实应答（控制组）", base)
    if cases[-1]["verdict"] != "ACCEPT":
        print("控制组都不过，后面别测了"); return 1

    m1 = json.loads(json.dumps(good)); m1["proofs"].pop()
    v1 = run("M1 少给一条证明", m1)

    m2 = json.loads(json.dumps(good)); m2["proofs"][0]["leaf_b64"] = base64.b64encode(b"tampered").decode()
    v2 = run("M2 换掉一条 leaf 内容", m2)

    m3 = json.loads(json.dumps(good)); m3["proofs"][1]["path"][0] = "0" * 64
    v3 = run("M3 证明路径改一位", m3)

    m4 = json.loads(json.dumps(good)); m4["head"]["root_hex"] = ("0" * 63) + "1"
    v4 = run("M4 树头 root 改一位（签名随之失效）", m4)

    m5 = json.loads(json.dumps(good)); m5["head"]["tree_size"] = log.size() - 1
    v5 = run("M5 tree_size 减 1", m5)

    m6 = json.loads(json.dumps(good)); m6["range"] = [0, 32]
    v6 = run("M6 声明完整但 range 只到 32（子集冒充全量）", m6)

    m7 = json.loads(json.dumps(good)); m7["proofs"][0]["index"] = 999
    v7 = run("M7 index 越界", m7)

    m8 = json.loads(json.dumps(good)); m8["proofs"][1]["index"] = m8["proofs"][0]["index"]
    v8 = run("M8 重复 index 冒充两个抽检点", m8)

    m9 = json.loads(json.dumps(good)); m9["proofs"][2]["path"] = m9["proofs"][2]["path"][:-1]
    v9 = run("M9 证明路径截断一层", m9)

    m10 = json.loads(json.dumps(good)); m10["challenge"]["seed"] = "cd" * 32
    v10 = run("M10 换 seed（抽检集变，证明对不上）", m10)

    m11 = json.loads(json.dumps(good)); m11["head"] = {}
    v11 = run("M11 不给树头", m11)

    # 藏起 1/8 的记录后仍声称完整（plan 与 seed 照常给，只藏记录）
    hidden = respond(log, sth, ch, hide={ch["indices"][0]},
                     plan=good["plan"], seed_source=good["seed_source"])
    v12 = run("M12 藏一条仍声称 range_complete", hidden)

    # 先承诺 / 时序：plan 事后换、seed 早于 plan，都必须拒
    m13 = json.loads(json.dumps(good)); m13["seed_source"]["observed_at"] = "2026-11-26T23:00:00Z"
    v13 = run("M13 seed 观测早于 plan（先看 seed 再挑记录）", m13)

    m14 = json.loads(json.dumps(good)); m14["plan"]["k"] = 16
    v14 = run("M14 事后改 plan（样本数改大且签名失效）", m14)

    muts = [v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14]

    # ---- 结构性完整性：链（C1–C7）----
    tag, acct = "aa" * 32, "acct-A"
    owner, entries = {}, []
    for i in range(6):
        entries.append(append_chain(log, tag, acct, {"i": i, "what": f"chained-{i}"},
                                    owner, f"2026-11-27T0{i}:00:00Z"))
    sth2 = ML.sth_sign({"tree_size": log.size(), "root_hex": log.root_hex(),
                        "timestamp": "2026-11-27T09:00:00Z"}, priv)
    st = make_chain_statement(log, tag, sth2, entries, priv)
    shown = [{"record": json.loads(log.data[e["leaf_index"]]), "path": log.inclusion(e["leaf_index"])}
             for e in entries]

    def run_chain(name, s, sh, head=sth2):
        v = verify_chain(s, head, sh, pub)
        cases.append({"case": name, "verdict": v["verdict"], "failed": v["failed"], "detail": v["detail"]})
        return v

    run_chain("控制组：链陈述 + 六位全出示", json.loads(json.dumps(st)), json.loads(json.dumps(shown)))
    if cases[-1]["verdict"] != "ACCEPT":
        print("链控制组都不过，后面别测了"); return 1

    h1 = run_chain("H1 漏给位次 3 的记录", json.loads(json.dumps(st)),
                   [s for s in json.loads(json.dumps(shown)) if s["record"]["chain"]["seq"] != 3])

    h2s = json.loads(json.dumps(st)); h2s["positions"][1]["digest"] = "0" * 64
    h2 = run_chain("H2 改陈述里位次 2 的摘要", h2s, json.loads(json.dumps(shown)))

    h3s = json.loads(json.dumps(st)); h3s["positions"].pop(2)
    h3 = run_chain("H3 陈述跳号（拿掉位次 3）", h3s, json.loads(json.dumps(shown)))

    h4 = json.loads(json.dumps(shown)); h4[3]["record"]["chain"]["prev"] = "0" * 64
    h4st = json.loads(json.dumps(st)); h4st["positions"][3]["digest"] = rec_digest(h4[3]["record"])
    h4v = run_chain("H4 位次 4 的 chain_prev 改一位", h4st, h4)

    try:
        append_chain(log, tag, "acct-B", {"i": 99}, owner, "2026-11-27T10:00:00Z")
        c7rej, c7why = False, "未拒"
    except ValueError as ex:
        c7rej, c7why = True, str(ex)
    cases.append({"case": "H5 跨账户复用 chain_tag", "verdict": "REJECT" if c7rej else "ACCEPT",
                  "failed": [] if c7rej else ["C7"], "detail": {"C7": [c7why]}})

    h6st = json.loads(json.dumps(st)); h6st["root_hex"] = "1" * 64
    h6 = run_chain("H6 陈述 root 与树头不一致", h6st, json.loads(json.dumps(shown)))

    h7s = json.loads(json.dumps(st)); h7s["links_digest"] = "2" * 64
    h7 = run_chain("H7 links_digest 被改", h7s, json.loads(json.dumps(shown)))

    # H8 照 jones-00 E01：tree_size 不进签名（只留在保护头外），必须拒
    h8s = json.loads(json.dumps(st)); h8s.pop("tree_size", None)
    h8 = run_chain("H8 tree_size 未进签名（E01 类）", h8s, json.loads(json.dumps(shown)))

    chain_muts = [h1, h2, h3, h4v, cases[-2], h6, h7, h8]
    chain_rej = sum(1 for v in chain_muts if v["verdict"] == "REJECT")
    muts_all = muts + chain_muts
    rejected = sum(1 for v in muts_all if v["verdict"] == "REJECT")
    located = sum(1 for v in muts_all if v["verdict"] == "REJECT" and v["failed"])
    ok = (cases[0]["verdict"] == "ACCEPT" and rejected == len(muts_all) == located
          and chain_rej == len(chain_muts) and cases[-1]["verdict"] == "REJECT")
    out = {"generated_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%S%z"),
           "profile": "zc/completeness-sample-v1",
           "control": cases[0]["verdict"], "denominator": len(muts_all),
           "sample_cases": 14, "chain_cases": len(chain_muts),
           "rejected": rejected, "located": located, "ok": ok, "cases": cases}
    (ROOT / "out").mkdir(exist_ok=True)
    p = ROOT / "out" / "completeness_sample_20261127.json"
    p.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    for c in cases:
        print(f"  {c['verdict']:<7} {c['case']:<34} {','.join(c['failed'])}")
    print(f"控制组 {cases[0]['verdict']}；变异 拒 {rejected}/{len(muts_all)}、定位 {located}/{len(muts_all)} → {p.name}")
    print(f"  其中：抽样 S1–S8 {len(muts)} 例 / 链 C1–C7 {len(chain_muts)} 例（含跨账户复用 tag）")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--emit", default="")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    print("用 --selftest 跑 12 例；本模块为候选件，未进主集。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
