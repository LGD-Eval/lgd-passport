// conformance_js/verify.mjs —— 第二套独立实现（Node 22，不引用任何 Python 代码）
//
// 目的：动作 C「双实现对冲」。同一批 conformance 用例，用另一种语言按同一套
// 文字规则重写判定器，结论必须逐条一致。只有两套实现同结论，才可称"可复算"；
// 在此之前只能说"我方自测通过"。
//
// 独立性说明（诚实）：语言不同、代码不同、不 import 我方任何模块；但**规则来源相同**
// （同一份规范）。所以这消除的是"单一实现自身 bug"，不能消除"规则本身想错"。
//
// 用法：node conformance_js/verify.mjs [--dir conformance] [--json out.json]
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const HEX64 = /^[0-9a-f]{64}$/;

function canon(v) {
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  if (v && typeof v === "object") {
    const ks = Object.keys(v).sort();
    return "{" + ks.map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
  }
  return JSON.stringify(v);
}
const sha256 = (b) => crypto.createHash("sha256").update(b).digest();
const sha256hex = (b) => sha256(b).toString("hex");
const leafHash = (b) => sha256(Buffer.concat([Buffer.from([0]), Buffer.from(b)]));
const nodeHash = (l, r) => sha256(Buffer.concat([Buffer.from([1]), l, r]));

function rootOf(hs) {
  if (!hs.length) return sha256(Buffer.from("", "utf8"));
  if (hs.length === 1) return hs[0];
  let k = 1;
  while (k * 2 < hs.length) k *= 2;
  return nodeHash(rootOf(hs.slice(0, k)), rootOf(hs.slice(k)));
}

function verifyInclusion(leaf, index, size, proof, rootHex) {
  if (index < 0 || index >= size) return false;
  let fn = index, sn = size - 1, r = leafHash(leaf);
  for (const p of proof) {
    const ph = Buffer.from(p, "hex");
    if (ph.length !== 32 || sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = nodeHash(ph, r);
      while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else {
      r = nodeHash(r, ph);
    }
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && r.toString("hex") === rootHex;
}

function verifyConsistency(m, n, proof, root1, root2) {
  if (m > n || m < 0) return false;
  if (m === n) return proof.length === 0 && root1 === root2;
  if (m === 0) return proof.length === 0;
  let p = proof.map((x) => Buffer.from(x, "hex"));
  const pow2 = m > 0 && (m & (m - 1)) === 0;
  let fr, sr;
  if (pow2) { fr = sr = Buffer.from(root1, "hex"); }
  else { if (!p.length) return false; fr = sr = p[0]; p = p.slice(1); }
  let fn = m - 1, sn = n - 1;
  while (fn & 1) { fn >>= 1; sn >>= 1; }
  for (const c of p) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      fr = nodeHash(c, fr); sr = nodeHash(c, sr);
      while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else {
      sr = nodeHash(sr, c);
    }
    fn >>= 1; sn >>= 1;
  }
  return fr.toString("hex") === root1 && sr.toString("hex") === root2 && sn === 0;
}

function sOk(sigHex) {
  if (typeof sigHex !== "string" || sigHex.length !== 128) return [false, "签名不是 128 位 hex"];
  // Ed25519 的 S 在签名末 32 字节、按**小端**存；须逐字节拼 BigInt（不能用 "0x"+hex 大端读）
  const rawTail = Buffer.from(sigHex.slice(64), "hex");
  let sv = 0n;
  for (let i = rawTail.length - 1; i >= 0; i--) sv = (sv << 8n) | BigInt(rawTail[i]);
  if (sv >= L) return [false, "S >= L：可延展签名"];
  return [true, null];
}

function sthOk(sth, pubHex) {
  const [ok, why] = sOk(sth?.signature);
  if (!ok) return [false, why];
  const unsigned = { ...sth }; delete unsigned.signature;
  try {
    const pub = crypto.createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(pubHex, "hex").toString("base64url") },
      format: "jwk",
    });
    const sig = crypto.verify(null, Buffer.from(canon(unsigned), "utf8"), pub, Buffer.from(sth.signature, "hex"));
    return sig ? [true, null] : [false, "验签失败"];
  } catch (e) {
    return [false, "验签异常：" + e.constructor.name];
  }
}

// ---------- state（R0–R6 的子集，够覆盖用例即可，但不对自己放宽） ----------
const REASONS = new Set(["evidence_absent", "evidence_unreachable", "evidence_unsupported",
  "not_evaluated", "version_mismatch", "binding_mismatch", "stale"]);
const RULES_R = new Set(["PII-EMAIL", "PII-PATH", "SECRET-TOKEN", "INTERNAL-CODENAME",
  "PERSON-NAME", "PII-PHONE", "ORG-INTERNAL", "OTHER-DECLARED"]);
const STATES = new Set(["Passed", "Failed", "Unsupported", "Unestablished", "NotEvaluated"]);

function checkState(rec) {
  const p = [];
  const checks = rec.checks;
  if (!Array.isArray(checks) || !checks.length) return ["R0 没有 checks 列表"];
  for (const [i, c] of checks.entries()) {
    const cid = c.id || "#" + i;
    if (!STATES.has(c.state)) { p.push(`R1 ${cid} 状态值非法`); continue; }
    if (c.state === "Unestablished") {
      if (!c.reason) p.push(`R1 ${cid} Unestablished 裸用，未带原因`);
      else if (!REASONS.has(c.reason)) p.push(`R1 ${cid} 原因不在枚举内`);
    }
    if ((c.retyped_from || c.retyped_to) && !(c.attested_value && c.retyped_value && c.retype_ground))
      p.push(`R3 ${cid} 改型缺留证`);
    if ((c.state === "Passed" || c.state === "Failed") && !c.outcome_recorded)
      p.push(`R4 ${cid} 记为 ${c.state} 但 outcome_recorded 未置真`);
    if (c.refused) {
      const rr = c.rejection_receipt || {};
      if (!(rr.rule_id && rr.rejected_bytes_sha256 && rr.error_code))
        p.push(`R5 ${cid} 拒绝未留回执或缺字段`);
    }
  }
  if (rec.closed === true) {
    const open = checks.filter((c) => !c.outcome_recorded).map((c) => c.id);
    if (open.length) p.push(`R4 记录已 closed，但仍有未决项: ${open.join(",")}`);
  }
  if (String(rec.verdict || "").toUpperCase() === "REFUSE" &&
      !checks.some((c) => c.rejection_receipt))
    p.push("R5 结论为 REFUSE，但记录里没有任何 rejection_receipt");
  const comb = rec.combination || {};
  if (!comb.policy_sha256) p.push("R2 组合未记录 policy_sha256");
  if (!["policy", "deployment_policy"].includes(String(comb.operator_source || "").toLowerCase()))
    p.push("R2 组合算子来源不可由请求者决定");
  if (!comb.combination_sha256) p.push("R2 组合结果未落组合哈希");
  for (const r of rec.redactions || []) {
    if (!r.path || !r.rule_id || !r.pre_sha256 || !r.post_sha256) p.push("R6 RR1 缺字段");
    if (r.rule_id && !RULES_R.has(r.rule_id)) p.push("R6 RR2 rule_id 不在封闭词表");
    if (r.pre_sha256 && r.pre_sha256 === r.post_sha256) p.push("R6 RR3 脱敏前后同哈希，空转");
  }
  if ((rec.redacted_fields || []).length && !(rec.redactions || []).length)
    p.push("R6 RR6 声明了脱敏字段但无任何回执");
  return p;
}

// ---------- graph（zc/graph-v4） ----------
function expectDerived(enc, domain, subject) {
  if (enc === "utf8-canonical-json") return sha256hex(Buffer.from(canon({ domain, subject }), "utf8"));
  if (enc === "utf8-nfc") return sha256hex(Buffer.from(domain + "\u001f" + subject.normalize("NFC"), "utf8"));
  if (enc === "raw-bytes") return sha256hex(Buffer.from(subject, "utf8"));
  return null;
}

function combineGraph(g) {
  const st = g.statements || [], ed = g.edges || [];
  const agg = {}, sm = {};
  for (const s of st) { agg[s.id] = s.aggregate; sm[s.id] = s; }
  const retired = new Set(); const conflicts = [], missing = [], unmet = [], buried = [],
    unbacked = [], atten = [], unknown = [];
  for (const e of ed) {
    const t = String(e.type || "").toLowerCase();
    const f = e.from, to = e.to;
    if (!["requires", "references", "supersedes", "derived-from", "contradicts", "attenuation"].includes(t)) {
      unknown.push(`${f}->${to}:${e.type}`); continue;
    }
    if (t === "references") continue;
    if (!(to in agg)) { missing.push(`${t}:${f}->${to}`); continue; }
    if (t === "supersedes") {
      retired.add(to);
      if (agg[to] === "Failed" && agg[f] !== "Failed") buried.push(`${f}->${to}`);
    } else if (t === "derived-from") {
      if (agg[f] === "Passed" && agg[to] !== "Passed") unbacked.push(`${f}->${to}:source`);
      const dv = e.derivation;
      if (!dv) unbacked.push(`${f}->${to}:undeclared`);
      else {
        const want = expectDerived(dv.encoding, dv.domain, dv.derived_subject);
        if (!dv.domain || !dv.encoding || !dv.derived_subject || want === null ||
            dv.derived_sha256 !== want) unbacked.push(`${f}->${to}:recompute`);
        if (dv.source_subject) {
          const want2 = expectDerived(dv.encoding, dv.domain, dv.source_subject);
          if (dv.source_sha256 !== want2) unbacked.push(`${f}->${to}:source`);
        } else unbacked.push(`${f}->${to}:nosource`);
      }
    } else if (t === "requires") {
      if (agg[f] === "Passed" && agg[to] !== "Passed") unmet.push(`${f}->${to}`);
    } else if (t === "contradicts") {
      if (agg[f] === "Passed" && agg[to] === "Passed") conflicts.push(`${f}~${to}`);
    } else if (t === "attenuation") {
      const child = sm[f] || {}, parent = sm[to] || {};
      if (!e.comparator_profile) atten.push(`${f}->${to}:ambiguous`);
      else if (child.comparator_profile && child.comparator_profile !== e.comparator_profile)
        atten.push(`${f}->${to}:mismatch`);
      const ca = child.authority_sha256, pa = parent.authority_sha256;
      if (!(typeof ca === "string" && HEX64.test(ca)) || !(typeof pa === "string" && HEX64.test(pa)))
        atten.push(`${f}->${to}:uncommitted`);
      if (agg[f] === "Passed" && agg[to] !== "Passed") atten.push(`${f}->${to}:unestablished`);
    }
  }
  const bySub = {};
  for (const s of st) if (s.subject) (bySub[s.subject] ||= []).push(s.aggregate);
  for (const [sub, vals] of Object.entries(bySub))
    if (new Set(vals).size > 1) conflicts.push("subject:" + sub);
  const eff = st.filter((s) => !retired.has(s.id)).map((s) => s.aggregate);
  if (!st.length || eff.every((a) => a == null)) return "Error";
  if (conflicts.length) return "Conflicted";
  if (buried.length) return "Incomplete";
  if (unbacked.length) return "Incomplete";
  if (atten.length) return "Incomplete";
  if (missing.length || unmet.length) return "Incomplete";
  if (eff.includes("Failed")) return "Failed";
  if (eff.some((a) => a !== "Passed")) return "Incomplete";
  if (unknown.length) return "Incomplete";
  return "Passed";
}

// ---------- composite（zc/composite-v1） ----------
const REQUIRED = ["typ", "composite_id", "statements", "receipts", "declared_aggregate", "log_view"];
const OPTIONAL = ["claims_complete", "pubkey_hex", "log"];
function fold(states) {
  if (!states.length) return "Error";
  if (states.includes("Failed")) return "Failed";
  if (states.some((s) => s !== "Passed")) return "Incomplete";
  return "Passed";
}
function verifyComposite(o) {
  const steps = [];
  const S = (name, ok) => steps.push({ step: name, ok: !!ok });
  const keys = Object.keys(o);
  const extra = keys.filter((k) => ![...REQUIRED, ...OPTIONAL].includes(k));
  const lacking = REQUIRED.filter((k) => !(k in o));
  S("V1 结构", o.typ === "zc.composite.v1" && !extra.length && !lacking.length);
  const st = o.statements || [], rc = o.receipts || [];
  const actual = sha256hex(Buffer.from(canon({ statements: st, receipts: rc }), "utf8"));
  S("V2 身份", typeof o.composite_id === "string" && HEX64.test(o.composite_id) && o.composite_id === actual);
  S("V3 签名", st.every((s) => typeof s.signature_sha256 === "string" && HEX64.test(s.signature_sha256)));
  const byFor = {}; for (const r of rc) (byFor[r.for] ||= []).push(r);
  const noRc = st.filter((s) => !(s.id in byFor)).map((s) => s.id);
  const idxs = rc.filter((r) => typeof r.leaf_index === "number").map((r) => r.leaf_index);
  const nonmono = idxs.some((v, i) => i > 0 && v <= idxs[i - 1]);
  S("V4 收据", !noRc.length && rc.length > 0 && !nonmono);
  const ids = new Set(st.map((s) => s.id));
  const bindBad = rc.some((r) => !ids.has(r.for) || !(typeof r.receipt_sha256 === "string" && HEX64.test(r.receipt_sha256)) || !r.log_id);
  S("V5 绑定", !bindBad);
  const computed = fold(st.map((s) => s.aggregate).filter(Boolean));
  const over = o.log_view === false && o.claims_complete === true;
  S("V6 一致性", computed === o.declared_aggregate && !over);
  // V7 真签（可选启用）：有 pubkey_hex 或任一 sig_hex 即须全验，不许半开；未启用 MUST 显式 skipped
  const skipped = [];
  const pub = o.pubkey_hex;
  const hasSig = st.some((s) => s.sig_hex);
  if (hasSig || pub) {
    let ok7 = !!pub;
    for (const s of st) {
      const body = Object.fromEntries(Object.entries(s).filter(([k]) => k !== "sig_hex"));
      if (!s.sig_hex || typeof s.sig_hex !== "string" || s.sig_hex.length !== 128) { ok7 = false; break; }
      if (!sOk(s.sig_hex)) { ok7 = false; break; }
      try {
        const publicKey = crypto.createPublicKey({
          key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(pub, "hex").toString("base64url") },
          format: "jwk",
        });
        if (!crypto.verify(null, Buffer.from(canon(body), "utf8"), publicKey, Buffer.from(s.sig_hex, "hex"))) { ok7 = false; break; }
      } catch { ok7 = false; break; }
    }
    S("V7 真签", ok7);
  } else { steps.push({ step: "V7 真签", ok: true }); skipped.push("V7 真签"); }
  // V8 日志（可选启用）：树头可验 + 每条收据包含证明成立
  const log = o.log;
  if (log) {
    const [stOk] = sthOk(log.sth || {}, log.pubkey_hex || "");
    let ok8 = stOk;
    for (const e of (log.entries || [])) {
      const target = st.find((s) => s.id === e.for);
      if (!target) { ok8 = false; break; }
      const body = Object.fromEntries(Object.entries(target).filter(([k]) => k !== "sig_hex"));
      if (!verifyInclusion(Buffer.from(canon(body), "utf8"), e.index, (log.sth || {}).tree_size, e.proof || [], (log.sth || {}).root)) { ok8 = false; break; }
    }
    S("V8 日志", ok8);
  } else { steps.push({ step: "V8 日志", ok: true }); skipped.push("V8 日志"); }
  const accepted = steps.every((s) => s.ok);
  const failing = steps.filter((s) => !s.ok).map((s) => s.step);
  return { accepted, computed, failing, skipped };
}

// ---------- checkpoint（zc/ckpt-v1） ----------
function offerChain(pubHex, offers) {
  let lastAccepted = null, lastResult = null, chain = 0, rej = [];
  // C4：每次拒收必须留回执；回执字段与 Python 侧同口径，少一个即不合规
  // 关键：拒收**不得**污染"上一接受值"（zc/ckpt-v1 C2 判的是 last accepted）。
  const reject = (rule, sth, extra) => {
    const rec = { rule_id: rule,
      last_size: lastAccepted ? lastAccepted.tree_size : null,
      last_root: lastAccepted ? lastAccepted.root : null,
      new_size: sth && sth.tree_size !== undefined ? sth.tree_size : null,
      new_root: sth && sth.root !== undefined ? sth.root : null,
      sth_hash: sha256hex(Buffer.from(canon(sth || {}), "utf8")) };
    if (extra) Object.assign(rec, extra);
    rej.push(rec);
    lastResult = { accepted: false, rule_id: rule, receipt: rec };
  };
  for (const off of offers) {
    const sth = off.sth, proof = off.proof;
    const [ok, why] = sthOk(sth, pubHex);
    if (!ok) { reject("C1-STH-INVALID", sth, { detail: why }); continue; }
    if (!lastAccepted) { lastAccepted = sth; lastResult = { accepted: true, sth }; chain++; continue; }
    const size = sth.tree_size, prev = lastAccepted.tree_size;
    if (size < prev) { reject("C2-ROLLBACK", sth); continue; }
    if (size === prev) {
      const same = sth.root === lastAccepted.root;
      reject(same ? "C2-DUPLICATE" : "C2-FORK", sth); continue;
    }
    if (!proof || !proof.length) { reject("C3-NO-PROOF", sth); continue; }
    if (!verifyConsistency(prev, size, proof, lastAccepted.root, sth.root)) { reject("C3-INCONSISTENT", sth); continue; }
    chain++; lastAccepted = sth; lastResult = { accepted: true, sth };
  }
  // C6：台账哈希（接受记录 + 拒收回执整体规范 JSON 再哈希）
  const ledger = sha256hex(Buffer.from(canon({ chain, rej }), "utf8"));
  return { last: lastResult, chain, rej, ledger };
}

// ---------- binding（zc/bind-v1） ----------
function checkBinding(b) {
  const reasons = [], problems = [];
  if (b.profile !== "zc/bind-v1")
    return { aggregate: "Unsupported", reasons: ["PROFILE_UNKNOWN"], problems: ["B5 未登记 profile"] };
  const spec = b.profile_spec || {}, sts = b.statements || [];
  const now = Math.floor(Date.parse(b.now) / 1000);
  for (const t of spec.required_types || [])
    if (!sts.some((s) => s.type === t)) { problems.push("B5 缺必需陈述类型: " + t); reasons.push("MISSING_TYPE"); }
  const ob = b.object || {};
  for (const s of sts) {
    if (ob.object_id !== undefined && s.object_id !== ob.object_id) {
      problems.push("B1 " + s.id + " 对象 id 不一致"); reasons.push("OBJECT_MIX");
    }
    if (ob.bytes_sha256 !== undefined && s.object_sha256 !== ob.bytes_sha256) {
      problems.push("B2 " + s.id + " 对象哈希未在包内承诺"); reasons.push("OBJECT_UNBOUND");
    }
    const win = (spec.freshness_seconds || {})[s.type] ?? spec.default_window_seconds;
    if (win !== undefined) {
      const age = now - Math.floor(Date.parse(s.issued_at) / 1000);
      if (age > win) {
        problems.push("B3 " + s.id + " 超期 " + age + "s > " + win + "s");
        reasons.push(spec.freshness_advisory ? "STALE-WARN" : "STALE");
      }
    }
  }
  const acc = spec.relation_asserters || {};
  for (const e of b.edges || [])
    if (acc[e.relation] && !acc[e.relation].includes(e.asserted_by)) {
      problems.push("B4 关系 " + e.relation + " 由未授权者断言"); reasons.push("ISSUER_UNAUTHORIZED");
    }
  const hard = reasons.some((r) => ["OBJECT_MIX", "OBJECT_UNBOUND", "STALE", "ISSUER_UNAUTHORIZED"].includes(r));
  const soft = reasons.some((r) => r === "STALE-WARN" || r === "MISSING_TYPE");
  return { aggregate: hard ? "Failed" : (soft ? "Incomplete" : "Passed"),
           reasons: [...new Set(reasons)].sort(), problems };
}

// ---------- time（zc/time-v1） ----------
function checkTime(inp) {
  const reasons = [], problems = [];
  const chain = inp.chain_sha256 || "", ts = inp.ts || "";
  const anchor = inp.anchor || {}, hexOk = /^[0-9a-f]{64}$/.test(chain);
  let rtc = "";
  if (!hexOk) { problems.push("T1 chain_sha256 非 64 位小写 hex"); reasons.push("COMMIT_MISMATCH"); }
  else {
    rtc = sha256hex(canon({ chain_sha256: chain, ts }));
    if (inp.run_time_commit && inp.run_time_commit !== rtc) {
      problems.push("T1 run_time_commit 与复算不符"); reasons.push("COMMIT_MISMATCH");
    }
  }
  const status = anchor.status || "absent", kind = anchor.kind;
  if (inp.verify_time && status === "absent") { problems.push("T2 无外部锚"); reasons.push("TIME_UNANCHORED"); }
  if (status !== "absent" && !["ots-btc", "rfc3161"].includes(kind)) {
    problems.push("T4 未登记锚类型"); reasons.push("ANCHOR_UNSUPPORTED");
  }
  if (status === "pending") { problems.push("T3 锚 pending"); reasons.push("ANCHOR_PENDING"); }
  if (status === "confirmed" && !/^[0-9a-f]{64}$/.test(String(anchor.digest || ""))) {
    problems.push("T3 已确认锚缺 digest"); reasons.push("ANCHOR_MALFORMED");
  }
  const bad = reasons.some((r) => ["COMMIT_MISMATCH", "ANCHOR_UNSUPPORTED", "ANCHOR_MALFORMED"].includes(r));
  const temporal = (status === "confirmed" && !bad) ? "Passed" : "Unestablished";
  return { temporal, temporal_basis: status === "confirmed" ? "anchor" : "none",
           run_time_commit: rtc, reasons: [...new Set(reasons)].sort(), problems };
}

// ---------- canon（zc/canon-v1） ----------
const FLOAT_LIT = /(?<![\w.\"-])-?\d+\.\d+(?:[eE][+-]?\d+)?/;
const EXP_LIT = /(?<![\w.\"-])-?\d+[eE][+-]?\d+/;
const NULL_TOK = /:\s*null|\[\s*null|,\s*null/;
const HEX64_CANON = /^[0-9a-f]{64}$/;

function checkCanon(text, spec = {}) {
  let doc;
  try { doc = JSON.parse(text); } catch (e) {
    // HALT ≠ REJECT：不可解析时不给结论，不得写成 Failed
    return { aggregate: "Unestablished", reasons: ["PARSE_ERROR"], problems: ["不可解析（HALT）"] };
  }
  const setKeys = new Set(spec.set_keys || []), reasons = [], problems = [];
  if (NULL_TOK.test(text)) { reasons.push("NULL_PRESENT"); problems.push("C1 null"); }
  if (FLOAT_LIT.test(text) || EXP_LIT.test(text)) { reasons.push("FLOAT_PRESENT"); problems.push("C2 浮点"); }
  const walk = (o, p) => {
    if (Array.isArray(o)) o.forEach((v, i) => walk(v, p + "[" + i + "]"));
    else if (o && typeof o === "object") {
      for (const [k, v] of Object.entries(o)) {
        const q = p ? p + "." + k : k;
        if (setKeys.has(k)) {
          if (!Array.isArray(v) || v.length === 0) { reasons.push("EMPTY_SET"); problems.push("C4 " + q); }
          else {
            const items = v.map((x) => canon(x));
            const sorted = [...items].sort();
            if (items.join("|") !== sorted.join("|")) { reasons.push("SET_UNORDERED"); problems.push("C3 " + q); }
            if (new Set(items).size !== items.length) { reasons.push("SET_DUPLICATE"); problems.push("C3 " + q); }
          }
        }
        if ((k.endsWith("_sha256") || k.endsWith("_hex")) && typeof v === "string" && k !== "pubkey_hex"
            && !HEX64_CANON.test(v)) { reasons.push("HEX_MALFORMED"); problems.push("C5 " + q); }
        walk(v, q);
      }
    }
  };
  walk(doc, "");
  // C6 canonicalization 版本门（P1-3）：缺席/未知/已撤一律 fail closed
  const CURRENT_VER = new Set(["jcs-v1", "jcs-v2"]);
  const REVOKED_VER = new Set(["jcs-n", "jcs-0"]);
  const ver = (doc && typeof doc === "object" && !Array.isArray(doc)) ? doc.canonicalization_id : undefined;
  if (ver === undefined || ver === null) {
    if (spec.require_version) { reasons.push("CANON_VERSION_ABSENT"); problems.push("C6 缺 canonicalization_id"); }
  } else if (typeof ver !== "string") {
    reasons.push("CANON_VERSION_ABSENT"); problems.push("C6 非字符串");
  } else if (REVOKED_VER.has(ver)) {
    reasons.push("CANON_VERSION_REVOKED"); problems.push("C6 已撤 " + ver);
  } else if (!CURRENT_VER.has(ver)) {
    reasons.push("CANON_VERSION_UNKNOWN"); problems.push("C6 未登记 " + ver);
  }
  return { aggregate: reasons.length ? "Failed" : "Passed",
           reasons: [...new Set(reasons)].sort(), problems };
}

// ---------- 跑用例 ----------
function main() {
const dir = process.argv.includes("--dir") ? process.argv[process.argv.indexOf("--dir") + 1] : "conformance";
// ---------- 覆盖对账（dogru-08 §4.3/§4.5/§4.6，JS 侧独立实现） ----------
function reconcileCoverage(p) {
  const fail = (code, msg) => { const e = new Error(msg); e.code = code; throw e; };
  const window = p.window || {};
  if (window.start == null || window.end == null) fail("WINDOW_UNDECLARED", "窗口必须两端都声明");
  if (!(window.start < window.end)) fail("WINDOW_INVERTED", "窗口起止颠倒");

  const act = {};
  for (const a of p.activity || []) act[a.object] = (act[a.object] || 0) + Number(a.statements || 0);

  const prof = p.profile || null;
  const rules = new Map(((prof && prof.exclusions) || []).map((r) => [r.rule, r]));
  const excluded = new Map();
  for (const [obj, rule] of Object.entries(p.exclusions_applied || {})) {
    if (!rules.has(rule)) fail("EXCLUDE_RULE_NOT_IN_PROFILE", obj + " 按未声明的规则 " + rule + " 被排除");
    excluded.set(obj, rule);
  }

  const bound = prof ? (prof.multiplicity_bound ?? null) : null;
  const skew = prof ? (prof.skew_seconds ?? null) : null;

  const inWin = new Map(), outWin = new Map();
  for (const r of p.receipts || []) {
    const inside = ("in_window" in r) ? !!r.in_window : false;
    for (const obj of r.objects || []) {
      const m = inside ? inWin : outWin;
      if (!m.has(obj)) m.set(obj, []);
      m.get(obj).push(r);
    }
  }

  const objs = [...new Set([...Object.keys(act), ...inWin.keys(), ...outWin.keys(), ...excluded.keys()])].sort();
  const counts = { matched: 0, "observed-without-receipt": 0, "receipted-without-observation": 0, excluded: 0, indeterminate: 0 };
  const items = [];
  const add = (obj, outcome, reason) => {
    const it = { object: obj, outcome };
    if (reason) it.reason = reason;
    items.push(it); counts[outcome] += 1;
  };

  for (const obj of objs) {
    if (excluded.has(obj)) { add(obj, "excluded", "profile 规则 " + excluded.get(obj)); continue; }
    const n = act[obj] || 0;
    const rin = inWin.get(obj) || [];
    const rout = outWin.get(obj) || [];

    if (!prof) { add(obj, "indeterminate", "no-profile"); continue; }
    if (n === 0 && !rin.length && !rout.length) { add(obj, "receipted-without-observation", "数据源无活动，也无收据"); continue; }
    if (n > 0 && bound === null) { add(obj, "indeterminate", "multiplicity bound 未声明"); continue; }

    const budget = bound === null ? null : Number(bound) * rin.length;
    if (n > 0 && rin.length) {
      if (budget !== null && n <= budget) add(obj, "matched");
      else add(obj, "observed-without-receipt", "活动 " + n + " 超过已声明上界 " + budget);
      continue;
    }
    if (n > 0 && !rin.length) {
      if (rout.length) {
        const off = Math.max(...rout.map((r) => Math.abs(Number(r.offset_s || 0))));
        if (skew !== null && off <= Number(skew)) add(obj, "indeterminate", "仅有的具名收据落在窗口外 " + off + "s");
        else add(obj, "observed-without-receipt", "窗口内无具名收据（最近一枚在窗口外 " + off + "s）");
      } else add(obj, "observed-without-receipt", "无任何收据具名该对象");
      continue;
    }
    if (n === 0 && rin.length) { add(obj, "receipted-without-observation", "有收据具名，数据源计数为 0"); continue; }
    if (n === 0 && rout.length) { add(obj, "indeterminate", "无窗口内活动，仅窗口外收据"); continue; }
    add(obj, "indeterminate", "未覆盖的组合");
  }

  const open = ["observed-without-receipt", "receipted-without-observation", "indeterminate"];
  let outcome = "no-exceptions";
  if (p.window_unreliable) outcome = "invalid-window";
  else if (open.some((k) => counts[k] > 0)) outcome = "exceptions";
  return { outcome, counts, items };
}


// ---------- completeness（zc/completeness-v1，A5 进主集） ----------
function pubFromHex(h) {
  return crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(h, "hex").toString("base64url") }, format: "jwk" });
}
function objSigOk(obj, pubHex) {
  const sig = obj && obj.signature ? obj.signature : "";
  if (sig.length !== 128) return false;
  const u = { ...obj }; delete u.signature;
  try { return crypto.verify(null, Buffer.from(canon(u), "utf8"), pubFromHex(pubHex), Buffer.from(sig, "hex")); }
  catch (e) { return false; }
}
function seedOf(value, planId) { return sha256hex(Buffer.from(planId + "|" + value, "utf8")); }
function deriveIndices(seedHex, treeSize, k) {
  if (treeSize <= 0 || k <= 0) return [];
  const M = 18446744073709551616n;
  const limit = M - (M % BigInt(treeSize));
  const out = []; let counter = 0;
  while (out.length < k && counter < treeSize * 8) {
    // 计数器按 8 字节大端拼在 seed 后
    const cnt = Buffer.alloc(8); cnt.writeBigUInt64BE(BigInt(counter));
    const hh = crypto.createHash("sha256").update(Buffer.concat([Buffer.from(seedHex, "hex"), cnt])).digest();
    const x = BigInt("0x" + hh.subarray(0, 8).toString("hex"));
    counter += 1;
    if (x >= limit) continue;
    const idx = Number(x % BigInt(treeSize));
    if (!out.includes(idx)) out.push(idx);
  }
  return out.sort((a, b) => a - b);
}
function recDigest(o) { return sha256hex(Buffer.from(canon(o), "utf8")); }

function checkCompleteness(inp) {
  const failed = [];
  const fail = (c) => failed.push(c);
  if (inp.mode === "sample") {
    const resp = inp.response || {}, head = resp.head || {};
    const size = Number(head.tree_size || 0);
    const root = String(head.root_hex || "");
    if (!head || !Object.keys(head).length) fail("S1");
    else {
      if (!/^[0-9a-f]{64}$/.test(root)) fail("S1");
      if (!objSigOk(head, inp.log_pub || "")) fail("S1");
    }
    if (size <= 0) fail("S2");
    const plan = resp.plan || {}, src = resp.seed_source || {};
    if (!plan || !plan.signature) fail("S7");
    else {
      if (!objSigOk(plan, inp.auditor_pub || "")) fail("S7");
      if (Number(plan.population || 0) !== size) fail("S7");
      const ch0 = resp.challenge || {};
      if (Number(plan.k || 0) !== Number(ch0.k || 0)) fail("S7");
    }
    if (!src.value || !src.observed_at) fail("S8");
    else {
      const created = String(plan.created_at || "");
      if (!created) fail("S8");
      else if (String(src.observed_at) <= created) fail("S8");
      const ch1 = resp.challenge || {};
      if (String(ch1.seed || "") !== seedOf(String(src.value), String(plan.plan_id || ""))) fail("S8");
    }
    const ch = resp.challenge || {};
    const k = Number(ch.k || 0), seed = String(ch.seed || "");
    if (k <= 0 || seed.length !== 64) fail("S5");
    const want = (k > 0 && seed.length === 64 && size > 0) ? deriveIndices(seed, size, k) : [];
    const rng = resp.range || [0, 0];
    if (resp.range_complete === true) {
      if (!Array.isArray(rng) || rng.length !== 2) fail("S2");
      else if (Number(rng[1]) !== size) fail("S2");
      if (resp.count_claimed != null && Number(resp.count_claimed) > size) fail("S2");
    }
    const proofs = resp.proofs || [];
    if (proofs.length !== k) fail("S5");
    const idxs = proofs.map((p) => Number(p.index));
    if (new Set(idxs).size !== idxs.length) fail("S5");
    if (want.length && (want.length !== idxs.length || !want.every((i) => idxs.includes(i)))) fail("S5");
    const lo = Array.isArray(rng) && rng.length === 2 ? Number(rng[0]) : 0;
    const hi = Array.isArray(rng) && rng.length === 2 ? Number(rng[1]) : 0;
    for (const i of want) if (!(i >= lo && i < hi)) { fail("S6"); break; }
    if (want.length && (Math.min(...want) < 0 || Math.max(...want) >= size)) fail("S3");
    for (const p of proofs) {
      const i = Number(p.index);
      if (!(i >= 0 && i < size)) { fail("S3"); continue; }
      const leaf = Buffer.from(p.leaf_b64 || "", "base64");
      if (!verifyInclusion(leaf, i, size, p.path || [], root)) fail("S4");
    }
  } else if (inp.mode === "chain") {
    const st = inp.st || {}, head = inp.head || {}, shown = inp.shown || [];
    if (!st.signature) fail("C1");
    else if (!objSigOk(st, inp.log_pub || "")) fail("C1");
    if (Number(st.tree_size || 0) !== Number(head.tree_size || 0)) fail("C1");
    if (String(st.root_hex || "") !== String(head.root_hex || "")) fail("C1");
    const pos = st.positions || [];
    const seqs = pos.map((p) => Number(p.seq || 0));
    if (!seqs.every((v, i) => v === i + 1)) fail("C2");
    if (Number(st.length || 0) !== pos.length) fail("C2");
    const lines = pos.map((p) => p.seq + "|" + p.leaf_index + "|" + p.created_at + "|" + p.digest);
    if (sha256hex(Buffer.from(lines.join("\n"), "utf8")) !== String(st.links_digest || "")) fail("C5");
    const bySeq = {};
    for (const s of shown) { const c = (s.record || {}).chain || {}; if (c.seq) bySeq[Number(c.seq)] = s; }
    for (const p of pos) {
      const s = bySeq[Number(p.seq || 0)];
      if (!s) { fail("C6"); continue; }
      const rec = s.record;
      if (recDigest(rec) !== String(p.digest || "")) fail("C3");
      const c = rec.chain || {};
      if (c.tag !== st.tag) fail("C3");
      if (Number(c.seq || 0) !== Number(p.seq || 0)) fail("C3");
      if (Number(p.seq) === 1) { if (String(c.prev) !== "0".repeat(64)) fail("C3"); }
      else {
        const prevS = bySeq[Number(p.seq) - 1];
        const wantPrev = prevS ? recDigest(prevS.record) : String(pos[Number(p.seq) - 2].digest);
        if (String(c.prev) !== wantPrev) fail("C3");
      }
      if (!verifyInclusion(Buffer.from(canon(rec), "utf8"), Number(p.leaf_index), Number(head.tree_size || 0), s.path || [], String(head.root_hex || ""))) fail("C4");
    }
  } else if (inp.mode === "append") {
    const tail = inp.tail || {}, cc = (inp.incoming || {}).chain || {};
    const bad = [];
    if (String(cc.tag || "") !== String(tail.tag || "")) bad.push("C7");
    if (String(cc.account || "") !== String(inp.tag_owner || "")) bad.push("C7");
    if (Number(cc.seq || 0) !== Number(tail.seq || 0) + 1) bad.push("C7");
    const uniq = [...new Set(bad)].sort();
    return { aggregate: uniq.length ? "Failed" : "Passed", reasons: uniq };
  } else {
    return { aggregate: "Unestablished", reasons: ["MODE_UNKNOWN"] };
  }
  const reasons = [...new Set(failed)].sort();
  if (reasons.length === 0 && failed.length) return { aggregate: "Unestablished", reasons: ["NO_REASON"] };
  return { aggregate: reasons.length ? "Failed" : "Passed", reasons };
}

function checkDisplay(inp) {
  const st = inp.statement || {}, tok = inp.token || {};
  const hist = (inp.issued_history || []).map((h) => String(h).toLowerCase());
  const rec = inp.record || {};
  const reasons = [];
  const derived = sha256hex(canon(st.claim || {}));
  if (st.digest && String(st.digest).toLowerCase() !== derived) reasons.push("STATEMENT_DIGEST_MISMATCH");
  const tok8 = String(tok.digest8 || "").toLowerCase();
  if (tok8.length !== 8) reasons.push("TOKEN_SHAPE");
  let state;
  if (derived.slice(0, 8) === tok8) {
    if (String(tok.value) !== String(st.value)) { reasons.push("DISPLAY_MISMATCH"); state = "altered"; }
    else state = "current";
  } else if (hist.includes(tok8)) { state = "superseded"; reasons.push("SUPERSEDED"); }
  else { state = "unrecognized"; reasons.push("UNRECOGNIZED"); }
  if (rec.divergence_class && String(rec.verdict_class) === "executed") reasons.push("CONTRADICTION");
  const uniq = [...new Set(reasons)].sort();
  return { profile: "zc/display-v1", state, aggregate: uniq.length ? "Failed" : "Passed", reasons: uniq };
}

const outJson = process.argv.includes("--json") ? process.argv[process.argv.indexOf("--json") + 1] : null;
const files = fs.readdirSync(dir).filter((f) => f.startsWith("cases_") && f.endsWith(".json")).sort();
let pass = 0, total = 0; const rows = [];
for (const f of files) {
  const cases = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
  for (const c of cases) {
    total++;
    let ok = false, detail = "";
    try {
      if (c.family === "state") {
        const probs = checkState(c.input);
        const want = c.expect.contains || [];
        ok = want.length ? want.every((w) => probs.some((p) => p.includes(w))) : probs.length === 0;
        detail = "problems=" + (probs.slice(0, 2).join(" | ") || "GO");
      } else if (c.family === "graph") {
        const got = combineGraph(c.input);
        ok = got === c.expect.aggregate; detail = "aggregate=" + got;
      } else if (c.family === "composite") {
        const r = verifyComposite(c.input);
        ok = r.accepted === c.expect.accepted;
        detail = "accepted=" + r.accepted + " failing=" + (r.failing.join(",") || "none");
        if (c.expect.failing_step) ok = ok && r.failing.includes(c.expect.failing_step);
        if (c.expect.skipped_step) ok = ok && (r.skipped || []).includes(c.expect.skipped_step);
      } else if (c.family === "checkpoint") {
        const r = offerChain(c.pubkey_hex, c.offers);
        ok = r.last.accepted === c.expect.accepted;
        if (c.expect.rule_id) ok = ok && r.last.rule_id === c.expect.rule_id;
        detail = "accepted=" + r.last.accepted + " rule=" + (r.last.rule_id || "none");
        if (c.expect.receipt_fields) {
          const rec = r.last.receipt || {};
          const miss = c.expect.receipt_fields.filter((f) => !(f in rec));
          ok = ok && miss.length === 0;
          detail += " receipt_missing=" + (miss.join(",") || "none");
        }
        if (c.expect.replay_same) {
          const r2 = offerChain(c.pubkey_hex, c.offers);
          const same = r.ledger === r2.ledger;
          ok = ok && same;
          detail += " replay_same=" + same;
        }
      } else if (c.family === "binding") {
        const r = checkBinding(c.input);
        ok = r.aggregate === c.expect.aggregate;
        if (c.expect.reasons) ok = ok && c.expect.reasons.every((x) => r.reasons.includes(x));
        detail = "aggregate=" + r.aggregate + " reasons=" + r.reasons.join(",");
      } else if (c.family === "time") {
        const r = checkTime(c.input);
        ok = r.temporal === c.expect.temporal;
        if (c.expect.reasons) ok = ok && c.expect.reasons.every((x) => r.reasons.includes(x));
        detail = "temporal=" + r.temporal + " reasons=" + r.reasons.join(",");
      } else if (c.family === "canon") {
        const r = checkCanon(c.input.text, c.input.spec || {});
        ok = r.aggregate === c.expect.aggregate;
        if (c.expect.reasons) ok = ok && c.expect.reasons.every((x) => r.reasons.includes(x));
        detail = "aggregate=" + r.aggregate + " reasons=" + r.reasons.join(",");
      } else if (c.family === "completeness") {
        const r = checkCompleteness(c.input);
        ok = r.aggregate === c.expect.aggregate;
        if (c.expect.reasons) ok = ok && c.expect.reasons.every((x) => r.reasons.includes(x));
        detail = "aggregate=" + r.aggregate + " reasons=" + r.reasons.join(",");
      } else if (c.family === "display") {
        const r = checkDisplay(c.input);
        ok = r.aggregate === c.expect.aggregate && r.state === c.expect.state;
        if (c.expect.reasons) ok = ok && c.expect.reasons.every((x) => r.reasons.includes(x));
        detail = "aggregate=" + r.aggregate + " state=" + r.state + " reasons=" + r.reasons.join(",");
      } else if (c.family === "coverage") {
        let code = null, r = null;
        try { r = reconcileCoverage(c.input); } catch (e) { code = e.code || "ERR"; }
        if (c.expect.error) { ok = code === c.expect.error; detail = "rejected=" + code; }
        else if (code) { ok = false; detail = "unexpected_reject=" + code + ": " + (r ? "" : "no-result"); }
        else { ok = r.outcome === c.expect.outcome; detail = "outcome=" + r.outcome; }
      }
    } catch (e) {
      ok = false; detail = "异常 " + e.constructor.name + ": " + e.message;
    }
    pass += ok ? 1 : 0;
    rows.push({ id: c.id, family: c.family, ok, detail });
    console.log((ok ? "[PASS] " : "[FAIL] ") + c.id.padEnd(32) + " " + detail);
  }
}
console.log(`conformance_js ${pass}/${total}`);
if (outJson) {
  fs.writeFileSync(outJson, JSON.stringify({ passed: pass, total, rows, impl: "node22" }, null, 1), "utf8");
  console.log("written", outJson);
}
return pass === total ? 0 : 3;
}

export { canon, sha256hex, verifyInclusion, verifyConsistency, sthOk, fold, checkState,
         combineGraph, verifyComposite, offerChain };

const invokedDirectly = process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase();
if (invokedDirectly) process.exit(main());
