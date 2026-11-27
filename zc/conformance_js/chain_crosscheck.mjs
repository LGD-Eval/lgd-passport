// 整链 L1–L6 的第二实现复算：只读快照，不 import 任何 Python。
// 判定用 verify.mjs 里那套自有实现，链哈希按同一口径重算，与 Python 的 chain_sha256 比对。
import fs from "node:fs";
import path from "node:path";
import { canon, sha256hex, verifyConsistency, sthOk, checkState,
         combineGraph, verifyComposite, offerChain } from "./verify.mjs";

const snapPath = process.argv[2] || "out/chain_inputs_20261127.json";
const runPath = process.argv[3] || "out/moat_run_20261126.json";
const snap = JSON.parse(fs.readFileSync(snapPath, "utf8"));
const pyRun = JSON.parse(fs.readFileSync(runPath, "utf8"));

const stages = [];
const add = (stage, ok) => { stages.push({ stage, ok: !!ok }); return ok; };
const pub = snap.pubkey_hex;

const l1 = add("L1 判定记录 R0–R6", checkState(snap.record).length === 0);
const states = snap.record.checks.map((c) => c.state);
const agg = states.includes("Failed") ? "Failed" : (states.some((s) => s !== "Passed") ? "Incomplete" : "Passed");
const l2 = add("L2 单记录合成", agg === "Incomplete");
const gAgg = combineGraph(snap.graph);
const l3 = add("L3 跨陈述图 graph-v4", gAgg === "Incomplete");
const vr = verifyComposite(snap.composite);
const l4 = add("L4 容器 V1–V8", vr.accepted);
const ch = offerChain(pub, snap.offers);
const l5 = add("L5 检查点 C1–C6", ch.last.accepted);
const c = snap.consistency;
const l6 = add("L6 一致性（三方只凭证明）", verifyConsistency(c.m, c.n, c.proof, c.old_root, c.new_root));

// extra 自己算，不抄 Python
const cid = sha256hex(canon({ statements: snap.composite.statements, receipts: snap.composite.receipts }));
const sth = snap.composite.log.sth;
const extra = {
  aggregate: "Incomplete",
  composite_id: cid,
  tree_root: sth.root,
  tree_size: sth.tree_size,
  sth_verified: sthOk(sth, pub)[0],
  outsider_inputs: ["composite", "sth", "consistency_proof"],
  limits: "证明该次判定存在、可复算、未被改写；不证明该日志之外不存在其他判定",
};
const verdict = stages.every((s) => s.ok) ? "OK" : "REFUSE";
const hashable = { profile: "zc/moat-chain-v1", verdict,
                   stages: stages.map((s) => ({ stage: s.stage, ok: s.ok })), extra };
const chain = sha256hex(canon(hashable));

const agrees = cid === snap.expected.composite_id && sth.root === snap.expected.tree_root
            && sth.tree_size === snap.expected.tree_size;
const sameHash = chain === pyRun.chain_sha256;
for (const s of stages) console.log((s.ok ? "  OK  " : "  NG  ") + s.stage);
console.log("node chain", chain.slice(0, 16) + "…", "| py chain", pyRun.chain_sha256.slice(0, 16) + "…",
            "|", sameHash ? "同哈希" : "不同哈希");
console.log("自算 composite_id/tree 与快照一致:", agrees, "| verdict", verdict);
process.exit(sameHash && agrees && verdict === "OK" ? 0 : 3);
