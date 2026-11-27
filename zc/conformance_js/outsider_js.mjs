// conformance_js/outsider_js.mjs —— 用第二实现（Node）复核外人包，逐项对编码
// 目的：Python 的 outsider_verify 说 ACCEPT，JS 若说 REJECT，说明至少一套实现有 bug。
// 用法：node conformance_js/outsider_js.mjs --bundle out/outsider_bundle_20261127.json
import fs from "node:fs";
import { canon, sha256hex, verifyInclusion, verifyConsistency, sthOk, fold } from "./verify.mjs";

const argv = process.argv;
const bi = argv.indexOf("--bundle");
const bundlePath = bi > -1 ? argv[bi + 1] : "out/outsider_bundle_20261127.json";
const b = JSON.parse(fs.readFileSync(bundlePath, "utf8"));
const comp = b.composite || {}, pub = comp.pubkey_hex;
const codes = [];
const S = (name, ok, code) => { if (!ok) codes.push(code); console.log((ok ? "  OK  " : "  NG  ") + name); };

const [o1] = sthOk(b.old_sth, pub), [o2] = sthOk(b.new_sth, pub);
S("X1 树头签名", o1 && o2, "X1-STH-SIG");
S("X2 不可延展", o1 && o2, "X2-MALLEABLE");

const actual = sha256hex(Buffer.from(canon({ statements: comp.statements || [], receipts: comp.receipts || [] }), "utf8"));
S("X3 composite_id", comp.composite_id === actual, "X3-COMPOSITE-ID");

const entries = {};
for (const e of (comp.log?.entries || [])) entries[e.for] = e.proof;
let incOk = true;
for (const r of comp.receipts || []) {
  const st = (comp.statements || []).find((s) => s.id === r.for);
  if (!st || !entries[r.for]) { incOk = false; break; }
  const body = canon(Object.fromEntries(Object.entries(st).filter(([k]) => k !== "sig_hex")));
  if (!verifyInclusion(Buffer.from(body, "utf8"), r.leaf_index, b.new_sth.tree_size, entries[r.for], b.new_sth.root)) {
    incOk = false; break;
  }
}
S("X4 包含证明", incOk, "X4-INCLUSION");
S("X5 一致性", verifyConsistency(b.old_sth.tree_size, b.new_sth.tree_size, b.consistency_proof || [], b.old_sth.root, b.new_sth.root), "X5-CONSISTENCY");

const computed = fold((comp.statements || []).map((s) => s.aggregate).filter(Boolean));
const over = comp.log_view === false && comp.claims_complete === true;
S("X6 结论一致 + 不越界", computed === comp.declared_aggregate && !over, "X6-AGGREGATE");

console.log(JSON.stringify({ verdict: codes.length ? "REJECT" : "ACCEPT", codes, aggregate: computed }));
process.exit(codes.length ? 2 : 0);
