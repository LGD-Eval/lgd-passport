// 冻结根的第三方视角复核：只读清单，不信 Python。
// 逐件重算 sha256 → 重排 → 重算根，与清单里写的 root_sha256 比对。
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const manifestPath = process.argv[2] || "out/交付冻结_20261127.json";
const root = path.dirname(path.resolve(manifestPath));
const m = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

let bad = [];
const lines = [];
for (const r of m.rows) {
  const p = path.resolve(root, "..", r.file);
  if (!fs.existsSync(p)) { bad.push("缺文件 " + r.file); continue; }
  const b = fs.readFileSync(p);
  const got = crypto.createHash("sha256").update(b).digest("hex");
  if (got !== r.sha256) bad.push("哈希不符 " + r.file);
  if (b.length !== r.bytes) bad.push("字节数不符 " + r.file);
  lines.push(got + "  " + r.file);
}
lines.sort();
const reRoot = crypto.createHash("sha256").update(lines.join("\n")).digest("hex");
const ok = bad.length === 0 && reRoot === m.root_sha256;
console.log("复核件数", m.rows.length, "| 重算根", reRoot.slice(0, 16) + "…",
            "| 清单根", m.root_sha256.slice(0, 16) + "…", "|", ok ? "MATCH" : "MISMATCH");
if (bad.length) console.log(bad.join("\n"));
process.exit(ok ? 0 : 3);
