"""seal_package.py —— 封存打包：按冻结清单逐件校验后打 zip，并出封存凭据。

规则：
1. 只打冻结清单里的件（`freeze_manifest.py` 的 GROUPS），**多一件都不打**；
2. 打包前逐件重算 sha256，与清单不符即中止（防止"打进去的和冻结的不是同一份"）；
3. 出两包：
   - `封存/内部_20261127.zip`：全量内部件（含判读、证据、证书）；
   - `封存/待批_对外_20261127.zip`：只含规格 + 用例 + 外人复跑件 + 口径卡，**未发布**，等 Steven 点头。
4. 凭据 `封存/seal_20261127.json` 记录 root_sha256、zip 的 sha256 与件数。
"""
from __future__ import annotations
import hashlib
import json
import pathlib
import sys
import zipfile

ROOT = pathlib.Path(__file__).parent
sys.path.insert(0, str(ROOT))
import freeze_manifest as fm  # noqa: E402

SEAL_DIR = ROOT / "封存"
# 对外候选：只放"给外部实现者看得懂、跑得起"的东西；判读件、内部证据、证书不进
PUBLIC = [
    "outsider_verify.py", "outsider_README.md",
    "spec/README_索引.md", "spec/01_graph_v4.md", "spec/02_composite_v1.md",
    "spec/03_ckpt_v1.md", "spec/04_binding_v1.md", "spec/05_time_v1.md",
    "spec/06_canon_v1.md", "spec/07_ct_interop_v1.md", "spec/08_completeness_v1.md", "spec/09_display_v1.md",
    "conformance/README_用例格式.md",
    "conformance/cases_state.json", "conformance/cases_graph.json",
    "conformance/cases_composite.json", "conformance/cases_checkpoint.json",
    "conformance/cases_binding.json", "conformance/cases_time.json",
    "conformance/cases_canon.json", "conformance/cases_coverage.json",
    "conformance/cases_completeness.json", "conformance/cases_display.json",
    "交接说明_给外部实现者_20261127.md",
    "对外口径卡_20261127.md", "判据覆盖矩阵_20261127.md",
    "out/outsider_bundle_20261127.json",
]


def sha(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    frozen = json.loads((ROOT / "out" / "交付冻结_20261127.json").read_text(encoding="utf-8"))
    rows = {r["file"]: r for r in frozen["rows"]}
    bad = []
    for f, r in rows.items():
        p = ROOT / f
        if not p.exists() or sha(p) != r["sha256"]:
            bad.append(f)
    if bad:
        print("清单与实际不符，拒绝打包：" + ", ".join(bad))
        return 3
    miss = [f for f in PUBLIC if f not in rows]
    if miss:
        print("对外候选里有件不在冻结清单：" + ", ".join(miss))
        return 3

    SEAL_DIR.mkdir(exist_ok=True)
    zips = []
    for name, files in (("内部_20261127.zip", sorted(rows)),
                        ("待批_对外_20261127.zip", sorted(PUBLIC))):
        zpath = SEAL_DIR / name
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
            for f in files:
                # 对外包里把 out/ 下的样例提平到根，外人才能一条命令跑起来
                arc = f.split("/")[-1] if ("对外" in name and f.startswith("out/")) else f
                z.write(ROOT / f, arcname=arc)
        zips.append({"zip": name, "files": len(files), "bytes": zpath.stat().st_size,
                     "sha256": sha(zpath), "covers": "全量内部件" if "内部" in name else "对外候选（未发布）"})
        print(f"{name}: {len(files)} 件 / {zpath.stat().st_size} B / {zips[-1]['sha256'][:16]}…")

    seal = {"profile": "zc/seal-v1",
            "frozen_root_sha256": frozen["root_sha256"],
            "frozen_files": frozen["files"], "frozen_bytes": frozen["bytes"],
            "zips": zips,
            "verify_rule": "解压后逐件 sha256 必须与 out/交付冻结_20261127.json 的 rows 相同；根相同才算同一份。",
            "status": "未发布。对外包未发送，等 Steven 单独批准。"}
    (SEAL_DIR / "seal_20261127.json").write_text(json.dumps(seal, ensure_ascii=False, indent=1),
                                                 encoding="utf-8")
    print("封存凭据 封存/seal_20261127.json | root " + frozen["root_sha256"][:16] + "…")
    return 0


if __name__ == "__main__":
    sys.exit(main())
