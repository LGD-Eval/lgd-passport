"""收尾冻结：把本段全部交付物做一次清单 + 冻结根（不外发，仅内部留证）。

只要一个文件改了一个字节，冻结根就变。因此它同时是"交付清单"和"未再改动的证据"。
"""
import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).parent
GROUPS = {
    "判器": ["state_reason_check.py", "combine_records.py", "combine_graph.py", "composite_bundle.py",
             "merkle_log.py", "checkpoint_store.py", "derivation_binding.py", "redaction_receipt.py",
             "binding_check.py", "time_anchor.py", "canon_guard.py", "moat_pipeline.py",
             "coverage_reconcile.py",
             "real_tsa.py", "freeze_manifest.py",
             "completeness_judge.py", "_build_completeness_cases.py", "display_judge.py", "v2_candidates/completeness_sample.py"],
    "互认面": ["outsider_verify.py", "conformance_run.py", "_build_conformance.py",
              "conformance_js/verify.mjs", "conformance_js/outsider_js.mjs",
              "conformance_js/freeze_crosscheck.mjs", "conformance_js/chain_crosscheck.mjs", "crosscheck_ct.py", "claim_lint.py", "build_coverage_matrix.py", "seal_package.py",
              "conformance/cases_state.json", "conformance/cases_graph.json",
              "conformance/cases_composite.json", "conformance/cases_checkpoint.json",
              "conformance/cases_binding.json", "conformance/cases_time.json", "conformance/cases_canon.json",
              "conformance/cases_coverage.json", "conformance/cases_completeness.json", "conformance/cases_display.json",
              "conformance/README_用例格式.md", "outsider_README.md",
              "spec/README_索引.md", "spec/01_graph_v4.md", "spec/02_composite_v1.md",
              "spec/03_ckpt_v1.md", "spec/04_binding_v1.md", "spec/05_time_v1.md", "spec/06_canon_v1.md", "spec/07_ct_interop_v1.md", "spec/08_completeness_v1.md", "spec/09_display_v1.md"],
    "判读与设计": ["竞品判读_第六遍_20261126.md", "竞品判读_第七遍_20261126.md",
                 "竞品判读_第八遍_nobuo_20261127.md", "竞品判读_第九遍_fassbender_20261127.md",
                 "竞品判读_第十遍_moore_ceg_20261127.md", "竞品判读_第十一遍_p10_溯源_20261127.md",
                 "主张修订_20261126.md", "判定记录字段规范_内部_20261126.md",
                 "生态壁垒_设计_20261127.md", "双实现记录_20261127.md", "整链双实现_20261127.md",
                 "交接说明_给外部实现者_20261127.md", "红队自查_用例覆盖_20261127.md", "判据覆盖矩阵_20261127.md", "对外口径卡_20261127.md",
                 "合作地图_20261127.md", "P0进度_20261127.md", "封存声明_20261127.md"],
    "证据": ["out/moat_run_20261126.json", "out/conformance_run_20261127.json",
            "out/conformance_js_20261127.json", "out/outsider_bundle_20261127.json",
            "out/outsider_report_20261127.json", "out/scitt_gapscan_20261126.json",
            "out/chain_inputs_20261127.json", "out/tsa_receipt_20261127.json",
            "out/tsa_payload_20261127.json", "out/tsa_token_20261127.tsr",
            "out/temporal_real_20261127.json", "out/ct_crosscheck_20261127.json", "out/claim_lint_20261127.json", "out/coverage_matrix_20261127.json", "tsa_cacert.pem", "tsa.crt"],
}


def main():
    rows, missing = [], []
    for g, files in GROUPS.items():
        for f in files:
            p = ROOT / f
            if not p.exists():
                missing.append(f)
                continue
            b = p.read_bytes()
            rows.append({"group": g, "file": f, "bytes": len(b),
                         "sha256": hashlib.sha256(b).hexdigest()})
    lines = [f"{r['sha256']}  {r['file']}" for r in rows]
    lines.sort()
    root = hashlib.sha256("\n".join(lines).encode()).hexdigest()
    body = {"profile": "zc/handoff-freeze-v1", "files": len(rows),
            "bytes": sum(r["bytes"] for r in rows), "missing": missing,
            "root_sha256": root, "rows": rows,
            "note": "内部留证；不对外发布。任一件改动一个字节，root_sha256 即变。"}
    (ROOT / "out" / "交付冻结_20261127.json").write_text(
        json.dumps(body, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"files {len(rows)} | bytes {body['bytes']} | missing {missing or 'none'}")
    print("root_sha256", root)
    return 0 if not missing else 1


if __name__ == "__main__":
    raise SystemExit(main())



