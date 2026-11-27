# Changelog

## 2.0.1 — 2026-11-27

`zc/` 以模块名 `lgd_zc` 进入 wheel，`pip install lgd-passport` 从这一版起不再只拿到 1.2.2 那套校验器。至此 `2.0.x` 的版本号与能力才真正一致。

- 新增 `python -m lgd_zc` 与 `lgd-zc` 两个等价入口，一条命令跑 Python 侧与 Node 侧全量并判一致性；最后一行仍是 `VERDICT MATCH/MISMATCH/INCOMPLETE`。
- wheel 内含 106 条验收用例与 8 个 `.mjs` 交叉校验脚本（`conformance/`、`conformance_js/`、`spec/`、`v2_candidates/`），安装后无需仓库即可自跑。
- 干净虚拟环境实测：`python -m lgd_zc` → `PY 106/106 | JS 106/106`、`VERDICT MATCH`、exit 0；`lgd_passport selftest` 30/30；`didwba_check.py --selftest` PASS（20/20 解析、20/20 绑定、1/1 篡改、20/20 陷阱，derive 记 BY-DESIGN）。
- 目录未改名：仓库里仍叫 `zc/`，只在打包时映射为 `lgd_zc`，避免占用顶级模块名。

## 2.0.0 — 2026-11-27

版本号在 `pyproject.toml` 与 `js/package.json` 两处统一到 `2.0.0`，与仓库 tag `v2.0.0` 对齐；**PyPI 尚未发布 2.0.0**，`pip install lgd-passport` 目前仍装到 1.2.2。本条只理顺版本账，不代表已发版。

- `zc/` 第二版候选：十族验收用例 106 条 / 65 条判据，Python 与 Node 两套互不共享代码；`python zc/run_all.py` 出 `PY 106/106 | JS 106/106`、`VERDICT MATCH`。
- `zc/v2_candidates/` 新增 `didwba_map.py` / `didwba_check.py`：GB/Z 185.2 五段码 ↔ `did:wba` 离线绑定，20 例；`derive-code-from-did` 记 0/20（段 3/4 由注册方分配，推不出，属设计留空）。
- 文档化陷阱：五段码文本上是 8 个点分部分（首段 `1.2.156.3088` 自带 4 个点），按 5 段切会错位；该用例 20/20 检出。

## 1.2.2 — 2026-11-27

Now on PyPI (`pip install lgd-passport`). README install line corrected to the index name, with the release wheel kept as the no-index fallback. No verifier logic changed; the four readings below are the same run as 1.2.1.

- `selftest` 30/30, Node `negctl` 8/8, vector set 43/43 (error codes 21/21), parity 11/11 — all on the home machine, Python 3.13.18 / cryptography 50.0.2 / Node 22.23.2.

## 1.2.0 — 2026-11-27

First public release. Everything below was previously run only on the author's machine; the published numbers remain first-party dry runs.

- Python and Node implementations, no shared code, same semantics.
- `selftest` 30 checks; every negative must fail for the stated reason and carry a stable code.
- Vector set 43 checks: 8 JCS vectors, 1 golden bundle, 21 negatives, 6 identifier-resolution cases, 7 revocation cases, 4 status-list (TSL-shaped) cases.
- Cross-implementation parity 11 checks; error-code agreement 21 codes.
- Absorbed from published drafts: status-list/TSL interop (bit width 1/2/4/8, zlib, out-of-range rejection), identifier-equals-key-thumbprint binding (RFC 7638), passport TTL ceiling 86400 s, local ceiling on revocation-list staleness 3600 s.
- Not implemented, and stated as such: post-quantum candidate algorithms, selective disclosure (SD-JWT), a strong equality between identifier and responsible subject.

## Unreleased

- Nothing yet.



