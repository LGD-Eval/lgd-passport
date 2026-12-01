# 外人可复算清单（2026-12-02）

以下每一条都能在**没有任何凭据**的环境里跑：`git clone --depth 1` → `cd zc/review_gates/20261201` → 照抄命令。期望输出照实写的是 2026-12-02 在 Linux（Python 3.12.11）匿名克隆里的实测结果，不是推测。

| # | 要验的东西 | 命令 | 期望 |
|---|---|---|---|
| 1 | 日志算法自测 | `python3 mlog.py --selftest` | `自测结论：17/17 通过`，exit 0 |
| 2 | 树头 + 包含证明 + 前缀根 + 一致性证明 | `python3 mlog.py verify --log mlog_20261202d.jsonl --head mlog_head_20261202d.json --proofs mlog_proofs_20261202d.json --prefixes mlog_prefix_heads_20261202d.json --consistency mlog_consistency_20261202d.json` | `size=15 root=2e7eb7cb… verify=OK（含前缀根）（含一致性证明）`，exit 0 |
| 3 | 旧头是新头前缀（只花 3 个节点） | `python3 -c` 调 `mlog.verify_consistency(12,15,…)` | `True`（证明 3 个 32 字节节点，旧根 `b7015137…` 与新头对上） |
| 4 | 见证工具自测 | `python3 witness.py --selftest` | `自测结论：7/7 通过`，exit 0 |
| 5 | 已公开的见证签名确实签过当前头 | `python3 witness.py verify --head mlog_head_20261202d.json --sig witness_demo_sig_20261202d.json` | `witness=operator-demo verify=OK`，exit 0 |
| 6 | 拿错头去验同一个签名 | 同上，但 `--head mlog_head_20261202c.json --sig witness_demo_sig_20261202d.json` | `verify=FAIL`，`签名里的 size/root 与头里的不符`，exit 1 |
| 7 | 公开名册可复算 | `python3 verify_registry.py --registry registry_20261201.json` | `version=1.0.0 items=24 all_green=0 verdict=REFUSE` + `复算一致`，exit 0 |

第 6 条是重点：它不是"跑通"，而是"该红的时候真红"。签名绑 `size` 和 `root`，换个头就验不过。

# 这些命令证明不了什么（写死，免得被误读）

1. **不能证明有第三方看过这个树头**。第 5 条验的是"某公钥签过某头"，签名者是谁、跟运营方有没有关系，脚本判不了。当前 `OPERATOR_20261202.json` 的 `witnesses` 是空数组——事实如此。
2. **不能证明时间**。没有任何第三方时间戳，也没有链上锚。
3. **不能证明十二门都过了**。第 7 条恰恰给出 `all_green=0 verdict=REFUSE`：名册复算一致，结论就是"不合格"。

# 文件哈希（同批公布，便于比对）

```
mlog.py                         17,101  c0a2fbb0047876e8
mlog_20261202d.jsonl             2,305  ab92a0dec33fd11a
mlog_head_20261202d.json           174  61eb56f78829addb
mlog_consistency_20261202d.json  7,464  72c322a832fe0443
witness.py                       6,650  7035ca77686b3d21
witness_demo_sig_20261202d.json    411  fedd2c048eebde3c
```
