# 外人包 v2：三条命令，一份回传（2026-12-02）

这个包的目的只有一个：**让不属我们的人也能在十分钟内跑出结果，并把结果原样发回来**。
它不解释为什么重要，只告诉你怎么跑、跑完看什么、回传什么。

## 你需要的

- Python 3.10+（其余只用标准库）
- 可选：`ots` 命令行（`pip install opentimestamps-client`）。没有也能跑，那一步会记 SKIP，不会假装通过
- 能联网（取比特币区块头）

## 三步

```bash
unzip outsider_kit_v2.zip && cd outsider_kit_v2
python outsider_run.py
```

会得到三行状态和一条判词：

```
registry_aggregation   OK    STATUS AGG_OK
interop_shape          OK    STATUS SHAPE_OK
time_anchor            OK    STATUS ANCHORED
VERDICT CONSISTENT
WROTE .../external_node_result.json
```

## 跑完要做什么

1. 打开 `external_node_result.json`，把 **runner**（你的名字或"anonymous runner #1"）、**platform**、**date_utc** 三个字段填上。这三个字段我们故意留空，不代填——它们是"这是谁跑出来的"唯一凭证。
2. 把这份 JSON 原样发回（邮箱或 issue 均可），**不要**改里面的 `verdict` 和任何哈希。
3. 如果你跑出 `INCONSISTENT`，也请原样发回，**不要**重跑到通过为止。失败那一次的记录比事后一份漂亮结果有用。

## 判词什么意思

- `CONSISTENT`：在这台机器上，三件自检都过了。**不等于** 12 门全绿，**不等于** 我们的对外主张被认可。
- `INCONSISTENT`：至少一件红了。先看是哪一步红，再看 `steps[].last_line`，然后原样回传。

## 包里是什么

| 文件 | 作用 |
|---|---|
| `outsider_run.py` | 一条命令跑三件，写回传 JSON |
| `registry_second_check.py` | 名册聚合层的第二实现（九条） |
| `interop_bridge.py` | 门禁回执形状与来源校验（九条） |
| `ots_verify_any.py` | 任意 (文件, .ots) 的时间锚核验（V0–V7） |
| `registry_20261201.json` 等 | 被验的数据与证据 |

## 已知的不覆盖

- 不验 UIBC 侧任何东西；本包只有 lgd-passport 这一条线。
- 不覆盖逐件 12 门布尔（那些来自台账录入，不能从产物反推）。
- 不提供签名：回执是 `UNSIGNED`，包里也没有私钥。

---

# Outsider kit v2 — three commands, one receipt (2026-12-02)

The only purpose: let someone who is **not us** run it in ten minutes and send the result back untouched.

```bash
unzip outsider_kit_v2.zip && cd outsider_kit_v2
python outsider_run.py        # -> external_node_result.json
```

Fill `runner`, `platform`, `date_utc` yourself — we deliberately left them empty, because they are the only
evidence of who ran it. Send the JSON back as-is, including `INCONSISTENT`. Do not rerun until it passes.

`CONSISTENT` means three self-checks passed on your machine. It does **not** mean the 12 gates are all green,
and it does **not** mean anyone has endorsed the project.
