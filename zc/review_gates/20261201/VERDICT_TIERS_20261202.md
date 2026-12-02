# 判词从两档改五档（学自对手，用在自家）

Tag: `verdict-tiers-20261202`。件：`one_check.py`（v2）、`VERDICT_TIERS_20261202.json`、本篇。

## 1. 为什么改

复盘 `aos-standard/catalog` 的 `anchors_verify.py`（pin `anchors-verify-v0.4`）时看到一件事：它把"验过"拆成独立几档，每档一个 exit code，并在规范正文里明写**不得把 PARTIAL / UNATTESTED / UNPINNED 当作 OK**。

我们自己的 `one_check.py` 只有 `SELF_CHECK_OK` / `REFUSE` 两档。后果很实际：**"跑了但只验到一个源"和"根本没取到锚"都长成同一个红字**，读的人无法分辨，写材料时也容易把前者当"验过了"。

## 2. 改成什么样

| 判词 | exit | 条件 |
| --- | --- | --- |
| `OK` | 0 | 六步全绿，且两源皆验（区块头 + RFC 3161），信任根是钉住的那把 |
| `PARTIAL` | 3 | 主体绿，但第二时间源未验通——"验了，没验全" |
| `UNATTESTED` | 2 | 锚步骤未执行（offline）：没有任何位置绑定 |
| `UNPINNED` | 4 | 未给钉住的信任根（`--no-pin`）：信任根取自流本身，不可引用 |
| `FAILED` | 1 | 主体步骤红 / 超时 / 缺件 |

两个刻意的取舍：

- **第二时间源单独红，不判 FAILED，判 PARTIAL。** 一个源证成和两个源都证成不是同一句话；但不该因此把整条判死。
- **缺件、超时一律 FAILED。** 拿不到不等于"还好"。
- 非 OK 时额外打印 `NOTE 不得把 <判词> 当作 OK 引用`，把这句话钉在输出里，不靠读文档记住。

## 3. 实测（本机，2026-12-02）

| 模式 | exit | 判词 |
| --- | --- | --- |
| `--selftest` | 0 | `SELFTEST OK 6/6` |
| `--offline` | 2 | `UNATTESTED` |
| `--offline --no-pin` | 4 | `UNPINNED` |
| 默认（联网六步） | 0 | `OK`（两源皆验、信任根已钉） |

自测 6 例覆盖五档，含故意把 `rfc3161` 打成 RED 得 PARTIAL、把核心步打成 TIMEOUT 得 FAILED。

## 4. 没有变的东西

**发布级判定一个字没动**：12 门全绿仍 **0/24**、签字门 **0/24**、外部见证人 **0**、回执仍 `UNSIGNED`。

`one_check` 的 `OK` 只覆盖**本机六步自检**，不等于项目通过、不等于第三方验证。这次改的是"本机这一层怎么措辞"，不是"能不能发"。

## 5. 口径

`run_by: same operator`；不改对手的仓、不提 PR；五档命名与 exit code 对齐其规范，是为了两边对话时能指同一档，不是宣称我们符合他们那份契约（那需要按 AEE 的 statement 层写验器，见 `AEE_PROBE_20261202.md`）。
