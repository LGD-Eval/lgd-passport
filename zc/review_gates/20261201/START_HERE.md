# START HERE — what you can check in 15 minutes

This page is the single entry point. Everything below runs on a clean copy of this directory with Python 3 and no network (tested on 3.12 Linux / 3.13 Windows). Nothing here is evidence until a person outside this project does it; right now nobody has, and the project's own verdict is **REFUSE**.

## Track A — verify the published hashes yourself (about 5 minutes)

You do not need to trust the author's scripts. `outsider_verify.py` is one file, uses only the standard library, and does not import any other script here. It rebuilds the Merkle leaves and tree head from the raw records, walks every inclusion proof back to the root, and recomputes every prefix root.

```
python outsider_verify.py --dir . --gen d --run-by "<your name or handle>"
```

Exit code 0 means every check passed and your name is on the receipt; 1 means something failed. `--gen` accepts `v1`, `b`, `c`, `d` (tree sizes 8, 10, 12, 15). Receipt format: `OUTSIDER_VERIFY_RECEIPT.example.json` (an anonymous dry run, not a person).

## Track B — cosign a tree head (about 3 minutes)

If you are willing to say "I saw this head at this time", `witness.py` will sign it with a key you generate locally. Your key never leaves your machine.

```
python witness.py keygen --out my_key.json --name "<your name>"
python witness.py sign --head mlog_head_20261202d.json --key my_key.json --out my_sig.json --at "<ISO date>"
python witness.py verify --head mlog_head_20261202d.json --sig my_sig.json
```

Procedure and what a cosignature does and does not mean: `WITNESS_HOWTO_20261202.md`.

## Track C — hand the whole thing back (about 10 minutes)

Fill `OUTSIDER_PACK_who.template.json` with your own identity and relationship to this project, put your outputs under `files/`, then:

```
python outsider_intake.py --pack <your pack> --id OUT-EXTERNAL-01 --out external_01.json
```

Eight pre-checks run; any failure gives `REFUSE`, no partial credit. Passing gives `ACCEPT_CANDIDATE` only — the gate verdict is made later by the judge (`standards_check_v5.py`), not by this script. Details: `OUTSIDER_PACK_README_20261202.md`.

## Track D — take the package that is already prepared (about 10 minutes)

Fastest route, and the one most worth taking: a zip is ready and needs no arguments.

- Ask text you can forward as-is: `SHORT_INVITE_20261202.md` (one line, five lines, one reply).
- Full instructions: `INVITE_20261202.md`; package: `outsider_kit_16.zip`.
- Inside the package the order matters: fill the runner field in who.json **first**, then run run_me.py, then fill the rest and sign the expert file. Leave blank any review step you did not do — do not let anyone fill it for you.
- Send the whole folder back. Intake judges A1–A5 and answers ADMISSIBLE_CANDIDATE or REJECTED; candidate still is not a gate pass.

## What the numbers mean right now

`STATUS_20261202.md` holds every figure on one page, generated from the source JSON and recomputed by `status_check.py`. Today: 44 ledger rows, 24 already sent, **0 passing all twelve gates**, G11 0/24, zero external witnesses, zero external time anchors. These three tracks are the routes that move those numbers, and they require a person who is not the author.

---

# 从这里开始 —— 15 分钟能自己核的东西

这一页是唯一入口。下面所有命令都在本目录的干净副本上跑，只需 Python 3，不联网（实测 3.12 Linux / 3.13 Windows）。**在项目外的人真正跑过之前，这里任何内容都不是证据**；现在还没有人跑过，项目自己的判定是 **REFUSE**。

## A 路径 —— 自己核发布出去的哈希（约 5 分钟）

不需要相信作者的脚本。`outsider_verify.py` 是单文件、只用标准库、不 import 本目录任何其他脚本：自己从原始记录重建叶子与树头，逐条把包含证明走回根，重算全部前缀根。

```
python outsider_verify.py --dir . --gen d --run-by "<你的名字或账号>"
```

退出码 0 = 全过且回执上有你的署名；1 = 有不过的项。`--gen` 可填 `v1`、`b`、`c`、`d`（树大小 8、10、12、15）。回执格式见 `OUTSIDER_VERIFY_RECEIPT.example.json`（那是匿名干跑，不是人）。

## B 路径 —— 给树头做见证签名（约 3 分钟）

愿意留下「我在这个时间看到过这个头」这句话，就用 `witness.py` 在本地生成密钥并签名，私钥不出你的机器。

```
python witness.py keygen --out my_key.json --name "<你的名字>"
python witness.py sign --head mlog_head_20261202d.json --key my_key.json --out my_sig.json --at "<ISO 日期>"
python witness.py verify --head mlog_head_20261202d.json --sig my_sig.json
```

流程与「一个见证签名说明什么、不说明什么」：`WITNESS_HOWTO_20261202.md`。

## C 路径 —— 把整件事交回来（约 10 分钟）

照 `OUTSIDER_PACK_who.template.json` 填你自己的身份与和本项目的关系，产物放 `files/`，然后：

```
python outsider_intake.py --pack <你的包> --id OUT-EXTERNAL-01 --out external_01.json
```

八条预检，任何一条不过即 `REFUSE`，不打折。全过只给 `ACCEPT_CANDIDATE` —— 门禁结论由判器 `standards_check_v5.py` 后判，不在这支脚本里下。细节见 `OUTSIDER_PACK_README_20261202.md`。

## D 路径 —— 直接用已经备好的包（约 10 分钟）

最快的路，也是最值得走的一条：包已经备好，不用带参数。

- 可以直接转发的邀请文：`SHORT_INVITE_20261202.md`（一行版、五行版、被问回报时的一段）。
- 完整说明：`INVITE_20261202.md`；包：`outsider_kit_16.zip`。
- 包内顺序：**先**填 who.json 里的 runner，再跑 run_me.py，然后补其余字段并签签字件。没做过的复核步骤照实留空——不要让任何人替你填。
- 整个目录发回即可。收件判器判 A1–A5，给 ADMISSIBLE_CANDIDATE 或 REJECTED；候选仍然不等于过门。

## 现在的数字是什么

`STATUS_20261202.md` 一页写全，由 `build_status.py` 从源 JSON 生成、`status_check.py` 逐个回算。今天：台账 44 行、已发出 24、**十二门全绿 0 件**、G11 0/24、外部见证人 0、外部时间锚 0。能让这些数字变的只有 A、B、C 三条路径，且都需要一个不是作者的人。
