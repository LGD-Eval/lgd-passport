# PAUSED 2026-12-03 — do not run this yet

> **RETRACTED 2026-12-04: the 99-suite headline in this handoff is withdrawn; the reproducible reading is 62 suites / 3,249 vectors / 1 disagreement.**
> Kit: release `v2026.12.04-outsider62` (sha256 `58affd70c00e806eb6fe2865ae302244a8899837a82dec3bc07e5cd27dc5ef5f`); see `CORRECTION_20261204_RETRACT_99.md`. 99 套口径已撤回，可复现读数 62 套 / 3,249 例 / 1 分歧。
> **The PAUSED state applies to the 99-suite attempt described below, not to the 62-suite kit.** The 62-suite kit is runnable now (release `v2026.12.04-outsider62`); what is still missing is an unrelated third party actually running it. 下文 PAUSED 只针对 99 套尝试；62 套包现在可跑，缺的是无关系第三方真跑一次。

We ran this handoff ourselves and it does not work as written. The runner shipped in the kit (`run_suites.py`) covers **62 suites**, while the headline figure is 99 suites / 4,261 cases. In `0.39.0` the same runner prints `3249/3249 answered, 102 disagreements, 62 suites`, exit 1. So the number in this file is not reproducible with this kit — that is our packaging defect, not a corpus finding.

The version gate below is already applied. A runner that covers all 99 (or that refuses to run when coverage is short) is being built and will be gated before the invitation resumes. Until then, please treat "verified reproducible" as **not available** for this kit.

# Outsider handoff — 2026-12-03

Four steps, no token, no access to our repo. Run it and post your own numbers; if you get different numbers, that is the most valuable result.

# 外人实测交接包 · 2026-12-03

给“愿意接的人”看的，只有四步，不依赖我们的环境，也不需要信任我们。目标是让他跑出**他自己的**读数，然后把回执贴回 issue。


## Step 0 — version gate (run this first)

```
python -c "import importlib.metadata as m; print(m.version('agent-evidence-vectors'))"
```

It must print `0.39.0`. Then, and only then, run the suite. **Hard rule:** `run_suites.py` must print `99 suites`, `4261 cases`, `0 divergences`, exit `0`.

If you see anything else — 62 suites, 3016 cases, 421 divergences, exit 1 is the exact failure we hit ourselves on a machine with 0.36.3 installed — that is **our packaging defect, not a finding about the corpus**. The kit's own error hint still says `0.36.3`; it is wrong and a fix is pending. Please report it as a defect instead of publishing it as a result.


## 你需要什么

- 一台能访问 github.com 与 pypi.org 的机器，Python 3.10+。
- 不需要我们的仓库权限，不需要任何 token。

## 四步

```
python3 -m venv v
v/bin/pip install agent-evidence-vectors==0.39.0 agent-evidence-verify cryptography
```

```
curl -LO https://github.com/zhaoxinghua09-cell/lgd-passport/releases/download/v2026.12.03-outsider99/outsider99-kit-20261203.zip
sha256sum outsider99-kit-20261203.zip     # 期望 96A7743A728A07D0 开头的 sha256，全文见同目录 .sha256
unzip outsider99-kit-20261203.zip && cd outsider99-kit-20261203
```

```
python3 run_suites.py            # 期望：99 suites, 4261 cases, 0 divergences
```

```
# 第三方视角的第三方：用上游自己的判器判上游自己的语料
cp -r v/lib/python3.*/site-packages/agent_evidence_vectors/corpora/vectors-ocsf-decision w
cd w
curl -O https://raw.githubusercontent.com/probityai/agent-evidence-vectors/main/corpora/vectors-ocsf-decision/check_vectors.py
../v/bin/python check_vectors.py   # 期望：33 members, 0 failures
```

## 什么算“你跑通了”

1. zip 的 sha256 与随包 `.sha256` 一致（逐字节，不看文件名）。
2. `run_suites.py` 打出 `99` / `4261` / `0`，且退出码 0。
3. 用上游 `check_vectors.py` 得到 `33 members, 0 failures`（dns 那套期望 `33 of 33 members behave as MANIFEST.json declares`）。
4. 如果你得到**不同**的读数，那就是最有价值的结果：请把命令、Python 版本、完整输出贴到 issue，我们按它是真分歧处理。

## 回执模板（贴到 https://github.com/zhaoxinghua09-cell/lgd-passport/issues/2）

```
machine: <OS / Python 版本>
zip sha256: <实际值>
run_suites: <suites> suites, <cases> cases, <divergences> divergences, exit <code>
upstream reader: <原文那行输出>
unrelated to author: yes / no
```

## 边界（先讲清楚，免得被当成承诺）

- 这套东西证明的是“语料与判据可被独立复跑”，**不证明**我们的结论被第三方认可。
- 我们不提供报酬、不要求好评；判错也照登。
- 若你跑出分歧，我们不修改你的回执，只追加说明。
