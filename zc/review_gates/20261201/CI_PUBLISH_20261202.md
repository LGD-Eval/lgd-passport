# CI / publish.yml：从「每推必红」到「未配置即跳过」

Tag: `ci-publish-20261202`. Repo `zhaoxinghua09-cell/lgd-passport`. Machine-readable twin: `CI_PUBLISH_FIX_20261202.json`.

## 1. 原来的症状，以及一个被撤回的判断

最近 15 次 `publish.yml` 运行全部 `conclusion=failure`，`event=push`，且 `actions/runs/<id>/jobs` 返回 `total_count=0`。

我先前把这件事归到「PyPI trusted publisher 与 NPM_TOKEN 没在账号侧配好」。**这个判断撤回**：`jobs=0` 说明失败发生在作业创建之前，也就是工作流校验/派发阶段，压根没走到任何一步；账号侧的解释没有任何证据支撑。

## 2. 实测出来的两条真原因

1. **它确实被 push 派发。** 运行记录里 15 条全是 `event=push`，而回读的文本只声明 `release` + `workflow_dispatch`。文本与运行记录互相矛盾，以运行记录为准。
2. **`if` 里直接引用 secrets。** 原文件有 `if: ${{ secrets.NPM_TOKEN != '' }}`。GitHub 的 `if` 不认 `secrets` 上下文，这类错误在校验阶段就结束，表现正好是「有 run、jobs=0、没有步骤状态」。

## 3. 改法（两次提交 d1f0e1b、d51077b）

- 触发只留 `release[published]` 与 `workflow_dispatch`，push 不再发布。
- 任何 `if` 不再碰 `secrets`；npm 令牌改走 job 级 `env: NODE_AUTH_TOKEN`。
- PyPI 作业由仓库变量 `PYPI_TRUSTED_PUBLISHER == 'on'` 开关；npm 作业由 `NPM_PUBLISH == 'on'` 开关。
- 两条路径都保留「跳过说明」，未配置时干净退出，而不是让状态页上挂一条红。

## 4. 验证（不是推断）

| 动作 | 结果 |
| --- | --- |
| dispatch run `46864542623`（`d1f0e1b`） | 作业被创建：**2 个**。pypi `skipped`（变量未设），npm `failure` |
| npm 步骤日志 | 构建成功 `lgd-passport-2.0.2.tgz`（3 文件 / 10.4 kB），`PUT https://registry.npmjs.org/lgd-passport` 返回 **E404** |
| dispatch run `46864793084`（`d51077b`） | `conclusion=skipped`，两作业均 `skipped` |
| 修后继续 push | 不再出现 publish 运行；这两次提交也未见 `review-gates` 运行（只改了 `.github/workflows`，与路径过滤一致） |

E404 的读法：`NPM_TOKEN` **是存在的**，npm 也通过鉴权、也把包打出来了；挂掉是因为 `lgd-passport` 这个包名在该账号下不存在、令牌也无权创建。所以「令牌没配」这一条也不成立，真实缺口是**包名未创建**。

## 5. 还剩什么才算真发布

1. 在持 `NPM_TOKEN` 的账号下创建 `lgd-passport` 包（或先占名），再把仓库变量 `NPM_PUBLISH` 置 `on`。
2. 为仓库注册 PyPI trusted publisher，再把 `PYPI_TRUSTED_PUBLISHER` 置 `on`。
3. 在此之前，两条发布线都没有发出任何东西——状态页照写「未发布」，不靠一个绿色勾暗示已发布。

## 6. 口径

`conclusion=skipped` 只等于「没红」，不等于「发布成功」。外部节点 lgd 仍 0、对端实跑仍 0、全绿门仍 0/24；本轮所有运行都是我自己触发，按纪律记为同操作者干跑，不进任何外部计数。
