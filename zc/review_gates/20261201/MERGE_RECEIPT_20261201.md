# 合并与匿名复核回执（2026-12-01 收尾）

## 一、PR #1 已合并

| 项 | 值 |
|---|---|
| PR | `zhaoxinghua09-cell/lgd-passport#1` |
| 合并方式 | squash |
| 合并前 | `mergeable=True`、`mergeable_state=clean`、19 文件 / +5,714 行 / 5 commits |
| 合并 commit | `a5af798a184582a4d4dd713e49d1bceddf9c2147` |
| 合并后 main | `a5af798a`（与合并 commit 同一 sha） |
| 分支 | `zc/review-gates-20261201` 保留，未删 |

推送全程走 GitHub REST（本机 `git push` 到 github.com:443 不可用），token 取自本机 DPAPI 保险库，未落盘明文。

## 二、合并后从 main 匿名复核（不带 token、干净临时目录）

取回地址：`https://raw.githubusercontent.com/zhaoxinghua09-cell/lgd-passport/main/zc/review_gates/20261201/<文件名>`

| 文件 | 字节 | 与本地 sha256 一致 |
|---|---|---|
| standards_check_v5.py | 51,843 | ✅ |
| expert_sign_check.py | 4,787 | ✅ |
| universe_align.py | 8,012 | ✅ |
| REQ12_READING_20261201.json | 50,988 | ✅ |
| PUBLIC_GREEN_LIST.json | 21,394 | ✅ |
| 看板_十二门_20261201.html | 46,044 | ✅ |
| G10_G11_补法_20261201.md | 3,001 | ✅ |
| README.md | 3,167 | ✅ |

8/8 一致。在该目录复跑：

```
standards_check_v5.py --selftest → 58/58
expert_sign_check.py  --selftest → 11/11
universe_align.py     --selftest → 10/10
```

## 三、读数（合并后仍是这一版，没有因为合并变绿）

- 24 件 sent，**12 门全绿 0 件**，出口 `REFUSE`（exit 3）。
- **G10 0/24 → 3/24**：12 行补了 `universe` 与四域 `scope`（授权范围内、可回滚到 `.bak_20261201.json`），但其中 9 件的 S5/S9 从未真跑，分母无从写，故仍红。
- **G11 仍 0/24**：无任何 `expert/<id>.json`；验真器已就绪（11/11），等真人签。
- 竞品链接 **18/18** 当场 GET 命中（OpenID 四条、W3C CCG 三条、in-toto 三条、Witness、IETF 两条、Sigstore 两条、SPIFFE 三条、CNCF 审计一条）。

## 四、仍欠的账（一句一条，不粉饰）

1. **无关系第三方实跑 = 0**。所有「干净目录复跑」都是本人干跑，只能证明可复算，不能证明有外人跑过。
2. **G10 剩下 21 件**要真跑 S5（官方套件用例数）与 S9（匿名可及探测步数），不能只补字段。
3. **G11** 要真人签，且必须绑产物 sha256；我们没有、也不会代签。
4. **公开通过名单仍是空的**——因为 12 门全绿 0 件。这是给 OpenID Foundation「首批 14 家」那一格的老实回答：**我们现在没人上榜**。
5. PR 页面（github.com HTML）与匿名 API 在本机仍不通（403 / 连接无响应），所以「网页长什么样」这一项只能靠 raw 域名自证。
