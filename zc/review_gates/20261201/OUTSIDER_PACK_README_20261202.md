# 给外部跑者的收件说明（模板）

这不是证据，是一份格式说明。谁跑、跑出什么，都由跑的人填；我一个字段都不代填。

## 包长这样

```
<pack>/
  who.json      身份与关系声明（照 OUTSIDER_PACK_who.template.json 填）
  files/        你的产物（日志、输出、截图都行）
  sig.json      可选：Ed25519 签名（pubkey / sig / msg 均 base64）
```

## 交回来会发生什么

跑 `python outsider_intake.py --pack <pack> --id OUT-EXTERNAL-01 --out external_01.json`，八条预检：

1. `runner` 非空、且不是我名下的三个账号；
2. `evidence_class` 不能空、不能是 `self-run`；
3. `relationship` 只能是 `none / unrelated / no-relation`；
4. `relationship_source` 必须是 http 开头的可公开链接；
5. `run_date` 形如 `2026-12-02`、`host` 非空；
6. 每个声明的文件真实存在，`sha256` 对得上（前 16 位或全 64 位）；
7. 有 `sig.json` 就必须验签通过；没有签名不算错，但会被记成 `signature: absent`，不会被当成有签名；
8. 任何一条不过 → `REFUSE`，不降级、不"通融一下"。

通过只会得到 `ACCEPT_CANDIDATE` —— **候选**。是否满足 G5 要拿到评审机上由判器决定，我不在这里替判器下结论。

## 现在这个入口是空的

`OUTSIDER_PACK_who.template.json` 故意留空：拿它直接跑必然 REFUSE。入口做好了，人还没来。这一格（C8 无关系第三方复现、C9 真人签字）只能由外面的人填。
