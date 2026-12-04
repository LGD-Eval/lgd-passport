粘贴即用 · 对象：语料维护者（发在他的 #821 评论里，不发邮件）

---

Not asking for a merge or a review — two questions, both answerable in one line.

Context: your admission contract (`AEE_CONSUMER_POLICY`, `admitted`/`policyCodes`, exit 0/1/2) reproduced 22/22 in two independent implementations — Python and Node, written separately against your README, per-member differential 0 of 22. Kit and frozen expectations are at `v2026.12.04-interop-cose`; the witness logic is unchanged from that README.

1. Would you rather I keep this as an external reproduction, or send it as a PR under `packages/admission` as an independent implementation?
2. If a PR, which language first — the second one costs an afternoon.

Separately, still open on my side: the `statement-expired` member `vc1d2e16ca13eaeb3` carries `exp` +82,800 s after its own `verificationTime`. `check_exp_direction.py` reproduces it in one command if you want that assertion in `check_vectors.py`; it is the same assertion this issue asked for, implemented rather than requested.

---

中文要点（如果要用中文回复）：不问合并、不问评审，只问两件事——是否要并入 `packages/admission` 当独立实现、若要则先要哪种语言；另重申 exp 方向矛盾仍成立，且断言器已实现、可一条命令复现，不必再等这个请求。
