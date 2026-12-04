# Three asks, three audiences, nothing sent on your behalf

Drafts only. Nothing here has been mailed, DM'd or mentioned to a named person; the
public copy is issue #4, which solicits nobody in particular. Sending to a named
human is a decision with a sender's name on it, so it stays with you.

Common core, in one line: run four commands, send three lines, be named only if you
say so. Everything below is that, tuned to what each reader already cares about.

---

## A. A peer engineer who already works with COSE / SCITT / attestations

Subject: `a 10-minute replay, and a difference would be more useful than a match`

```
I have a small interop kit that reads three corpora and answers a policy-conditioned
admission question in two languages. Its expectations were frozen and timestamped
(FreeTSA 0x0B087D1A) before anyone outside ran it, so a replay is a pass/fail rather
than an argument.

  curl -LO https://github.com/zhaoxinghua09-cell/lgd-passport/releases/download/v2026.12.04-interop-cose/interop-kit-cose-r4.zip
  unzip interop-kit-cose-r4.zip && cd interop-kit-cose
  pip install agent-evidence-vectors==0.39.0 -r requirements.txt
  bash run.sh && python verify_frozen.py --from-reports .

Send back three lines: the exit status and the verdict line, your OS plus Python and
Node versions, and any layer where a number differs with the member ids. A difference
is the interesting outcome — it means either my frozen file is wrong or the kit does
not reproduce across environments.

I would record your name, date, environment and pinned revisions, or "an unrelated
operator, anonymous" if you prefer. Your employer and accounts never appear. No
endorsement is implied or asked for.
```

中文版（同一件事，可直接粘）：

```
我有个小互操作包，能读三套语料，并用两种语言回答一个受策略约束的「准入」问题。它的期望值在任何外部复跑之前就冻结并加了时间戳（FreeTSA 0x0B087D1A），所以复跑是判定，不是讨论。

四条命令（见英文部分）。回三行：退出码与结论行、你的系统与 Python/Node 版本、任何与冻结值不一致的层与成员 id。差异比一致更有价值——要么我的冻结文件错了，要么这包跨环境不可复现。

具名只在你说可以时记：姓名、日期、环境、钉住的版本；不说就记「一位无关操作者，匿名」。不涉你的雇主与账号，也不暗示任何背书。
```

---

## B. The upstream maintainer of the corpora (as a comment, not an email)

Post on `probityai/agent-evidence-vectors#821`:

```
Not asking for a merge or a review — asking whether you want the admission reader
maintained anywhere other than my repo.

Context: your admission contract (policy on AEE_CONSUMER_POLICY, admitted/policyCodes,
0/1/2) reproduced 22/22 in two independent implementations, Python and Node, with a
per-member differential of 0. The kit and the frozen expectations are at
v2026.12.04-interop-cose; the witness logic is unchanged from your README.

Two questions, either answer fine:
1. would you rather I keep it as an external reproduction, or send it as a PR under
   packages/admission as an independent implementation?
2. if the latter, which of the two languages do you want first — the reader is small
   enough that the second one costs an afternoon.

Also still open on my side: the exp direction contradiction in vc1d2e16ca13eaeb3 stands
as filed; the direction checker reproduces it in one command if you want it in CI.
```

中文要点：#821 上不发邮件而发评论；只问两件事——要不要并入 `packages/admission`、若要则先要哪种语言；并重申 exp 方向矛盾仍成立、断言器可一条命令复现。

---

## C. An adjacent author who already ran named external replays

Their own record is the reason this ask is credible: two named replays with pinned
revisions, expectations frozen before runs, and an explicit disclaimer that it was
neither independent nor blind. Address that directly.

```
Your Core-02 material is the reason I am writing rather than just publishing: you
recorded two named external replays with pinned revisions, and you said plainly that
they ran your code against public expectations, so it was neither independent nor blind.

I have the smaller version of that problem. My expectations are frozen and timestamped
(FreeTSA 0x0B087D1A) before any outside run, the kit replays in four commands, and the
count of unrelated replays is 0. Would you run it once — or point me at whoever ran
yours, if they take on small ones?

The honest ask is a pass/fail plus a difference report, not an endorsement: the file
says my freeze follows my own runs, so it cannot prove the numbers were unknown before
the first run. Only an unrelated operator can move that line, which is why it is the
only number I am quoting.
```

中文要点：直接引用对方"两次具名复跑 + 明说既不独立也不盲"的先例；请其跑一次，或介绍当初替他复跑的人；明确要的是通过/不通过与差异，不要背书。

---

## Disclosure that travels with every version of these

- The freeze followed my own runs; it proves the numbers were not moved after
  publication, not that they were unknown before the first run.
- One author, one operator, two languages. Breadth is 2, not 4.
- The single failing member is a corpus-side sign error, filed upstream, not a reader
  gap.
- No third-party replay exists today. Every number quoted above is a dry run until one
  does.

# 三种措辞，三个对象；没有一封是以你的名义发出的

以上只是草稿。除公开的 issue #4（它不指向任何人）之外，没有给任何具名的人发过邮件或私信——给具体的人发信是带着发信人署名的决定，那一步留给你。

共同内核一句话：跑四条命令、回三行、具名须本人同意。上文只是按每个读者已经在意的事重新措辞。随每一版附带的披露四条：冻结在自跑之后、只有一位作者两种语言（广度是 2 不是 4）、唯一失败项是语料侧符号错、今日第三方复跑为零——所以在有人跑之前，引用的一切数字仍只是干跑。
