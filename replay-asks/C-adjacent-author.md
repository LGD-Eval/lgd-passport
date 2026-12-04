粘贴即用 · 对象：邻域作者（已做过两次具名外部复跑的那位）

---

Your Core-02 material is why I am writing rather than just publishing: you recorded two named external replays with pinned revisions, and you said plainly that running your code against public expectations is neither independent nor blind.

I have the smaller version of that problem. My expectations were frozen and timestamped (FreeTSA 0x0B087D1A, `openssl ts -verify` OK) before any outside run, the kit replays in four commands, and the count of unrelated replays is 0.

Would you run it once — or point me at the people who ran yours, if they take on small ones?

curl -LO https://github.com/zhaoxinghua09-cell/lgd-passport/releases/download/v2026.12.04-interop-cose/interop-kit-cose-r4.zip
unzip interop-kit-cose-r4.zip && cd interop-kit-cose
pip install agent-evidence-vectors==0.39.0 -r requirements.txt
bash run.sh && python verify_frozen.py --from-reports .

What I am asking for is a pass/fail plus a difference report, not an endorsement. The freeze file states its own limit: it followed my own runs, so it cannot prove the numbers were unknown before the first run. Only an unrelated operator moves that line, which is why it is the only number I quote.

---

中文要点：直接引用对方「两次具名复跑 + 自陈既不独立也不盲」的先例；请其跑一次或介绍当初替他复跑的人；明确要的是通过与差异，不要背书；并说明冻结文件自己写明「只证明发布后未被改动」这一限制。
