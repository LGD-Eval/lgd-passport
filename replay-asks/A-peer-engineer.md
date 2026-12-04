粘贴即用 · 对象：同行工程师（已熟悉 COSE / SCITT / 证明语句）

---

我做了个小互操作包，读三套语料，用 Python 和 Node 两种实现回答一个受策略约束的「准入」问题。期望值在任何外部复跑之前就冻结并加了时间戳（FreeTSA 0x0B087D1A，openssl verify OK），所以复跑是判定，不是讨论。

四条命令：

curl -LO https://github.com/zhaoxinghua09-cell/lgd-passport/releases/download/v2026.12.04-interop-cose/interop-kit-cose-r4.zip
unzip interop-kit-cose-r4.zip && cd interop-kit-cose
pip install agent-evidence-vectors==0.39.0 -r requirements.txt
bash run.sh && python verify_frozen.py --from-reports .

回三行就够：① verify_frozen.py 的退出码与结论行；② 你的系统 + Python/Node 版本；③ 任何与冻结值不一致的层，附成员 id。

差异比一致有用——要么我的冻结文件错了，要么这包跨环境不可复现，两种我都宁愿先听你说。

具名只在你说可以时记：姓名、日期、环境、钉住的版本；不说就记「一位无关操作者，匿名」。不写你的雇主和账号，也不暗示任何背书。当前无关复跑计数是 0，这条消息是为了改这个数字，不是描述它。
