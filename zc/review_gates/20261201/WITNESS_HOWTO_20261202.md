# 怎么成为见证人（三步，不需要读我们的代码）

你不需要相信运营方，只需要相信你自己的密钥和这个 12 行的校验。

## 第 1 步：生成你自己的密钥

```bash
python witness.py keygen --out my-witness-key.json --name "你的名字或机构"
```

输出里的 `public_key_hex` 是你的身份，可以公开；`seed_b64` 是私钥，**不要外发**。

## 第 2 步：签当前树头

```bash
python witness.py sign --head mlog_head_20261202c.json --key my-witness-key.json --out my-witness-sig.json
```

签的是三件事：`log_id`、`size`、`root`。你**不需要下载任何日志条目**。

当前树头（2026-12-02）：

```
size = 12
root = b70151378d53a4e91e5039fc145ce4e461b17bfdd79df3ac4318fb33e0e5ca52
```

## 第 3 步：让别人能验你的签名

```bash
python witness.py verify --head mlog_head_20261202c.json --sig my-witness-sig.json
```

`verify=OK` 表示：这个公钥确实签过这个 size 和 root，且两者与树头一致。任一处被改，都会判红。

# 这个工具证明什么、不证明什么

**能证明**：某个公钥签过某个树头；签名与 `size`/`root` 绑定，改任一处都验不过；拿别人的公钥冒充、随机串替换、缺字段，都判红（自测 7/7，投毒 5 条）。

**不能证明**：签名的人跟运营方没关系。这一点脚本判不了，只能靠人——关系声明、可核查身份、可追溯的公开记录。所以「有几个见证人」永远要由人给出，不能由工具自报。

**本仓里的 demo 签名**（`witness_demo_sig_20261202.json`，witness=`operator-demo`）是运营方自己签的，**只算演示**：它证明工具链能跑通，不构成外部见证。请勿把它当成第三方背书。

# 运营方需要做什么

拿到你的 `public_key_hex` 和签名文件后，运营方把它们登记进 `OPERATOR_20261202.json` 的 `witnesses` 数组，并把「关系声明来源」写成可直达的链接。在此之前，`witnesses` 会一直是空数组——空着比写着假话强。
