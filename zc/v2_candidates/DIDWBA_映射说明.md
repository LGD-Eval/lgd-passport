# GB/Z 185.2 五段码 ↔ did:wba：能离线判的与不能的

## 一句话

**能离线判**：五段码结构是否合法、`did` 与码的绑定是否被改过。
**不能离线判**：从 DID 推出五段码——段 3（注册服务方）与段 4（请求方）由注册方分配，DID 侧没有这个信息。这一项我们记 `0/20`，是设计上的诚实留空，不是"没做完"。

## 一个会让人当场翻车的文本陷阱

标准里叫"五段"，但写成字符串是 **8 个点分部分**：

```
1.2.156.3088 . 2 . RS-CAICT-BJ . A379A6F6 . SERIAL-0001
└──── 段1 ────┘ 段2   段3          段4        段5
    （本身含 4 个点）
```

所以 `code.split(".")` 得 8 段。任何按"5 段"天真切分的实现，要么抛错、要么把 `1.2.156.3088` 和版本号错位成一格。我们把它写成一条显式用例（`naive-split-is-a-trap`，20/20 检出），因为第三方拿去解析一定会踩。

## 跑法与读数

```bash
python zc/v2_candidates/didwba_check.py --selftest
```

```
PASS 20/20 parse-5-seg
PASS 20/20 binding-offline-verify
PASS 1/1  tamper-caught
BY-DESIGN 0/20 derive-code-from-did（段3/4 由注册方分配，推不出）
PASS 20/20 naive-split-is-a-trap(8 parts, documented)
RESULT: PASS 五段码↔did:wba（离线部分）
```

## 绑定是什么形状

```json
{"did": "did:wba:example.com:agent:001",
 "code": "1.2.156.3088.2.RS-CAICT-BJ.A379A6F6.SERIAL-0001",
 "binding_hash": "sha256(did \\x00 code)"}
```

`binding_hash` 是 sha256，不是签名——**它只能证明"这两串是被人一起写下来的"，不能证明"注册方批准过"**。要证明后者，需要注册方签发（这是我们向信通院请求的字段与样例，不是本件能自己补的）。

## 不做什么（防误读）

- 不解析 DID，不连 ANP / 信通院服务；
- 不实现 registry 分配逻辑，不猜段 3/4；
- 不宣称与 ANP 已互认——只是把"离线能验的那一半"钉死。
