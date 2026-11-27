# `zc/canon-v1`：规范 JSON 的严格性判据

## 为什么补这一份

索引里早就写了"canonical JSON"，但只约束了**生成**（键排序、无空格、hex 小写），没约束**输入**。别人递过来一份带 `null`、带 `1.0`、集合乱序的文档，我方此前会照单接收。

`draft-moore-scitt-ciris-ceg-04` 把这些写成硬拒：

> "Every array inside refs is a set, and **a set out of order is refused**."

> "**An empty refs is refused**: absence is its one encoding."

> "no float or null"

三句都是**编码层的坑**，不是他们的发明，是别人踩出来的。

## C1–C5

| 判据 | 判什么 | 原因码 |
|---|---|---|
| C1 | 全文不得出现 `null`（缺席只能由**缺字段**表达） | `NULL_PRESENT` |
| C2 | 不得出现浮点字面量（`1.0` / `1e3`） | `FLOAT_PRESENT` |
| C3 | 声明为集合的数组必须**按规范序**、且无重复 | `SET_UNORDERED` / `SET_DUPLICATE` |
| C4 | 声明为集合的数组**不得为空** | `EMPTY_SET` |
| C5 | `*_sha256` / `*_hex` 字段必须 64 位小写（`pubkey_hex` 例外，32 字节裸钥） | `HEX_MALFORMED` |

不可解析 → `PARSE_ERROR`。

## 两条为什么要单独立

**浮点**：`1.0` 与 `1` 在 Python 里是不同对象、在 JS 里 parse 后同值，跨语言一过就裂。**不进浮点**是保证"同输入同哈希"的最省事办法。

**空集 vs 缺字段**：空数组可以被解释成"我查过了，没有"；缺字段只能被解释成"没给"。这两者混同，等于让人用一个 `[]` 就把"缺证据"伪装成"已确认无此项"。**所以空集必须拒，且只在明确允许"空集有意义"的字段上才不拒。**

## 输入

```json
{"text": "<原始 JSON 文本>", "spec": {"set_keys": ["edges", "statements"]}}
```

判的是**原文**，不是 parse 之后的物件——浮点在 parse 阶段就丢了，只有原文还留着。

## 输出

```json
{"profile":"zc/canon-v1","aggregate":"Failed","reasons":["FLOAT_PRESENT","SET_UNORDERED"],
 "problems":["C2 出现浮点字面量…","C3 edges 集合未按规范序…"],"canon_sha256":"<64 hex>"}
```

## 界限

- 本判据只查**编码**，不查语义；查语义的是 graph / composite / binding。
- `set_keys` 由调用方显式声明，**不做推断**：猜哪个数组是集合，等于自己给自己开门。
