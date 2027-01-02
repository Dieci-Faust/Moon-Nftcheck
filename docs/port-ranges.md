# M4.1 · 单个 TCP 目的端口闭区间

0.2.0 支持单个闭区间，0.1.0 只接受单个数值端口。本节只扩展 nft 的 `tcp dport`，不改变五元组 JSON、iptables 保存格式或[多链契约](multichain.md)。

[M4.2](port-sets.md)另支持花括号内的匿名数值集合。区间本身可用[当前源码](../candidate_test.mbt)和[0.1.0 对照](consumer.md#m42-同版号隔离复验)分开复测。

## 手算回放

第 3 行显式 `policy accept`，第 4 行 `tcp dport 8000-8002 drop`，第 5 行 `tcp dport 8001 accept`。只交换第 4、5 行，查询顺序不变。每条规则有 8 个前导空格。

| TCP 目的端口 | 区间在前 | 单值在前 |
| --- | --- | --- |
| 7999 | ACCEPT 策略 L3 | ACCEPT 策略 L3 |
| 8000 | DROP 规则 L4 | DROP 规则 L5 |
| 8001 | DROP 规则 L4 | ACCEPT 规则 L4 |
| 8002 | DROP 规则 L4 | DROP 规则 L5 |
| 8003 | ACCEPT 策略 L3 | ACCEPT 策略 L3 |

在仓库根目录用 [range-first.nft](../fixtures/range-first.nft)、[exact-first.nft](../fixtures/exact-first.nft) 和 [range-packets.json](../fixtures/range-packets.json) 复跑。

```sh
moon run cmd/main --target wasm -- fixtures/range-first.nft fixtures/range-packets.json
moon run cmd/main --target wasm -- fixtures/exact-first.nft fixtures/range-packets.json
```

8001 的动作变了，行号恰好没变。8000、8002 的命中行移动，动作不变。不能仅按命中行或允许数量判断差异。

## 文法、反例和证据

按[固定归档与摘要](compatibility.md)核对 nftables 1.1.3。手册 `doc/payload-expression.txt` 315–329 行将 TCP 目的端口标为 inet_service，`src/datatype.c` 829–845、867–873 行限定 16 位。`src/parser_bison.y` 4486–4498 行和 `tests/py/inet/tcp.t` 第 14 行给出范围与 `33-45` 样例。`src/evaluate.c` 1328–1335 行拒绝负跨度并折叠等端点，2697–2717 行的跨日特例只适用于 meta hour。进制参照 `src/scanner.l` 854–876 行。该版本 `src/netlink_linearize.c` 480–509 行传入两端值。[Linux v6.12 的 nft_range_eval](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_range.c#L23-L40) 在 EQ 下仅对低于下界或高于上界的值判失配，故两端均包含。以下还包含本项目自己的排版和诊断约定，未调用系统工具。

| 输入 | 处理 |
| --- | --- |
| `0-65535`、`8000-8002` | 两端均包含，要求 LOW ≤ dport ≤ HIGH。可在前面加 `ip saddr CIDR`，必须同时满足 |
| `0-0`、`443-443`、`65535-65535` | 等同单值，保留原始规则位置 |
| `81-80`、`65535-65536`、`65536-65537` | Invalid，不交换、不截断 |
| `-80`、`80-`、`80--81`、`80-81-82`、缺整个值 | Invalid，缺端点或数字结构错误 |
| `022-80`、`80-0100`、`0x10-32` | 与旧单值一样，可能是其他进制，Unsupported。不会转成十进制 |
| `08-90`、`80-0099`、`+80-81` | Invalid，既非规范 ASCII 十进制，也非可识别的八进制 |
| `80 - 81`、`80:81`、`80-81,90`、服务名、命名集合、变量、额外条件或完整匹配无动作 | Unsupported。范围只允许一个词中的一个 ASCII 短横线 |

先验证整份候选。第一条无条件允许或较早组拒绝，都不能掩盖末条无效区间。沿用语句首行列，同行次序按语句序号。前链允许后仍可被后链拒绝。同级一个拒绝时该链必经，两个拒绝时两者都只是可能到达，顺序未知。

## 预算

区间只存一次。等端点走精确端口索引，非单值区间和不限端口规则共用按原文排序的列表。与精确端口候选按语句序号归并，每次检查一条候选扣一次预算，包括端口或来源失配。空间 O(R)，每链每包至多检查 R 条规则，与跨度无关。包含 4,096 条宽区间的链在 2,048 次全失配后恰好用完 8,388,608 次检查，再加一项应整批停止，标准输出为空。跨链与同级共享该预算，保留 128 条链、65,536 个路径成员和其余[输入限制](../README.md)。

[压力脚本](../scripts/stress.py)还用两条同级链各分担 2,048 条宽区间，确认预算不会按链重置。2,048 包恰好耗尽预算，逐包核对两个必经策略位置 L3:40 和 L2054:40，组内顺序未知。反向检查用 4,096 条 `0-0` 和 2,049 个非零端口查询，等端点走单值桶，应全部返回默认策略。末条错误及跨链超额都须退出 2 且 stdout 为空。
