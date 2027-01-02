# M4.2 · 匿名 TCP 目的端口集合

M4.2 当时沿用 0.1.0 版号，匿名集合纳入 0.2.0。注册表的 0.1.0 只支持单个端口。仅扩展 IPv4 filter/input 的 `[ip saddr CIDR] tcp dport { ... } accept|drop`，沿用[闭区间](port-ranges.md)与[多链契约](multichain.md)。

## 手算先验

第 3 行第 44 列为显式默认允许。第 4、5 行均从第 9 列开始。交换 `tcp dport { 22, 8000-8002 } drop` 和 `tcp dport 8001 accept`，其他输入不变。括号内是每包检查的候选规则数。

| dport | 集合在前 | 单值在前 |
| --- | --- | --- |
| 22 | DROP L4 (1) | DROP L5 (1) |
| 7999 | ACCEPT policy L3 (1) | ACCEPT policy L3 (1) |
| 8000 | DROP L4 (1) | DROP L5 (1) |
| 8001 | DROP L4 (1) | ACCEPT L4 (1) |
| 8002 | DROP L4 (1) | DROP L5 (1) |
| 8003 | ACCEPT policy L3 (1) | ACCEPT policy L3 (1) |

只有 8001 的动作改变。另一组先让优先级 -10 允许，再让同级 A、B 分别拒绝集合 `{22,8000-8001}`、`{8001-8002}`，其余默认允许。8000 只有 A 必经，8001 两链都可能且都非必经，8002 只有 B 必经。7999 两链均必经且可到后组。每个到达该组的包都要评估 A、B 各一条候选。

## 文法依据和反例

固定 [nftables 1.1.3 归档和摘要](compatibility.md)。`doc/nft.txt` 的 SETS、`tests/py/inet/tcp.t` 16–21 行给出匿名集合和端口实例。`src/parser_bison.y` 4516–4548、1028–1030 行规定至少一个成员、成员两侧的可选换行和末逗号。`src/evaluate.c` 1328–1335 行处理区间方向和等端点。该版本有匿名区间自动合并逻辑（1944–1948、5204–5208 行）。`tests/shell/testcases/optimizations/dumps/skip_merge.nft` 第 19 行列出 TCP 目的端口区间集合，`src/intervals.c` 165–207 行展示合并行为。以下限制是本项目的可验证子集，不据此断言上游对重复或重叠的所有行为。

| 输入 | 预期 |
| --- | --- |
| `{65535,0,80-81,82,83-83}` | 支持无序、相邻和等端点，两端包含，仅匹配 TCP 目的端口。来源条件须同时满足 |
| `{22}`、`{ 80-81 }`、`{22, 443,}` | 支持单成员和一个末逗号。成员两侧允许空格、制表及各一次换行，支持行末 # 注释。左括号跟随 dport 同行，右括号与动作同行，沿用外层词间空白 |
| `{}`、`{,22}`、`{22,,443}`、`{22 443}`、缺右括号 | Invalid，拒绝空项、分隔错误和缺失结构。分号不能跨越集合 |
| `{81-80}`、`{65536}`、`{80-}`、`{08}` | Invalid，端点沿用 M4.1，不交换或截断 |
| `{22,22}`、`{80,79-81}`、`{1-3,3-5}` | Unsupported，仅支持不相交成员。不同规则可以重叠，按原文首命中 |
| `{022}`、`{0x16}`、`{http}`、`{80 - 81}`、嵌套、命名、映射、额外条件或超限 | Unsupported，不猜测其他进制或服务名，不展开集合。ip6/inet、跳转、状态仍在范围外 |

无条件允许或前链拒绝都不能掩盖后续坏规则。证据和诊断取规则起始物理行列，同一行多语句保留列，后续语句按真实行列定位。输入须整份预检，批次失败不输出前缀。

## 资源边界

- 现有 2,097,152 UTF-16 码元全文上限和 16,384 条语句不变。集合整体占外层 32 词中的一个词。单集合含花括号上限 16,384 UTF-16 码元，按 CRLF 归一及去行末注释后计，保留空格和 LF。单集合最多 1,024 个成员，全文件跨链共 16,384 个，等端点按一个成员计。
- 每条集合规则只进入公共候选列表一次，单成员集合也如此。按低端点排序、检查相邻项是否交叠，二分判断成员资格，禁止按跨度展开。每组 m 项的排序成本 O(m log m)，成员存储 O(m)，每次查询最多 O(log(m+1))。单值和集合外等端点仍走原精确桶。
- 原文归并时每条被检查的规则只扣一次，来源或成员失配仍扣一次，不同端口的精确桶不扣。先命中即停。同级所有可能链、不同组共用每批 8,388,608 次预算。保留 8,192 查询、128 条链和 65,536 路径成员上限。两条同级链各 2,048 条失配规则 × 2,048 包应全部成功，下一次检查须整批退出 2 且 stdout 为空。

## 交接与复跑

使用[集合在前](../fixtures/set-first.nft)、[单值在前](../fixtures/set-exact-first.nft)和[相同六包](../fixtures/set-packets.json)。在源码副本中运行以下命令。旧包另按[同版号隔离复验](consumer.md#m42-同版号隔离复验)检查，普通回归无需安装旧版 Nftcheck。

```sh
for TARGET in wasm js; do
  moon test candidate_test.mbt --target "$TARGET" --deny-warn
  moon test port_set_test.mbt port_set_wbtest.mbt --target "$TARGET" --deny-warn
  moon build --target "$TARGET" --release --deny-warn
  moon run cmd/main --target "$TARGET" --release -- fixtures/set-first.nft fixtures/set-packets.json
  moon run cmd/main --target "$TARGET" --release -- fixtures/set-exact-first.nft fixtures/set-packets.json
done
python -B scripts/crosscheck_sets.py
python -B scripts/stress.py
python -B scripts/mutations.py
```

2027-01-01（UTC）在 Windows 验收。每端候选隔离测试 1 项，集合[黑盒](../port_set_test.mbt)及[白盒](../port_set_wbtest.mbt)合计 11 项，含复审新增的同行第二条语句 32 与 33 词列号回归。独立解释器按原文和成员原顺序扫描。两端 release 核对手算和生成的 700 条路径，临时白盒逐项核对实际计费，[详见差分说明](differential.md)。命令行的满额及超额结果单独断言。仅验证合成输入，没有调用宿主规则工具，不推断操作系统接受所有文法或实际主机可达性。
