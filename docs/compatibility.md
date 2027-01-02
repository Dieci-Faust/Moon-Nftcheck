# IPv4 input 子集兼容性清单

M2.1 核对日期为 2026-12-27。2027-01-01（UTC）增加本地 M4.1 的[闭区间](port-ranges.md)和 M4.2 的[匿名端口集合](port-sets.md)。下表描述默认单链入口。显式 `--multi` 的跨表与同优先级处理见[多链语义](multichain.md)。输入是一份完整候选文本和已经到达本机 input 的 IPv4/TCP 五元组。确定裁决只对该观察点和已给条件有效。官方工具能否接受文本、工具模拟结果和实际内核裁决是三个独立问题。

## 规范与实现对照

| 检查点 | 官方语义或文法 | 本项目行为与验证 |
| --- | --- | --- |
| 表族 | 省略族名默认 ip。还有 ip6、inet、arp、bridge、netdev | 仅显式 `table ip NAME`。省略或其他已知族为未支持，未知族名为输入错误 |
| 名称 | 未引用标识符与全局词法记号有别，`last` 可作标识符，字段名受上下文制约 | 简单 ASCII 标识符最多 255 字节。允许 `Drop`、`last`、`dport`，拒绝 `drop`。带引号的名称未支持 |
| 排版 | 换行和分号均可分隔语句，`#` 后为注释 | LF 和 CRLF 可用，孤立 CR 报错。按 README 示例放置括号。不解析引号及续行。同行多规则保留起始列 |
| 入口 | 基础链由类型、hook 与优先级确定，链名本身不指定入口 | 只允许一个 `type filter hook input` 基础链。不同的简单链名可用。未支持普通链、其余有效的 IPv4 hook、第二条链及多表 |
| 优先级 | 同 hook 跨表按数值升序，同值次序未定义。可用命名优先级及偏移表达式 | 只保存 Int32 规范十进制值或 `filter` 对应的 0。超界为输入错误，偏移表达式未支持。不推测同优先级先后 |
| 策略 | 基础链省略策略时默认 accept，重复声明非法 | 必须显式声明一次 `policy accept` 或 `policy drop`。省略为未支持，重复为输入错误。空规则链直接取策略 |
| 网络条件 | IPv4 前缀按掩码匹配，`tcp dport` 匹配 TCP 目的端口 | 支持规范点分十进制 CIDR 与单个十进制端口。0.2.0 可用一个闭区间，等端点折为单值，倒序属于输入错误。包含 /0、/32 与端口 0、65535。两条件并存时必须同时满足。无条件裁决也可用 |
| 匿名集合 | nftables 1.1.3 的 SETS 和 set_list_expr 使用花括号及逗号，成员前后可换行，末逗号可选 | 仅 `tcp dport`，单值和不相交闭区间可混用。空、缺逗号、倒序或越界报 Invalid。重复、交叠、命名、嵌套、映射或超限报 Unsupported。成员可以相邻 |
| 终结与控制流 | accept 结束本链，后续基础链仍可能 drop。drop 结束规则集求值 | 验证整份文本后，按语句顺序采用首个命中。无命中才引用策略。拒绝多链、跳转、命名集合与未建模条件，绝不跳过它们再作裁决 |
| 纯匹配 | 一条规则可以只有匹配条件而没有终结动作 | 完整纯匹配未支持。可识别条件缺值、十进制端口或前缀越界均为输入错误 |
| 查询与证据 | nft 不定义本项目的 JSON 交换格式 | 每项五字段，保留重复和次序。位置指向候选或对照各自的原文。发生错误时不输出部分裁决 |
| iptables 对照 | 保存格式的结构、目标引用和内建链接口方向影响可用性 | 仅单个显式 filter 表，从 INPUT 追踪。先验全表结构，再看当前包。缺少上下文不能当作 DROP。REJECT 超出双裁决模型 |

`Invalid` 表示违反当前输入契约，不能据此推断所有版本的系统工具都拒绝该文本。`Unsupported` 仅说明检查器不能建模。`Incomplete` 表示缺少必要信息。三者均不得输出确定结果。

默认与多链入口使用同一解析器。0.2.0 接受 `440-450`、`{ 22, 440, 443, 450 }` 和 `{ 22, 440-450 }`，0.1.0 对三者均报未支持，见[版本对照](consumer.md#m42-同版号隔离复验)。`440-450,500-510` 需要集合括号，裸端口列表与额外谓词仍报未支持。`80-` 和 `-81` 缺端点，均为输入错误。查询中的 `dport` 始终只接受一个 JSON 整数。复核时参看[黑盒测试](../port_range_test.mbt)和[索引与预算测试](../port_range_wbtest.mbt)。[集合回归](../port_set_test.mbt)另核对跨行位置、来源和多链路径。历史 `nft-set` 的模型预期仍留在原样本中，[当前断言](../official_test.mbt)显式核对该记录和更新后的四项动作。

## 容易产生歧义的输入

- 在 nftables 1.1.3 中，`src/scanner.l` 第 854–876 行对前导零整数按八进制处理，另有十六进制记号。`022` 不能当成十进制端口 22，`/024` 也不能当作 /24。离线模型只对规范十进制数求值。CLI 去除单个 UTF-8 BOM、规则文本归一化 CRLF 都属于本地兼容处理。该版本词法器另有 CRLF 记号，不能根据本地通过推断工具接受原始字节。
- `src/scanner.l` 第 414–417、457 行与 `src/parser_bison.y` 第 2856–2858 行显示，`last` 作表名时可能使后续的 `never` 和 `used` 成为上下文记号。[M2.4 的 nft 1.0.9 实测](linux-check.md)确认两种组合都会被拒绝。仅这两种组合报输入错误，不将它们加入全局保留词。
- `src/evaluate.c` 第 5497–5571 行按族区分 hook。显式 `ip` 表下的 `ingress` 和 `egress` 为输入错误，`forward` 等已知 IPv4 hook 为未支持。未知简单类型或 hook 名称视为输入错误。
- `doc/nft.txt` 的优先级表对 `srcnat` 只列 postrouting，但同版本 `src/rule.c` 第 921–983 行的表还列出 input。依据实现，ip/input 的 `srcnat` 与 `raw`、`mangle`、`security` 均为未支持，`dstnat` 和 `out` 在该入口为输入错误。命名优先级解析另见 `src/evaluate.c` 第 5221–5268 行。离线模型只求值 `filter` 这一别名。

## 可复核依据

- [nft(8)](https://netfilter.org/projects/nftables/manpage.html) 的 ADDRESS FAMILIES、CHAINS、OVERALL EVALUATION OF THE RULESET、VERDICT STATEMENTS、INTEGER TYPE 和 TCP HEADER EXPRESSION。在线手册可能更新。
- [nftables 1.1.3 固定源码](https://netfilter.org/projects/nftables/files/nftables-1.1.3.tar.xz) 的 `src/parser_bison.y` 中，语句分隔见 1024、2061 行，hook 与优先级见 2685–2793 行，policy、名称与表族见 2825–2931 行，规则见 3091 行起。前缀长度与掩码见 `src/evaluate.c` 第 1253–1274 行。源码包 SHA-256 为 `9c8a64b59c90b0825e540a9b8fcb9d2d942c636f81ba50199f068fde44f34ed8`。
- `src/scanner.l` 中提取行首的全局简单名称字面量，排除上下文规则及语法明确允许的 `last`，与 [keywords.mbt](../keywords.mbt) 核对，双方均为 157 个词，差集为空。名称上限见 [Linux v6.12](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_tables_api.c)。其他版本需重新核对。
- [iptables 1.8.13 固定源码](https://netfilter.org/projects/iptables/files/iptables-1.8.13.tar.xz) 的 `iptables/xshared.c` 第 1988–2002 行。包 SHA-256 为 `1afcd33da9e8f913ace6a2126788162e207e26f5d5e29c6573c0e581ffc58b99`。Nftcheck 0.1.0 对照使用 Moon-Fwcheck 0.3.0 根包。

## 从 0.1.0 升级到 0.2.0

Nftcheck 0.2.0 改用 Fwcheck 0.5.0 的公开根包。唯一新增的公开签名是 [Chain::dport_cuts](m45.md)，既有调用无需改参数。两种解析入口都接受上述闭区间和匿名集合。依赖旧版拒绝这些输入的调用者需复核自己的输入限制。

上游 Packet::new 增加了可选 ctstate。本项目仍只传五元组，既不填入连接状态，也不构造 StateMatchClause。对照侧匹配到需要 conntrack 状态的既有样例时，仍在第二包报告 Unsupported 并保留条件名。缺少接口信息仍报 Incomplete。见[对照测试](../reference_test.mbt)和[依赖核对](consumer.md#020-依赖来源)。

## 复测

仓库根目录执行 `moon test --target wasm --deny-warn` 和 `moon test --target js --deny-warn`。优先查看 [规范样例](../compatibility_test.mbt)、[解析边界](../parser_test.mbt)、[四包预期](../scenario_test.mbt)、[查询](../queries_test.mbt) 和[对照预检](../reference_test.mbt)。这些测试不调用操作系统的包过滤工具。
