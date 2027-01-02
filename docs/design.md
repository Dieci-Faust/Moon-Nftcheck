# 首轮设计与依据

本轮要回答的问题是，给定同一组已经到达本机 input 的 IPv4/TCP 查询，两份策略各自在哪里做出裁决。只处理随附的合成场景及同一文法的变体。结果仅适用于输入文件和指定的观察点。

## 前期核对（2026-12-27）

| 资料 | 观察与选择 |
| --- | --- |
| [nft(8) 的 CHAINS、OVERALL EVALUATION OF THE RULESET、VERDICT STATEMENTS](https://netfilter.org/projects/nftables/manpage.html) | `ip` 对应 IPv4，链的入口取决于 hook。input 在本机投递处。filter 优先级别名为 0。同 hook 的基础链跨表按优先级数值升序，同值顺序未定义。accept 结束当前基础链，后续链仍可 drop。必须先检查整份文本。 |
| [nft(8) 的 OPTIONS](https://netfilter.org/projects/nftables/manpage.html) 和 [iptables-restore(8)](https://man7.org/linux/man-pages/man8/iptables-restore.8.html) | `nft --check` 检查命令有效性，`iptables-restore --test` 解析并构造规则集。两者都不能证明真实逐包裁决。本轮未运行这些命令。 |
| [google/nftables v0.3.0](https://github.com/google/nftables/tree/v0.3.0)（Apache-2.0） | 用 Go 和 Netlink 操作 Linux nftables。可参照链属性的区分。引入它需要 Go 与 Linux 接口，还要跟进其 API 变化，仍需自建文本解析和离线裁决。 |
| [knftables v0.0.20](https://github.com/kubernetes-sigs/knftables/tree/v0.0.20)（Apache-2.0） | 面向 Kubernetes 的 Go 接口，封装 nft 命令。事务接口和测试替身适合检查配置操作。引入它还要维护二进制版本及平台依赖，无法直接给出本例的逐包证据。 |
| [Moon-Fwcheck v0.3.0 根接口](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/00229a37fce219b64696ff517eae9aab92919b41/pkg.generated.mbti)（Apache-2.0）与[生态约定](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/647faa3f88667149d45aecb4e528a66965894641/docs/ecosystem.md) | 附件 probe 在 Wasm 和 JS 分别通过，已核对注册表版本。现有公共 API 足够，无需主仓改动。没有公开的 compare、verify、trace_path。 |

独立项目的价值在于能分别定位 nft 与 iptables 的裁决，并在表达式超出模型时给出具体原因。维护成本主要来自 nft 新文法、跨链语义和上游发布 API 的兼容测试。控制成本的方式是限定文法和输入范围，暂不引入转换器、内核或另一种语言的语义实现。

## 边界与执行顺序

1. `parse_nft` 对整份文本做结构校验，构造单一基础链。表名和链名只作标识。限定 `type filter hook input`，记录 priority 的数值和显式 policy 的来源行。nft 省略策略会默认 accept，首轮只接受明确声明的策略，省略时报告未支持。第二条链或第二张表使整份输入超出范围。
2. 每条规则持有语句顺序、来源行列、网络条件和终结动作。用发布包的 `IpRange`、`Protocol`、`PortRange` 和 `MatchSpace` 表达条件。候选规则按文本顺序调用 `matches_v4`，首个命中终止本链，只有遍历结束才使用策略。解析一次后可对多个查询批次求值。
3. `Chain::evaluate` 校验有序 JSON 数组，保留重复项。仅可选对照使用 `parse_iptables_v4`、`analyze_table_topology`、`Packet::new` 和 `trace_packet`。先检查整张表，再从 `filter/INPUT` 追踪。显式裁决引用规则位置，默认裁决引用 policy 或 INPUT 声明位置。两侧的行列分别解释。
4. CLI 只读显式传入的文件，完整求值成功后才输出。错误分为输入错误、未支持和信息不足，附带输入位置与原因。上述状态不产生任何 ACCEPT/DROP 行。结果不能外推到其他包、其他链或实际主机可达性。

## M1.1 判定约束

**名称和语句。** 对照 [nftables 1.1.3 源码](https://netfilter.org/projects/nftables/files/nftables-1.1.3.tar.xz) 中的 `src/scanner.l` 与 `src/parser_bison.y`。在本项目允许的简单名称字符集中，排除 157 个全局词法记号。更新 `keywords.mbt` 时核对无条件生效的词、仅在特定上下文生效的词以及 `identifier` 产生式显式允许的 `last`。例如 `dport` 只在对应协议上下文中具有特殊含义。名称长度依据 [Linux v6.12 的表与链属性限制](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_tables_api.c)，256 字节中预留一字节给结尾 NUL。

**输入错误与未支持。** 重复 policy、缺少匹配值、优先级超出 Int32、孤立 CR 属于输入错误。完整但缺少终结动作的匹配、未声明显式策略、变量、命名集合和地址集合超出本项目的求值范围。先检查整份输入，避免因为某个包命中较早的规则就跳过后续文本校验。nft 共享行上的规则用起始列区分，语句先后顺序独立于行号。

**端口筛选。** 每条规则只保存一次。目的端口为单值或等端点区间时按此端口分组，宽区间、匿名集合和不限端口规则进入公共列表。两组都按语句序号递增。对端口 p 的查询，只有其他单值端口的规则被排除，它们必然无法匹配。归并时每步取两组中序号更小的规则，通过 `matches_v4` 检查网络条件，若有匿名集合再检查成员资格。任意一组用完后顺序扫描另一组余项。因而首个命中与线性遍历一致，早期不限端口的规则仍可覆盖后续的精确端口规则。

设 R 为总规则数，G 为公共列表中的规则数，E(p) 为精确端口桶中的规则数，M 为匿名集合成员总数。建索引和保存成员占用 O(R + M) 空间，每个查询最多检查 G + E(p) 条规则。若所有规则均不限定端口，仍需最多检查 R 条。索引只优化 nft 一侧。

**对照预检。** 先检查显式保存格式、解析诊断、额外表和 INPUT 声明。一次批量求值只对整张 filter 表执行一次上游拓扑检查。FW004（循环）和 FW005（非法或缺失跳转目标）阻止本批次返回裁决。FW006（孤立链）及普通规则遮蔽均不据此判错。按实际追踪结果区分未建模目标、条件不足和步数上限。首轮使用上游 0.3.0，[Nftcheck 0.2.0](compatibility.md) 使用上游 0.5.0。该检查限于上游模型，不能证明系统一定能加载整份规则。

**方向与错误位置。** 依据 [iptables 1.8.13](https://netfilter.org/projects/iptables/files/iptables-1.8.13.tar.xz) 中的 `iptables/xshared.c`，直接挂在 INPUT 的规则不能带输出接口，OUTPUT 不能带输入接口。通过上游公开规则字段检查，避免把注释中的选项当作实际参数。FORWARD 和自定义链不套用这两条限制。上游会把错误的 `COMMIT extra` 标为未提交，故有解析错误时优先显示其实际位置。仅缺少提交行时保留信息不足。

## M3.4 与 M4.1 的复用边界

[M3.4 消费端验证](consumer.md#010-单独安装记录)固定到 Mooncakes 0.1.0。M4.1 当时未改变模块名、版本或公共签名，解析入口与两种求值方式共用同一份条件表示。候选规则检查次数和对照追踪步数分别计费，任一失败均不交付部分结果。

[闭区间](port-ranges.md)只分割一次，两个端点分别检查进制和规范十进制格式。使用公开根包的 `PortRange::new(low, high)` 验证范围及顺序，然后交给 `MatchSpace::new` 与 `matches_v4`。不引入另一套网络匹配函数。宽区间与不限端口同时参加有序归并，即使目的端口失配，每次实际检查也消耗一次预算。单值、等端点与现有端口桶共享相同的过滤条件，桶内仍需检查来源 CIDR。区间只读五元组，因此不改变同级链独立性或必经条件。

## M4.2 匿名端口集合

[语义表](port-sets.md)先固定了交换顺序的六条查询、反例和限额。词法扫描只在允许的 `tcp dport` 或 `ip saddr CIDR tcp dport` 后打开集合，保留原始语句坐标。用有界 StringBuilder 累积到右括号，保留换行，分号中断未闭合集合。制表符替换为单个空格。整个操作数占一个外层词，正文按逗号逐项解析，先限制长度和原始成员数再排序，所有表共享全文计数。

集合项复用同一个十进制端点解析和根包 `PortRange::new`。每个集合按下界排序，逐对调用 `overlaps`，容许相邻，拒绝重复与交叠。0.3.0 的 `PortSet::from_ranges` 会自动合并相邻和重叠项，`PortSet::contains_port` 逐项扫描，因此这里保留独立的有序 PortRange 数组。对端口 p 二分查找第一个上界 ≥ p 的区间，再调用 `contains_port`。此前所有项都在 p 以下，若该项下界已经大于 p，此后也不可能命中。避免上界加一和逐端口展开。

集合规则的 MatchSpace 约束来源与协议，目的端口先用 any。只有该空间和成员资格同时满足才命中。集合不进入精确桶，即使只有一个元素也只占公共列表一条。扣费点保持在选择候选时，来源失配、集合失配和命中各只计一次。解析 m 项的排序成本 O(m log m)，查询 O(log(m+1))，跨度不影响费用。保持私有规则表示，公共接口及 CLI 不增加计费字段。

## 先验验收表

| 序号 | 查询 | nft | iptables |
| --- | --- | --- | --- |
| 1 | 203.0.113.9 → Redis 6379 | DROP 规则 5 | DROP 规则 7 |
| 2 | 203.0.113.9 → HTTPS 443 | ACCEPT 规则 4 | ACCEPT 规则 6 |
| 3 | 203.0.113.9 → SSH 22 | DROP 策略 3 | DROP 策略 3 |
| 4 | 192.0.2.10 → SSH 22 | ACCEPT 规则 6 | ACCEPT 规则 8 |

只将 nft 源前缀从 /24 改为 /30，第 4 项变为 nft 策略 DROP，对照仍命中第 8 行。再向样本加入同 hook 的第二条基础链，要求在求值前停止。另测无效端口、字段缺失和未知条件，防止误报默认拒绝。
