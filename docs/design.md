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

**输入错误与未支持。** 重复 policy、缺少匹配值、优先级超出 Int32、孤立 CR 属于输入错误。完整但缺少终结动作的匹配、未声明显式策略、变量和集合超出本项目的求值范围。先检查整份输入，避免因为某个包命中较早的规则就跳过后续文本校验。nft 共享行上的规则用起始列区分，语句先后顺序独立于行号。

**端口筛选。** 每条规则只保存一次。若目的端口为单值，就按此端口分组，其余规则进入公共列表。两组都按语句序号递增。对端口 p 的查询，只有其他单值端口的规则被排除，它们必然无法匹配。归并时每步取两组中序号更小的规则，仍交给 `matches_v4` 检查全部网络条件。任意一组用完后顺序扫描另一组余项。因而首个命中与线性遍历一致，早期不限端口的规则仍可覆盖后续的精确端口规则。

设 R 为总规则数，G 为不限定目的端口的规则数，E(p) 为端口 p 的规则数。建索引占用 O(R) 空间，每个查询最多检查 G + E(p) 条规则。若所有规则均不限定端口，仍需最多检查 R 条。索引只优化 nft 一侧。

**对照预检。** 先检查显式保存格式、解析诊断、额外表和 INPUT 声明。一次批量求值只对整张 filter 表执行一次上游拓扑检查。FW004（循环）和 FW005（非法或缺失跳转目标）阻止本批次返回裁决。FW006（孤立链）及普通规则遮蔽均不据此判错。按实际追踪结果区分未建模目标、条件不足和步数上限。该检查限于上游 0.3.0 的模型，不能证明系统一定能加载整份规则。

**方向与错误位置。** 依据 [iptables 1.8.13](https://netfilter.org/projects/iptables/files/iptables-1.8.13.tar.xz) 中的 `iptables/xshared.c`，直接挂在 INPUT 的规则不能带输出接口，OUTPUT 不能带输入接口。通过上游公开规则字段检查，避免把注释中的选项当作实际参数。FORWARD 和自定义链不套用这两条限制。上游会把错误的 `COMMIT extra` 标为未提交，故有解析错误时优先显示其实际位置。仅缺少提交行时保留信息不足。

## 先验验收表

| 序号 | 查询 | nft | iptables |
| --- | --- | --- | --- |
| 1 | 203.0.113.9 → Redis 6379 | DROP 规则 5 | DROP 规则 7 |
| 2 | 203.0.113.9 → HTTPS 443 | ACCEPT 规则 4 | ACCEPT 规则 6 |
| 3 | 203.0.113.9 → SSH 22 | DROP 策略 3 | DROP 策略 3 |
| 4 | 192.0.2.10 → SSH 22 | ACCEPT 规则 6 | ACCEPT 规则 8 |

只将 nft 源前缀从 /24 改为 /30，第 4 项变为 nft 策略 DROP，对照仍命中第 8 行。再向样本加入同 hook 的第二条基础链，要求在求值前停止。另测无效端口、字段缺失和未知条件，防止误报默认拒绝。
