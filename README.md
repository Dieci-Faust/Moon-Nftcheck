# moon-nftcheck

[![三平台 CI](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/workflows/ci.yml) · [Mooncakes](https://mooncakes.io/docs/Dieci-Faust/moon_nftcheck) · [MIT 许可证](LICENSE)

基于 MoonBit 的 IPv4 nftables 离线检查器。可追踪 TCP 查询在多条 input 基础链中的裁决路径，并与 iptables 的 INPUT 链对照。

默认模式按[单链样例](fixtures/input.nft)逐项列出命中的规则或默认策略及原文行号。加上 `--multi` 可追踪多张表中的基础链。另传一份 iptables 保存文件即可查看同一组查询在 `filter/INPUT` 的停止位置。程序只读传入的本地文件，不读取主机规则，不修改防火墙，不发送测试包。

## 从 Mooncakes 引入 0.2.0

当 Mooncakes 可解析 Nftcheck 0.2.0 和 Fwcheck 0.5.0 时，在使用方的 MoonBit 模块根目录运行以下命令。

```sh
moon update
moon add Dieci-Faust/moon_nftcheck@0.2.0
moon tree --json
```

只需直接添加 Nftcheck。它通过 Mooncakes 引入唯一的外部依赖 `Dieci-Faust/moon_fwcheck@0.5.0`。在调用方的 `moon.pkg` 中导入根包。

```moonbit
import {
  "Dieci-Faust/moon_nftcheck" @nft,
}
```

将规则和查询的文本内容传给 `@nft.parse_nft(rules).evaluate(packets)`。多链输入使用 `@nft.parse_ruleset(rules).evaluate(packets)`。两个入口都支持 `tcp dport 8000-8002` 和 `tcp dport { 22, 8000-8002 }`。单链还可用 [`Chain::dport_cuts`](#从解析好的单链取得目的端口切点) 读取分段边界。

**从 0.1.0 升级。** 既有调用无需改参数。旧版只接受单值端口，原先报未支持的区间和匿名集合现在可能返回裁决。需要复现旧行为时，使用 `moon add Dieci-Faust/moon_nftcheck@0.1.0`，传递依赖为 Fwcheck 0.3.0。详见[版本差异](docs/compatibility.md)和[依赖核对](docs/consumer.md)。

## 从源码运行

安装 [MoonBit 稳定工具链](https://www.moonbitlang.com/download/) 和 Node.js 26（JS 入口需要 `process.getBuiltinModule`，支持 Node 22.3 以上）。以下示例使用 [`moon.mod`](moon.mod) 标为 0.2.0 的源码，需能从 Mooncakes 取得 Fwcheck 0.5.0。

```sh
git clone https://github.com/Dieci-Faust/Moon-Nftcheck.git
cd Moon-Nftcheck
moon update
moon tree --json
moon run cmd/main --target wasm -- fixtures/input.nft fixtures/packets.json fixtures/after.v4
```

根模块的依赖树中应只有一个 `Dieci-Faust/moon_fwcheck@0.5.0`，来源为 `registry`。可省略最后一个参数，仅运行 nft 侧。

```sh
moon run cmd/main --target js -- fixtures/input.nft fixtures/packets.json
```

三参数示例的输出如下。

```text
#1 nft=DROP rule L5 iptables=DROP rule L7
#2 nft=ACCEPT rule L4 iptables=ACCEPT rule L6
#3 nft=DROP policy L3 iptables=DROP policy L3
#4 nft=ACCEPT rule L6 iptables=ACCEPT rule L8
```

第 1 项是 Redis 规则明确拒绝，第 2 项是 HTTPS 规则放行，第 3 项是外部 SSH 落到默认拒绝。第 4 项的源地址 `192.0.2.10` 属于管理网，两侧分别命中第 6、8 行。只将 nft 侧的 `192.0.2.0/24` 改为 `192.0.2.0/30`，第 4 项就会变成 `nft=DROP policy L3 iptables=ACCEPT rule L8`。

每一列的行号只指向本列文件。四包结果一致仅说明这四项查询在指定入口上的表现。[Linux 隔离检查](docs/linux-check.md)另行验证了两份规则能通过指定版本的工具检查。未执行内核逐包实测。

## 端口区间与规则换序

[区间在前](fixtures/range-first.nft)时，默认允许，先拒绝 `8000-8002`，再允许 `8001`。[单值在前](fixtures/exact-first.nft)只交换两条规则。用[相同的五条查询](fixtures/range-packets.json)运行两次。

```sh
moon run cmd/main --target wasm -- fixtures/range-first.nft fixtures/range-packets.json
moon run cmd/main --target wasm -- fixtures/exact-first.nft fixtures/range-packets.json
```

仅第 3 项（8001）由 DROP 变为 ACCEPT，两版都命中第 4 行。8000 和 8002 仍被拒绝，命中位置由第 4 行移到第 5 行。7999 和 8003 均走默认策略。详见[逐包手算与区间边界](docs/port-ranges.md)。

## 匿名端口集合

[集合在前](fixtures/set-first.nft)时，`tcp dport { 22, 8000-8002 } drop` 先于 `tcp dport 8001 accept`。[单值在前](fixtures/set-exact-first.nft)只交换这两行。默认允许，按[六项查询](fixtures/set-packets.json)顺序比对。

```sh
moon run cmd/main --target wasm -- fixtures/set-first.nft fixtures/set-packets.json
moon run cmd/main --target wasm -- fixtures/set-exact-first.nft fixtures/set-packets.json
```

| 目的端口 | 集合在前 | 单值在前 |
| --- | --- | --- |
| 22、8000、8002 | DROP L4 | DROP L5 |
| 7999、8003 | ACCEPT 策略 L3 | ACCEPT 策略 L3 |
| 8001 | DROP L4 | ACCEPT L4 |

可混用单值和不相交的闭区间。相邻成员有效，重复和交叠报告未支持，空集和倒序报告输入错误。集合内可以在成员前后换行，也可保留一个末逗号。规则位置指向起始行列。详见[语义表、反例与预算](docs/port-sets.md)。

## 对照区间与集合（本地 M4.3）

[固定清单](fixtures/m43/manifest.json)把上面四份规则放在同一组六包上比较。22 在区间组走默认允许，在集合组命中拒绝。两组换序都只有 8001 由 DROP 变为 ACCEPT。另有 0、65535 等端点和整批停止反例，详见[手算表与 Linux 对照约定](docs/m43.md)。

用 Python 3.10+ 在源码根目录核对输入摘要、模拟记录和失败路径。首行只读固定清单与源码，第二行显式选择模拟样本。最后一行需先按下文构建 Wasm 和 JS 两个 release 产物。

```sh
python -B scripts/check_m43.py
python -B scripts/check_m43.py --simulation fixtures/m43/simulation.json
python -B scripts/test_check_m43.py
python -B scripts/crosscheck_m43.py
```

模型回放逐端、逐入口检查 40 项和 7 个错误批次。`tool_expected` 是规则工具预期，`model_expected` 是手算结果。M4.3 未运行 Linux 规则工具，实际包观测为零。模拟报告即使全部匹配也保持 `measured_packets=0`。缺测、矛盾、跳过或工具与装载失败退出 1，记录拒载退出 2。[M2.4](docs/linux-check.md) 的 28 项历史工具检查另行复验。

## 两版规则在哪些目的端口上不同（本地 M4.4）

在源码副本根目录先核对 [M4.3 固定来源](fixtures/m43/manifest.json)，通过后进入[独立消费模块](https://github.com/Dieci-Faust/Moon-Nftcheck/tree/main/m44)。`m44/moon.work` 选择父目录的 Nftcheck 0.2.0，间接使用注册表的 Fwcheck 0.5.0。构建时嵌入上述四份规则。无参运行保留两组原始报告，也可在[运行时指定两份规则](#运行时比较两份本地规则本地-m46)。比较器只随源码仓库提供。

```sh
python -B scripts/check_m43.py
cd m44
moon tree --json
moon run . --target wasm --release --deny-warn
moon test . --target wasm --deny-warn
moon run . --target js --release --deny-warn
moon test . --target js --deny-warn
```

固定 IPv4 TCP 从 `203.0.113.9:42000` 到 `198.51.100.20`，只改变目的端口。每行以闭区间开头，箭头左右分别指向旧、新文件的命中行列。两组中，8001 都从第 4 行的拒绝变为第 4 行的显式允许。

```text
[8000,8000] DROP rule L4:9 -> DROP rule L5:9 (evidence-only)
[8001,8001] DROP rule L4:9 -> ACCEPT rule L4:9 (verdict)
[8002,8002] DROP rule L4:9 -> DROP rule L5:9 (evidence-only)
```

区间组共 5 段，集合组共 7 段，集合组的 22 也只变了位置。其余端口均走 `ACCEPT policy L3:44`。每组独立逐点核对 65,536 项。以上是单链模型推导，实际包观测为零。详见[全表、反例、限额和复跑说明](docs/m44.md)。

## 从解析好的单链取得目的端口切点

在调用方将 0.2.0 根包导入为 `@nft`。对已完整解析的链调用 `dport_cuts()` 后，可继续用同一条链求值。

```moonbit
fn inspect_ports(
  rules : String,
  packets : String,
) -> (Array[Int32], Array[@nft.Finding]) raise @nft.Problem {
  let chain = @nft.parse_nft(rules)
  (chain.dport_cuts(), chain.evaluate(packets))
}
```

传入 [set-first.nft](fixtures/set-first.nft) 和 [set-packets.json](fixtures/set-packets.json)，返回值的第一项是 `[0, 22, 23, 8000, 8001, 8002, 8003, 65536]`。相邻两数 `p, q` 表示闭区间 `[p, q-1]`，例如 23 到 7999。0 和 65535 都能查询，**65536 只标记结束**。空链或未指定端口时返回 `[0, 65536]`。

数组严格升序、无重复，每次调用都得到独立副本。被前序规则遮蔽的 8001 仍提供切点。裁决和命中位置由 `evaluate` 给出。上面的 M4.4 示例会先完整解析两版，再合并两侧切点。超过 8,192 个代表时整组停止。根目录的测试不会进入独立模块，请分别复跑[根包和消费端](docs/m45.md#复跑)。

## 运行时比较两份本地规则（本地 M4.6）

从源码根目录进入 `m44/`，各构建一次。在同一产物后按**旧文件、新文件**顺序给出路径。文件名有空格时分别加引号。路径相对启动程序时的工作目录解析。

```sh
cd m44
moon build . --target wasm --release --deny-warn
moon build . --target js --release --deny-warn
moonrun _build/wasm/release/build/local/m44/m44.wasm ../fixtures/range-first.nft ../fixtures/exact-first.nft
moonrun _build/wasm/release/build/local/m44/m44.wasm ../fixtures/set-first.nft ../fixtures/set-exact-first.nft
node _build/js/release/build/local/m44/m44.js ../fixtures/set-exact-first.nft ../fixtures/set-first.nft
python -B check_files.py
```

前两次分别得到 5、7 段，均仅在 8001 由 DROP 改为 ACCEPT。最后一对方向相反，8001 由 ACCEPT 改为 DROP。报告显示路径及各自原文的行列。换文件或改内容后直接重新运行即可。每侧仍只接收一条基础链，除目的端口外的字段与无参演示相同。

每份普通文件按严格 UTF-8 解码，允许一个开头 BOM 和 CRLF。先完整预检旧文件，再预检新文件。最多 8,192 个代表，任一侧失败均退出 2，标准输出为空。受限环境中，moonrun 需要策略允许读取两份规则，Node 需要能加载 JS 并读取两份规则。无参演示无需规则读取权限。详见[运行时权限、拒绝顺序及独立复验](docs/m46.md)。该模块不随根包分发。

## 多链路径

```sh
moon run cmd/main --target wasm -- --multi fixtures/multichain.nft fixtures/packets.json fixtures/after.v4
```

[双表示例](fixtures/multichain.nft)把优先级 10 的表写在前面。按数值升序，优先级 -10 的 `entry.gate` 先执行。第 2 项 HTTPS 查询在第 11 行获得允许，随后被 `services.gate` 第 3 行的策略拒绝。对照侧仍是第 6 行允许。四项最终动作依次为 DROP、DROP、DROP、ACCEPT。

多链模式每包一行 JSON，`packet` 从 1 开始，`verdict` 是给定基础链的聚合动作，`path` 按优先级分组。每个命中包含表名、链名、是否必经及原文证据。未传对照文件时 `iptables` 为 null。库调用使用 `parse_ruleset(text).evaluate(packets, iptables_v4?=reference)`。多链最多 128 条基础链，每批路径成员总数至多 65,536。多链模式必须显式指定，文件本身名为 `--multi` 时请写成 `./--multi`。详见[多链语义](docs/multichain.md)。

### 同优先级的链

```sh
moon run cmd/main --target js -- --multi fixtures/tied.nft fixtures/packets.json
```

[同级示例](fixtures/tied.nft)中 `web` 和 `peers` 的优先级都是 0。结果中的 `order_known: false` 表示存在多条可能的访问路径。组内按表名和链名展示，`required: true` 表示所有合法顺序都将访问这条链。

- 第 1 项可能被第 4 行或第 8 行拒绝。两条链的 `required` 都为 false，最终动作仍为 DROP。实际只会执行其中一个拒绝。
- 第 2 项只有 `peers` 会拒绝。它必经，`web` 可能未被访问。
- 第 4 项两条链都允许，所以两条都必经，随后到达优先级 10 的 `audit`。

## 构建与独立使用

```sh
moon build --target wasm --release --deny-warn
moon build --target js --release --deny-warn
moonrun _build/wasm/release/build/cmd/main/main.wasm fixtures/input.nft fixtures/packets.json
node _build/js/release/build/cmd/main/main.js fixtures/input.nft fixtures/packets.json
```

本地安装可直接把其中一个产物复制到自己的工具目录，分别命名为 `moon-nftcheck.wasm` 或 `moon-nftcheck.cjs`。在任意目录用 `moonrun` 或 `node` 启动，路径相对当前工作目录解析。运行产物不需要 Mooncakes、源码或 C 编译器。

库的[公共接口](pkg.generated.mbti)提供 `parse_nft` 和 `Chain::evaluate`。两者接收的是文本内容。以下示例假定调用包已将根包导入为 `@nft`。

```moonbit
fn inspect_batch(
  rules : String,
  packets : String,
  reference : String?,
) -> Array[@nft.Finding] raise @nft.Problem {
  let chain = @nft.parse_nft(rules)
  chain.evaluate(packets, iptables_v4?=reference)
}
```

## 输入和结果边界

- 文件使用 UTF-8。CLI 读取文件时允许文件开头有一个 UTF-8 BOM，仍严格检查其余字节。库接口接收已解码且不含 BOM 的字符串。两份规则文本接受 LF 和 CRLF，拒绝 NUL。这些兼容处理仅限本项目。与外部工具核对时使用无 BOM、LF 结尾的样本。按样例排版，`table ip NAME {` 和 `chain NAME {` 各占一行，两个右花括号分别独立成行。允许空行、制表符和 `#` 注释。
- 表名和链名最长 255 个 ASCII 字节，以英文字母开头，后续可含数字和下划线。未加引号的名称区分大小写，不能使用 `drop` 等全局保留词。`input`、`filter` 和 `last` 可以作名称。表名为 `last` 时，链名不能是小写 `never` 或 `used`。
- 只接受 `type filter hook input priority N` 和接下来的一次显式 `policy accept` 或 `policy drop`。N 为规范的有符号十进制 Int32 或 `filter`（0）。语句用分号或换行分隔。
- 规则形式为 `[ip saddr IPv4/CIDR] [tcp dport PORT] accept|drop`，条件按此顺序结合，允许无条件裁决。端口可写为 0–65535 的单值、无空格的闭区间 `LOW-HIGH` 或花括号包围的匿名数值集合。两端均包含，允许等端点，拒绝倒序。前缀长度和端口都用无多余前导零的十进制写法。首个命中决定当前链结果，无命中才引用策略。
- [查询](fixtures/packets.json)为非空 JSON 数组。每项恰好包含 `src`、`dst` 两个 IPv4 地址字符串、`proto` 值 `"tcp"`、`sport` 和 `dport` 两个 0–65535 的十进制整数。保留顺序和重复项。
- [对照](fixtures/after.v4)只接受单个显式 `*filter` 表，须声明 `:INPUT` 策略并以 `COMMIT` 结束。先检查全表的无效跳转、链循环、链名和接口名长度、内建链的接口方向及 multiport 范围，再从 INPUT 追踪。INPUT 不能指定输出接口，OUTPUT 不能指定输入接口，通配符 `+` 也不例外。即使错误跳转位于无条件放行之后，也会阻止输出。单纯的孤立链或规则遮蔽不阻止追踪。未建模的匹配、接口信息不足和 REJECT 均不转换为 DROP。
- 额外的表与链仅限多链模式。ip6/inet、命名集合、地址集合、服务名、跳转、连接状态等仍未支持。后续基础链仍可能拒绝已被当前链接受的包，因此必须先检查全文。当前检查器只识别约定文法，无法替代 nft 的语法检查。

| 状态 | 示例 | CLI 行为 |
| --- | --- | --- |
| 确定裁决 | `DROP rule L5`、`ACCEPT policy L3` | 按原顺序输出完整批次，退出 0 |
| `invalid` | CIDR 越界、JSON 格式错误 | 给出位置和原因，退出 2 |
| `unsupported` | 默认模式的第二条链、命名集合 | 给出位置和原因，退出 2 |
| `incomplete` | 缺少查询字段、对照缺少 COMMIT | 给出位置和原因，退出 2 |

`Decision.line` 和 `Decision.column` 是对应文件内从 1 开始的行号和起始列。nft 规则与其他语句共用一行时，CLI 会显示列号。例如第 4 行有 8 个前导空格，内容为 `tcp dport 443 accept; tcp dport 6379 accept`，两条规则分别显示 `L4:9` 和 `L4:31`。制表符按一列计。单条规则及默认策略保留原有输出格式。

出错时诊断写入标准错误，不输出部分裁决。JSON 语法错误有位置时用 `packets:行:列`，行列从 1 开始，列按 UTF-16 码元计。查询字段诊断如 `packets[0].src` 使用从 0 开始的数组下标。输出序号从 1 开始。文件读取、UTF-8 和参数错误也退出 2。

## 资源边界

CLI 接受普通文件，每份最多 6,291,459 字节。文件读取会按大小分配并探测额外字节。以下上限适用于 CLI 和库，是本地离线检查的资源约定。

| 输入或工作量 | 上限 |
| --- | --- |
| 每份解码文本 | 2,097,152 个 UTF-16 码元，规则文本在归一换行前计数 |
| nft | 16,384 条非空语句，含声明和括号。每句最多 32 个词，集合整体占一个词 |
| 匿名端口集合 | 单集合最多 1,024 项、16,384 UTF-16 码元，全文跨链共 16,384 项。单成员或多成员集合规则每次检查均只计一次 |
| 查询 | 8,192 项，JSON 嵌套 32 层，字符串以外的逗号最多 65,536 个 |
| iptables | 128 条声明链，16,384 条非空非注释记录，65,536 个物理行 |
| 每批计算 | nft 最多实际检查 8,388,608 条候选规则，iptables 累计最多追踪 1,048,576 步 |

越过本地上限报 `unsupported`。上游每包 10,000 步的追踪上限仍报 `incomplete`。预检可能先于语法诊断，失败时不输出已算出的部分行，下一批重新计数。这些约束不承诺固定的内存占用或延迟。

## 验证与交接

```sh
moon fmt --check
moon check --target wasm --deny-warn
moon test --target wasm --deny-warn
moon check --target js --deny-warn
moon test --target js --deny-warn
moon info --target wasm,js
```

以上测试包含[九个来自公开项目的案例](docs/public-cases.md)。按上游测试中的规则特征独立构造输入，分别检查可确定的裁决、未支持的条件及缺少必要信息时的停止位置。

单独复核版本差异时，在 0.2.0 源码运行 `moon test candidate_test.mbt --target wasm --deny-warn`，再换成 `--target js`。`python -B scripts/check_registry.py` 只验证[历史组合 0.1.0 → 0.3.0](docs/consumer.md#m42-同版号隔离复验)的多链路径和拒绝结果。

[差分和变异测试](docs/differential.md)使用 Python 3.10+ 标准库。库和 CLI 运行时无需 Python。构建两个 release 产物后，在根目录执行以下检查。

```sh
python scripts/crosscheck.py
python -B scripts/crosscheck_iptables.py
python -B scripts/stress.py
python -B scripts/multichain_model.py
python -B scripts/crosscheck_multichain.py
python -B scripts/crosscheck_ranges.py
python -B scripts/crosscheck_sets.py
python -B scripts/mutations.py
```

独立模型分别比对 nft 的 211 份策略、13,058 项查询和 4 项文件检查，以及 iptables 的 76 份策略、3,788 项查询和 5 个错误批次。多链差分核对 98 份策略的 1,782 项完整路径，其中 727 项有多种合法次序。区间对照另查 10 条手算查询和 16 份合成策略的 280 条路径。集合对照用 12 条手算和 688 条生成查询，逐项核对路径与候选计费。变异脚本只在临时源码副本中逐一引入 36 处错误，检查对应的 MoonBit 断言能否发现它们。

[压力测试](scripts/stress.py)分别用 4,096 条不同端口规则和不限端口规则，重复回放 1,024 项查询并逐行核对，再单测末条命中与各个上限。耗时仅供参考。用 `python -B scripts/test_check_linux.py` 离线核对 [28 个共享样本](fixtures/official.json)与已记录的工具诊断。普通测试和 CI 不调用系统规则工具。另行复测 Linux 工具的环境要求与限制见[隔离检查说明](docs/linux-check.md)。

[probe](https://github.com/Dieci-Faust/Moon-Nftcheck/tree/main/probe) 独立依赖 Fwcheck 0.5.0，检查其版本和公共网络类型。在该目录另跑 `moon tree --json`、`moon check --target wasm --deny-warn`、`moon test --target wasm` 和 `moon test --target js`。它不随 Mooncakes 包分发，双栈探针通过不表示本项目支持 IPv6。

[架构与前期调研](docs/design.md) · [兼容性与依据](docs/compatibility.md) · [多链语义](docs/multichain.md) · [路线图](ROADMAP.md) · [接手说明](agent.md) · [开发日志](docs/development-log.md) · [三平台 CI](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/workflows/ci.yml)

## 许可证

Moon-Nftcheck 的原创代码和文档采用 [MIT 许可证](LICENSE)。

依赖包 `Dieci-Faust/moon_fwcheck` 以及取自 [Moon-Fwcheck v0.3.0](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.3.0/examples/compare) 的 `fixtures/after.v4` 和 `fixtures/packets.json` 保留上游的 [Apache-2.0 许可证](docs/licenses/Moon-Fwcheck-LICENSE.txt)。`fixtures/input.nft` 和 `probe/` 来自项目交接包。
