# 开发日志

## 2026-12-27 · M1 · 独立离线样例

**目标**　在本地空目录建立独立 Git 仓库。项目名沿用交接包的 moon-nftcheck，模块为 `Dieci-Faust/moon_nftcheck`，`0.1.0` 为本地开发版本。未创建远端，未打标签或发布。

### 启动检查

1. 依次阅读 `moon-nftcheck-AI.zip` 中的 `START-HERE.md`、`ref/ecosystem.md` 和 `ref/pkg.generated.mbti`。附件 SHA-256 为 `aca2d725bda1cca8c8cab73641c750cdb24b4c7b1a9b2150b83d6b4e77cca9f0`。probe 中三份文件和三份原始夹具均与附件逐字节一致。
2. 在独立的 `probe/` 模块运行依赖树、Wasm 严格检查、Wasm 和 JS 测试。再在新项目根目录执行 `moon add Dieci-Faust/moon_fwcheck@0.3.0`。两处 `moon tree --json` 均解析为 `registry` 的 `0.3.0`。将安装包与附件中的根接口和许可证逐行比对，内容一致。
3. 核对 nft 手册、iptables-restore 文档和两项 Go 开源实现，记录[技术取舍、文法与验收表](design.md)，再形成[路线图](../ROADMAP.md)。只引入 Moon-Fwcheck 的公开根包。
4. 先写四包预期、/30 变体、多链和错误用例，再实现 MoonBit 解析、匹配、可选对照及 CLI。只在 JS 入口用 Node 读取文件。两端共享 MoonBit 的严格 UTF-8 解码和语义。

### 提交前独立审核

- 语义审核发现上游为裸规则片段构造隐式已提交的 filter 表。单行 `-A INPUT -j ACCEPT` 曾造成四个确定放行。还发现服务名和命名集合被归为输入错误。先新增回归并复现两项失败，再检查公开表位置、提交状态及 INPUT 声明诊断，将命名端口归入未支持。修复后两端均通过。
- 审核者另用临时 Python 标准库 `ipaddress` 模型，在 8 份合成单链策略上抽查 308 项查询。两端的动作、来源及行号均与该模型相符。此为一次性离线抽查，未纳入持续测试。
- 另一位审核者复核依赖、CI、CLI 和文档，直接回放两端产物并复查异常输入，未发现阻断项。已据建议澄清 priority 保存数值，policy 保存来源行。

### 本地验证

Windows，moon `0.1.20261126`，moonc `v1.0.0-rc1+3c0520448`，Node.js `26.13.0`。在仅从 Git 暂存区导出的新目录中重跑 [CI](https://github.com/Dieci-Faust/Moon-Nftcheck/blob/main/.github/workflows/ci.yml) 的命令，使用本地 Mooncakes 缓存，按两个目标分别记录。

| 项目 | Wasm | JS |
| --- | --- | --- |
| probe | 1/1，严格检查通过 | 1/1 |
| 主模块严格检查和测试 | 13/13 | 13/13 |
| release 构建和四包回放 | 与预期逐行一致 | 与预期逐行一致 |
| 复制产物后独立启动 | 11/11 | 11/11 |

独立启动检查覆盖双文件、三文件、/30 变体、额外基础链、裸对照、缺接口、缺字段、非法 JSON、非法 UTF-8、文件不存在和参数数量错误。后八项均退出 2 且标准输出为空。`moon fmt --check` 通过，`moon info --target wasm,js` 未发现公开接口差异。

**证据边界**　三平台工作流已配置，未在远端运行。只有 Windows 上的本地结果。Native 只通过 `moon check`，本机无 cc、gcc 或 clang，原生 `moon install` 未成功。没有运行系统规则工具、修改主仓、读取主机规则或发包。双后端使用同一份语义实现，不能据此认定真实内核行为或全量策略等价。

## 2026-12-27 · GitHub 仓库与 MIT 许可

根据项目所有者的后续要求，建立 [Dieci-Faust/Moon-Nftcheck](https://github.com/Dieci-Faust/Moon-Nftcheck)，默认分支为 `main`。项目采用 [MIT](../LICENSE)，保留 Moon-Fwcheck 的 [Apache-2.0 许可](licenses/Moon-Fwcheck-LICENSE.txt)。本次上传不包含 Mooncakes 发布或版本标签。

CI 的 Git 差异检查仅豁免 rc1 和 rc3 的两种自动生成注释，继续检查公开签名。提交 `f4f411b` 的 [GitHub Actions 运行](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/52064615743) 在 Windows、Linux 和 macOS 上均通过。

## 2026-12-27 · M1.1 · 核心判定与来源定位

**问题复现与处理**

- 先写回归确认旧实现接受了 `chain drop`，误分了重复策略与缺失操作数，并且同一行两条规则的裁决来源无法区分。按 [nftables 1.1.3 的语法边界](design.md) 检查简单名称，区分非法声明和未支持的合法条件。新增 `Decision.column` 表示从 1 开始的来源列。nft 同行规则在 CLI 上增加列号，原四包输出不变。
- 对照组中，早期 ACCEPT 曾掩盖后续错误跳转。用 Moon-Fwcheck 0.3.0 的公开拓扑接口一次检查全表。无效目标、循环、未建模扩展、接口信息缺失分别报告，额外表定位到自身表头。
- 为 nft 规则建立目的端口索引。查询时按原语句顺序合并不限端口的规则和当前端口的规则，避免为每个包扫描其他端口。每次命中仍需经过公开的网络谓词。
- 两位独立审核者复核后，补齐了 255/256 字节名称边界、不带终结动作的缺值语句、匹配值位置出现裁决词和对照文本中孤立 CR 的处理。新增边界先复现再修复。

**验证记录**

- Windows 本地 Wasm 和 JS 各通过 32 项 MoonBit 测试。两种 release 产物各通过 11 项 CLI 检查。Native 仅做静态检查。
- 新增 [独立参考脚本](../scripts/crosscheck.py) 并接入 CI。固定种子 137，13 份策略、每端 386 项查询，逐项核对顺序、动作、来源及行号。审核者另行抽查了同行规则、混合缩进与 CRLF，每端 12,800 项，均与独立模型相符。
- 在隔离副本中逐个注入五种改动，分别颠倒候选规则先后、互换源与目的端口、跳过 FW005、隐藏同行列号、允许保留词。两个后端均触发了对应回归断言。恢复后重新通过 32 项测试。
- Playgrounds `0918888` 的 minimal-consumer 隔离副本使用本地工作区载入本项目，保留 Moon-Fwcheck 的注册表依赖，原有测试与新调用合计每端 6 项通过。尚未通过 Mooncakes 安装本项目。未向 Playgrounds 写入改动。
- 本轮只做本地离线验证。未执行系统规则检查、内核试验、远端工作流或发布。

**端口索引抽测**

同机、同一套本地工具链和 release 模式。以加入端口索引前的 M1.1 线性实现为基准。每批 1,024 条 TCP 查询，目的端口从 5000、6000、65535 中选取，均落到默认 DROP。旧版和新版交替运行，各预热一次，再取五次进程总耗时中位数，含启动、解析和输出。逐行核对全部裁决。

| 规则场景 | Wasm 线性 → 索引 | JS 线性 → 索引 |
| --- | ---: | ---: |
| 4,096 个不同目的端口，均不匹配 | 508.35 → 67.93 ms | 142.07 → 109.66 ms |
| 4,096 条仅限来源的规则，均不匹配 | 483.42 → 477.26 ms | 120.17 → 120.33 ms |
| 3 条规则 | 44.64 → 45.28 ms | 64.79 → 63.71 ms |

第一组可以跳过所有无关端口。后两组的耗时接近，实测结果仅适用于这些合成输入。

## 2026-12-27 · M1.1 提交前复核

三位子智能体分别审查并修复下列问题，再交叉检查其他人的改动。所有复现仅用合成输入。

- **nft 解析**　缺少终结动作时，越界端口和错误前缀长度曾被误报为未支持。现在先验证可识别的操作数。合法纯匹配、紧凑的来源集合和省略地址族仍在子集之外。同行后续语句含引号时标出该语句的起始列。
- **查询**　统一 JSON 语法诊断的行列起点，补上截断位置，区分缺失、空白和未支持的协议值。额外字段名会经过转义。新增候选列表交错与单侧余项的顺序测试。
- **iptables 对照**　既有实现对 `-A INPUT -o + -j ACCEPT` 给出了错误放行。新增内建链接口方向预检，覆盖通配、否定和未命中的规则。畸形 COMMIT 和明确的解析错误优先报告原始行。单独缺少 COMMIT 仍属信息不足。
- **CLI**　每份文件允许一个开头的 UTF-8 BOM。其余内容严格解码。交叉复核发现 Unicode 分隔符和控制字符可能影响终端诊断显示，现于输出时转义。

**验证**　在 Windows 本地，Wasm 和 JS 各通过 45 项 MoonBit 测试，原四包输出保持一致。独立脚本每端通过 13 份策略的 386 项查询及 4 项文件检查，后者覆盖 BOM 与 CRLF、非法 UTF-8、批次中途缺字段和单行诊断。另行复制产物后两端各通过 11 项 CLI 检查，Playgrounds 隔离消费者各通过 6 项测试。Native 仅做静态检查。没有修改公共签名或扩大支持的协议、链及规则类型。

## 2026-12-27 · M2.1 文法与语义

根据 [nftables 1.1.3 与 iptables 1.8.13 的文法及实现](compatibility.md)核对解析边界。优化者先复现三组诊断分类错误，再修复 IPv4 链声明、命名优先级和非十进制写法。审查者独立复核了 157 个全局保留词及优先级的范围。验证者补充空链、前缀掩码、IPv4 两端、歧义地址和提前终止后的全文校验。交叉复核后补上八进制优先级极值，保留变量与偏移表达式为未支持，单列本地换行兼容约定。留待 M2.4 用工具核对 srcnat 和上下文名称组合。

Windows 本地根模块与 probe 均解析为 registry 0.3.0。probe 两端各 1 项通过。Wasm 和 JS 主模块各通过 53 项测试、严格检查、release 构建、四包回放，以及 13 份策略、386 项查询和 4 项文件检查。格式与公共签名核对通过。未改变裁决子集。

## 2026-12-27 · M2.2 公开案例

从两个 Netfilter 固定版本和两个 Go 项目的公开测试中提取特征，独立编写[九个合成案例](public-cases.md)。优化者覆盖前缀、端口、连接状态与优先级偏移，验证者覆盖对照侧跳转和接口信息不足。另有链名与 hook、否定集合和单主机三例。审查者逐行核对来源、改写和许可。交叉复核后加固了空结果检测、单独否定与正向匹配对比、/32 两个相邻地址的反例。

Windows 本地 Wasm 和 JS 各通过 62 项 MoonBit 测试、严格检查、release 构建、四包回放和原有独立比对。格式及公开接口未变。未执行原项目代码，也未对完整上游策略作等价判断。

## 2026-12-27 · M2.3 独立差分与测试有效性

优化者保留原有随机序列，新增 99 对只交换规则先后的策略。独立验证者补充前缀拆分、条件交叠、无关字段与失败后复用的变形测试。审查者发现旧测试未覆盖对照侧目的地址和源端口。临时副本实测，误传上述任一字段，旧 62 项在两个后端仍全部通过。补上分别只改变目的地址、源端口的三包手写预期与目的地址诊断。交叉复核后加入冲突可达性、完整前缀范围、变异目标和失败记录数校验。

Windows 本地两端各通过 68 项测试、严格检查、release 构建及四包回放。每端通过 211 份不同策略的 13,058 项查询和 4 项文件检查。两处此前漏过的变异现在均触发指定测试，全部 20 处变异每端均检出，还原后仍是 68 项通过。三平台 CI 已配置差分与变异检查，远端未运行本次改动。详见[方法及复现](differential.md)。

## 2026-12-27 · M2.4 隔离工具检查与语义修复

在 Ubuntu 24.04.5 LTS 的 WSL2 环境中，普通用户创建独立的用户和网络命名空间。仅执行固定版本查询与输入检查。首次核对发现 nftables 1.0.9 拒绝 last 表下名为 never 或 used 的链，旧模型错误给出裁决。在两个后端用失败预期复现后针对该组合修复，保留单独名称与大小写对照。srcnat 通过而 dstnat 被拒绝。iptables-restore 1.8.10 的 nf_tables 后端在测试模式下对不存在的目标 ABSENT 返回 0，本地仍按 FW005 拒绝。

优化者实现 MoonBit 共享样本检查。审查者核查隔离、命令、失败路径及证据，验证者独立重建输入并逐条对照两个 release CLI。交叉复核后固定了工具预期，避免把原文回显或后续级联错误当成目标诊断。最终复测 28 份输入，nft 通过 15 份、拒绝 6 份，iptables-restore 通过 5 份、拒绝 2 份。归档与再次执行的结果一致。每端 10 份模型结果逐行符合手写预期，另外 18 份分别为 8 个输入错误、8 个未支持、2 个信息不足，均无部分输出。详见[说明及记录](linux-check.md)。

Windows 干净副本按 CI 命令复测通过。probe 两端各 1 项，主模块各 69 项，严格检查、release、四包回放、格式与签名均通过。每端 211 份策略、13,058 项查询、4 项文件检查、20 处变异均通过，另有 5 项纯离线 Python 检查。未读取宿主防火墙规则，未提交规则或发包。未在远端运行本轮改动。

## 2026-12-27 · M2.5 对照侧逐包验证

M2.4 的远端 [三平台检查](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/52070148910)已通过。M2.5 优化者新增独立递归模型，验证者编写跳转、返回与回退位置预期，审查者定位了公开解析结果中不可见的多端口写法及链名和接口名边界。交叉复核用独立的栈式遍历重算 3,788 项结果，增强插入顺序、否定范围及跨行模块测试。修复长度、歧义目标、NUL 及 multiport 预检，仍由 Mooncakes 发布包负责全表拓扑与执行追踪。

Windows 本地 Wasm 和 JS 各通过 80 项 MoonBit 测试、严格检查、构建、四包回放、76 份保存策略的 3,788 项对照和 5 个错误批次。五项离线存档检查通过。详见[独立验证](differential.md)。未读取系统规则。

## 2026-12-27 · M2.6 资源边界与压力回放

优化者补充两类重复工作负载与 32 项 CLI 边界，验证者独立覆盖 UTF-16 字数、转义、嵌套、语句和链数。审查者核对了核心 JSON 接口、按句柄有界读取和上游追踪步数。JSON 的 max_nesting_depth 只会切换解析方式，故另做引号感知的预检。交叉复核后区分第 8,192 项后的尾逗号和真实超额查询，补上过宽嵌套、空白物理行及打开前文件类型检查。实际候选检查和追踪步数按批次累计，保留原上游单包步数不足的诊断。具体数值见 [README](../README.md)。

Windows 本地两端各通过 87 项测试、严格检查、release、四包回放、全部压力用例与 M2.5 对照。Native 仅静态检查。各预热一次，取 5 次 CLI 总耗时中位数，含启动与输出。4,096 条规则、1,024 项查询全失配时，不同目的端口 Wasm 65.49 ms、JS 84.08 ms，不限端口 Wasm 469.18 ms、JS 116.76 ms。另核对两类末条命中。结果仅适用于当前机器和样本。

## 2026-12-27 · M3.1 多链设计与独立基准

先按[官方手册与固定版源码](multichain.md)限定无副作用的 IPv4 input 子集。优化者用标准库独立构造候选、线性求值及小规模全排列，验证者用 MoonBit 单链接口和手写的四包路径验证组合语义。审查者独立核对优先级、原文位置与证据，交叉复核从候选文本重新计算动作、可能访问与必经成员。区分顺序不确定和动作不确定，不将同级名称排序当作实际次序。

种子 317 生成 98 份策略、1,782 项查询，同级组可达且有多条可能路径的共 727 项。此时只验证独立模型及先验路径，尚未接入生产多链接口。Windows 本地两端各通过 91 项测试、严格检查、构建及原四包回放。

## 2026-12-27 · M3.2 不同优先级的基础链

新增显式 parse_ruleset 与 Ruleset::evaluate，公共类型仅增补。优化者接入 --multi 的逐包 JSON，验证者用先验 A/B/C 与跨表样例核对极值、早停、批次复用及原文证据。审查者检查兼容性和预算，交叉复核后补充表级对象的未支持诊断、跨块 last 的保守处理、重复 JSON 键检查和逐组命中数断言。旧入口仍拒绝多链。同级链在此阶段暂不求值。

Windows 本地两端各通过 98 项测试、严格检查、构建、四包回放、原单链 211 份策略的 13,058 项差分及 4 项文件检查。新增 49 份不同优先级策略的 891 项完整路径和预算边界全部通过。[双表示例](../fixtures/multichain.nft)第 2 项先由第 11 行允许，再由第 3 行策略拒绝。

## 2026-12-27 · M3.3 同优先级与路径证据

[多链模式](multichain.md)在相同优先级内区分必经与可能到达的链，按组终止，只对已到达的组记录次序是否已知。优化者扩充逐字段对照及按行读取的大批次边界，验证者以六种排列和跨表案例验证路径，审查者核对必经条件、提前停止和预算。旧实现在两端均未通过四项同级测试。交叉复核发现默认字符串比较按长度优先，改用字典序仅用于展示。新增五个变异，检查极值比较、多个拒绝时的必经与终止判定、跨组次序和展示排序。

Windows 本地从干净副本重放 CI 命令。Wasm 和 JS 各通过 102 项 MoonBit 测试、probe 1 项、严格检查、release 构建、四包回放、211 份单链策略的 13,058 项差分、76 份对照策略的 3,788 项差分、32 项压力边界及 25 处变异。多链 98 份策略、1,782 项完整路径中有 727 项存在多种可能次序。同级和不同级的 128 链 × 512 项均通过，513 项触发上限且无部分输出。另有 5 项离线存档测试。Native 仅静态检查。未运行本轮远端 CI 或真实流量实测。

## 2026-12-27 · M2.5 至 M3.3 远端复核

按提交依次检查 Windows、Linux 和 macOS。[M2.5](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/52072745089)、[M2.6](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/52073025389)、[M3.1](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/52073298943) 三平台均通过。M3.2 首次运行时，远端 MoonBit rc3 对全部字段私有的公开结构体报告 0102，本机 rc1 未提示。保留严格检查，将 Ruleset 声明为不透明类型，生成签名变为 `type Ruleset`。原有解析与求值方法不变。两位审阅者复核了封装和下游调用。[M3.2 修复](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/52074125964)与 [M3.3](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/52074544528) 在三平台均通过。

## 2026-12-27 · Mooncakes 0.1.0 发布准备

统一模块与 README 的中文简介，补充下游安装和根包导入示例。首次 `moon publish --dry-run` 在解压后检查失败。打包默认沿用 Git 忽略规则，遗漏了四个自动生成的测试样例，导致测试源码中 157 处引用无法解析。改用 `.moonignore` 单独选择发布内容，保留全部测试、样例与两份许可证，排除独立的 `probe/` 和缓存。CI 用 `moon package` 检查归档，不上传。

修复后本机注册表预检通过，解压后的 Wasm 和 JS 各通过 102 项测试。两位审阅者独立核对归档与安装说明。Windows 干净副本复跑含打包检查的 CI 命令通过。实际发布后须从仓库外新建模块，只直接添加 `Dieci-Faust/moon_nftcheck@0.1.0`，检查两项依赖均来自注册表，并在 Wasm 和 JS 复测不同优先级与同级路径。

## 2027-01-01（UTC）· Codex · M3.4 已发布包与消费端核验

补记 2026-12-27 的发布结果。基线 93f2d96 已公开发布 Mooncakes 0.1.0，MIT。发布时仓外安装核对了两个 registry 包、双端路径和 61 个文件。Playgrounds 的 7aa8bc9 直接依赖两个包，三份规则各四条查询。其三平台 23 个作业、桥接每端 9 项测试和联合回放均为历史记录，见[证据与链接](consumer.md)。

本轮在 Windows 执行 `python -B scripts/check_registry.py`，用全新临时模块只直接添加 Nftcheck 0.1.0，从注册表缓存解析唯一的 Fwcheck 0.3.0。Wasm、JS 各通过 1 项，含异级先允许后拒绝、同级唯一拒绝与多个可能拒绝。审查后要求脚本同时核验依赖关系及实际运行的测试数，防止未发现测试时误报。未在消费仓做改动或运行桥接。另以重复模块、本地替代、两项直接依赖和版本不符四种合成依赖树复核，均被拒绝。

## 2027-01-01（UTC）· Codex · M4.1 单个 TCP 目的端口闭区间

先在[路线图](../ROADMAP.md)及[验收表](port-ranges.md)固定语法、两端包含、错误分类、换序预期与预算。核对 nftables 1.1.3 固定源码摘要与 Linux v6.12 的公开区间比较代码。旧实现上 5 组新增 MoonBit 黑盒测试在两端各失败 5 项。改用公开根包的 PortRange::new 处理单值与区间，通过 MatchSpace 检查全部条件。等端点走原单值桶，宽区间与不限端口规则按语句顺序归并。旧负例 440-450 转入重叠区间正例，多段范围仍须停止。原文 L4 的两条不同规则在换序前后对 8001 分别给出 DROP 和 ACCEPT，8000、8002 只移动命中行。

三位子智能体交叉复核。优化者提供独立线性模型并核对索引、预算和变异点。验证者先写手算黑盒断言，再独立复核线性模型的生成和位置。审查者核对源码、诊断和接口，建议补等端点预算反例和下游零测试保护，已处理。新增白盒测试验证实际存储条数与扣费，按 rc3 的严格警告改用 Map::length。独立对照与双端测试通过。

在本仓 `_build/m41-20270101-93f2d96/` 的隔离源码副本运行，保留旧 release 和发布包。Windows，MoonBit 0.1.20261218、moonc v1.0.0-rc3、Node 26.13.0、Python 3.12.6。根和 probe 分别核对唯一 registry Fwcheck 0.3.0。Wasm、JS 每端严格检查、probe 1 项、根模块 108 项、release 构建和四包文本回放均通过。格式检查通过，`moon info` 生成的两份签名只差首行生成器注释。Native 仅静态检查。

- 每端核对区间手算 2 份共 10 项，另 16 份生成策略共 280 项完整路径。原单链 211 份共 13,058 项和 4 个文件检查、iptables 76 份共 3,788 项和 5 个错误批次、多链 98 份共 1,782 项全部通过。
- 压力脚本两类原负载和 37 项边界均通过。宽区间 4,096 × 2,048 次失配恰好达到上限，下一次检查触发整批停止，单链和同级链超额均无部分输出。等端点 4,096 条对 2,049 个不相关查询仍取策略。28 处变异在两端均被指定断言检出，恢复后各 108 项通过。另有 5 项离线存档检查。
- 初次在被父仓忽略的目录直接打包得到空归档。仅在隔离副本初始化独立 Git 根目录，未暂存或提交，再用 `moon package` 本地核对 71 个文件，含四份生成数据、两份许可与新样例。解压复测每端 108 项通过。原 0.1.0 发布包 SHA-256 保持 `8427d27297b7c5449b0ce89a9c2d42db2bef7ca05259ea360c736a0993af3307`。

复跑时用干净源码副本，在根目录执行下列命令。每端分别令 TARGET 为 wasm、js，按 [README](../README.md) 逐行核对 `fixtures/expected.txt`。保留旧产物时也在独立副本中打包。

```sh
moon tree --json
moon -C probe tree --json
moon fmt --check
for TARGET in wasm js; do
  moon -C probe check --target "$TARGET" --deny-warn
  moon -C probe test --target "$TARGET" --deny-warn
  moon check --target "$TARGET" --deny-warn
  moon test --target "$TARGET" --deny-warn
  moon build --target "$TARGET" --release --deny-warn
  moon run cmd/main --target "$TARGET" --release -- fixtures/input.nft fixtures/packets.json fixtures/after.v4
done
moon check --target native --deny-warn
moon info --target wasm,js
python -B scripts/check_registry.py
python -B scripts/crosscheck_ranges.py
python -B scripts/crosscheck.py
python -B scripts/crosscheck_iptables.py
python -B scripts/multichain_model.py
python -B scripts/crosscheck_multichain.py
python -B scripts/stress.py
python -B scripts/mutations.py
python -B scripts/test_check_linux.py
moon package
```

M4.1 仅为本地源码，未改版本、未发布或触发远端 CI。没有执行系统规则工具、内核或真实流量测试。集合、ip6/inet、跳转和状态仍在范围外。

## 2027-01-01（UTC）· Codex · M4.1 检查补齐与 M4.2 匿名 TCP 目的端口集合

以 93f2d96 及未提交的 M3.4、M4.1 成果为起点。先读第三轮路线图与本仓交接材料，核对本地 nftables 1.1.3 固定归档，先更新[路线图](../ROADMAP.md)及[语义表、手算、反例和资源边界](port-sets.md)。仅在本仓工作，使用新隔离副本 `_build/m42-20270101-93f2d96/` 构建，保留旧产物。

**M4.1 复核**。两条同级链各 2,048 条宽区间 × 2,048 包，恰好 8,388,608 次检查。两端逐包核对两个必经策略命中 L3:40、L2054:40 及同级顺序未知，额外一包整批退出 2 且无输出。仓外临时模块使用本机缓存，仅直接添加 registry Nftcheck 0.1.0，唯一传递依赖为 registry Fwcheck 0.3.0。Wasm、JS 各 2 项通过。旧包对 `440-450`、纯数值集合和混合集合在两个入口均返回 Unsupported。同版号源码候选对相同文本给出手算结果。[隔离脚本](../scripts/check_registry.py)仅加入手动工作流分支，常规测试不需要旧版缓存。

**实施与复审**。新增七组集合测试在实现前于 Wasm 失败六项，未支持语法组通过。通过 MoonBit 有界读取集合、保持物理坐标，复用 Fwcheck 根包 PortRange 和 MatchSpace。成员排序检重，二分判定，每条集合只进入一次公共列表。单集合最多 1,024 项及 16,384 UTF-16 码元，全文共 16,384 项。相邻允许，重复或重叠未支持，不展开区间。交换两条规则后仅 8001 从 DROP 转为 ACCEPT。历史 `nft-set` 清单不变，现行测试单独断言同一输入的四包结果。

三名子智能体交叉复核。优化者编写手算和诊断测试，复查线性模型、压力和计费。验证者提供线性解释器，复查样例、版本隔离与存档。审查者核对固定文法、实现与修复。本人集成并补充逐包费用、临界值和变异检查，修正缺分隔符、未闭合集合遇到下条规则和带空格映射三类诊断。补入纯单值集合的旧包反例、历史样本缺项保护及针对跨行缺逗号的回归。二次只读审查未发现阻断项。

**本地实测**。Windows、MoonBit 0.1.20261218、moonc v1.0.0-rc3、Node 26.13.0。根和 probe 均解析到唯一的 registry Fwcheck 0.3.0。Wasm 和 JS 每端严格检查、根模块 119 项、probe 1 项、release 构建、四包逐行比对及区间和集合换序回放均通过。候选隔离 1 项和集合专项 10 项计入 119 项。格式通过，`moon info` 两份签名仅生成器首行注释变化。Native 仅静态检查。

- 每端核对集合 12 条手算及 16 份策略的 688 条生成路径。临时副本的 18 组白盒逐包比较 700 条费用，手算 12 次，生成 2,475 次。正式 CLI 同级集合恰好用完预算时成功，再加一项恰超一次检查，退出 2 且无部分输出。
- 区间 10 条手算及 280 条生成路径，单链 13,058 项和 4 项文件检查，iptables 3,788 项和 5 个错误批次，多链 1,782 项含 727 项非唯一顺序，两端均通过。压力覆盖单集合项数、长度、全文及跨链上限、宽集合预算和末条错误。33 处变异均触发指定断言，恢复后各 119 项通过。历史 Linux 证据离线检查 5 项通过。
- 在新隔离副本内初始化空 Git 根以隔离父目录忽略规则，未暂存或提交。本地 `moon package` 核对 80 个文件，含三份新样例、四份生成数据和两份许可证，排除 probe 及缓存。解压后各端 119 项通过。原 0.1.0 发布包 SHA-256 仍为 `8427d27297b7c5449b0ce89a9c2d42db2bef7ca05259ea360c736a0993af3307`。

复跑使用本节前一条 M4.1 的完整命令清单，另按[集合交接](port-sets.md)执行以下检查。为保留既有产物，在单独源码副本中构建和打包。PowerShell 中为 `moon info --target 'wasm,js'` 的目标加引号。

```sh
python -B scripts/check_registry.py
for TARGET in wasm js; do
  moon test candidate_test.mbt --target "$TARGET" --deny-warn
  moon test port_set_test.mbt port_set_wbtest.mbt --target "$TARGET" --deny-warn
  moon build --target "$TARGET" --release --deny-warn
done
python -B scripts/crosscheck_sets.py
python -B scripts/stress.py
python -B scripts/mutations.py
python -B scripts/test_check_linux.py
moon package
```

本轮未改版本、未发布或操作远端，未验证 Linux/macOS 运行或远端 CI，未调用主机规则工具、内核或真实流量。命名集合、ip6/inet、跳转及状态仍待单独评审。

## 2027-01-01（UTC） · Codex · 四仓检查点复审

我安排两位审查者核对集合解析、端口边界、资源上限和旧包。独立检查覆盖 65,536 个端口、3,888 组文法变化、双端 700 项集合及 290 项区间查询。发现同一行第二条语句超过 32 词会丢失起始列，修复前新增回归两端均失败。改用语句位置后，双入口保留 `nft:4:17`，完整临时副本 Wasm 和 JS 各 120 项通过。检查点包含 19 份新增文件，保留 0.1.0 旧包及原 28 项工具记录。第四轮先做 M4.3 离线核验，未启动真实发包或发布。

## 2027-01-01（UTC） · Codex · 第四轮 M4.3 固定 Linux 对照与离线核验

**接手与范围。** 本地目录 `Moon-Ntwcheck`，项目 Moon-Nftcheck。开始时 `git status --short --branch` 显示干净的 main，HEAD 和注释标签 `checkpoint-2027-01-01-r3^{}` 均为 `eb501cf66be79b5506dceab774c0525b7af751e9`。只读总目标，先更新[本仓路线图](../ROADMAP.md)。用 `git archive HEAD` 导出第三轮，将本轮修改和新增文件叠加到全新目录，逐字节比对，排除旧构建、缓存与生成文件。保留旧包、原始证据和所有既有复验。独立基线在 `_build/m43-baseline-012c7a05/`，本轮副本、完整回归日志 `full.log` 和模拟报告在 `_build/m43-review-u9ufyvi2/`。

**输入、工具和模型。** [独立清单](../fixtures/m43/manifest.json)固定第三轮模型、原四份规则及两份查询、端点和错误批次。核对本机已有 nftables 1.1.3 归档，选 Linux 6.12 为后续对照目标。使用原集合六包统一核对两组顺序，区间组的 22 走策略，集合组的 22 命中拒绝。8000 和 8002 都随拒绝规则移至第 5 行，7999 和 8003 走策略，每组仅 8001 由拒绝转为允许。Wasm、JS 的默认与多链入口逐一核对 24 项换序、16 项端点，7 批错误均退出 2 且无部分输出。工具接受情况未测，实际包观测为零。

**独立复审。** 三位协作者分别负责基线回归、两端 CLI 回放和独立只读审查。我负责清单、手算、模拟记录、核验器、负例和集成复测。审查者复算 40 项并发现两处缺测边界。部分计数缺失且已知增量全零时，原逻辑可能报矛盾。前一项缺少入口计数时，后一个快照从 10000 增至 10001 仍可能局部匹配。我补充零增量缺项测试，并先复现两条跨包错误，再从全零起逐案保留每个缺口后所有可行的累计值。仅完整、连续的正确增量可匹配。修复后 15 项测试通过。独立复测 32 种零增量缺项、400 处逐一删值和加一、固定种子 4386 的 4,000 次轨迹对照，未发现差异。正负例全为模拟，拒绝将记录标成实测。

**本地回归。** Windows、Moon 0.1.20261218、moonc v1.0.0-rc3、Node 26.13.0、Python 3.12.6。根模块和原 `probe/` 均只解析到 registry Fwcheck 0.3.0。格式、两端严格检查和四包逐行比对通过。Wasm、JS 各通过根测试 120 项、原依赖测试 1 项。根测试中单跑候选 1 项、区间 6 项、集合 11 项。缓存的 registry Nftcheck 0.1.0 每端另过 2 项，在两个入口均拒绝 `440-450`、纯数字集合及混合集合。同版号源码候选接受同文。旧包和原发布归档 SHA-256 仍为 `8427d27297b7c5449b0ce89a9c2d42db2bef7ca05259ea360c736a0993af3307`。

- 每端区间对照 290 项、集合对照 700 项。集合生成部分逐包核对 2,475 次候选检查。同级批次恰用 8,388,608 次成功，多一次整批拒绝。单集合 1,024 项、16,384 码元及全文 16,384 项的临界和越界、末条错误均通过。
- 单链 13,058 项、iptables 3,788 项、多链 1,782 项通过。两端各 33 处变异均命中指定断言。新副本中本地 `moon package` 检查 96 个文件，含 M4.3 材料与两份许可，排除独立模块及缓存。解压后各端 120 项和离线 15 项通过。没有上传。
- 原 M2.4 28 项和 5 项离线复验通过。`fixtures/official.json` 的 SHA-256 仍为 `bc278f60bfad5bb6dc66e2ac4a346147c423c2df3a5981bf5f5883e178e4f728`，历史 `docs/evidence/linux-2026-12-27.json` 仍为 `6fac756d29e2db88475a29557bfaae510e36bba2f9151b0b5dfd28385f34c475`。

复跑按[专项手算、命令和判据](m43.md)执行。另在新副本执行以下回归，在原 `probe/` 模块的副本单独核对依赖树和两端检查、测试。临时旧包消费模块使用本机缓存，临时目录设在新源码副本的同级目录。

```sh
moon fmt --check
moon tree --json
for target in wasm js; do
  moon test port_range_test.mbt port_range_wbtest.mbt --target "$target" --deny-warn
  moon run cmd/main --target "$target" --release -- fixtures/input.nft fixtures/packets.json fixtures/after.v4
done
python -B scripts/crosscheck.py
python -B scripts/crosscheck_iptables.py
python -B scripts/multichain_model.py
python -B scripts/crosscheck_multichain.py
python -B scripts/mutations.py
moon package
```

未改模块、公共签名、文法或预算。没有执行系统规则工具、读取主机规则、发包或部署新探针，未验证 Linux/macOS 或远程 CI。未暂存、提交、打标签、推送或发布。下一步单独评审隔离条件、计数点与实测来源，另获授权后再接入。端口 0 的可观测性、内核装载及实际裁决均待验证。命名集合、跳转、ip6/inet 和状态仍在范围外。

## 2027-01-01（UTC） · Codex · 第四轮跨仓复审与 M4.4 交接

三位独立审查者复算了 40 项预期和 80 个计数快照，另核对 65,000 组计数轨迹、双后端双入口各 18,432 项合成查询及 96 个包成员。发现重复 `--simulation` 时后一个输入可覆盖前一个，缩写也会被接受。已拒绝这两类歧义，新增四个命令行子例，16 项离线测试通过。用 `python -B scripts/test_check_m43.py` 复测。

我将[专项文档](m43.md)、脚本和夹具的源码包核对、模拟正负例及模型回放接入三平台 CI。原 28 项工具检查的历史记录不变，M4.3 实际包观测仍为零。第五轮从 `checkpoint-2027-01-01-r4` 起按[路线图](../ROADMAP.md)做独立全目的端口比较。保留固定来源，分别统计裁决变化和仅证据变化。

## 2027-01-01（UTC） · Codex · 第五轮 M4.4 独立消费端与全目的端口复核

**接手。** 目录 Moon-Ntwcheck，项目 Moon-Nftcheck。开始时 `git status --short --branch --untracked-files=all` 为干净的 main。HEAD 与注释标签 `checkpoint-2027-01-01-r4^{commit}` 均为 `e22bffcb2193c52f6711aeb77af0a767fb462f2c`。记录交接提供的[第四轮 main Actions 通过记录](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/53106803504)，本轮未访问或触发远端。只读总目标，核对本仓接手说明、设计和日志，先在[路线图](../ROADMAP.md)列出两组手算、反例和预算。

**实现。** 在 [m44/](../m44/) 新建独立 MoonBit 模块。`moon.work` 把父目录作为本地源码成员。固定 IPv4 TCP 从 `203.0.113.9:42000` 到 `198.51.100.20`，只变目的端口。先用公开 `parse_nft` 验完两版单链原文，再读取单点、区间和匿名集合的边界。不改根包、旧 CLI、语法、版本、上限或固定来源。每侧一次 `Chain::evaluate`，仅当相邻段两侧的动作、来源、行列分别一致才合并。两组都成功后才写出报告。

区间组 5 段，集合组 7 段。每组独立逐点核对 65,536 项，首尾连续、无重叠。两组仅 8001 由 DROP 规则 L4:9 改为 ACCEPT 规则 L4:9。8000、8002 和集合组的 22 仍为 DROP，移至 L5:9。其余 65,533 和 65,532 个端口都落到 ACCEPT 策略 L3:44。单独构造显式允许与策略允许恰好同坐标的例子。初始断言漏算策略本身换行引起的其他端口位置变化，核对原文后修正预期。8,192 个代表与 8,388,608 次检查恰好用完均通过，各多一项均整批停止。

**分工与独立复审。** 一位协作者在第四轮新副本复验旧包和双端既有模型，一位独立编写逐点手算、7 种损坏报告和每份原文 8 × 8,192 条直接查询测试。我负责实现、边界与资源反例、集成复测和交接。第三位未参与实现的审查者独立用 Python 按默认策略和逆序规则填满端口域，固定种子 4404 的 256 对合成规则共 16,777,216 对逐点结果。两端各 4,544 段的完整报告符合预期。后组未知、错误、两类越界和四种多余参数均退出 2，标准输出为空。审查指出初版格式检查失败，格式化后独立重跑通过，未见阻断项。

**Windows 本地复测。** Moon 0.1.20261218、moonc v1.0.0-rc3、Node 26.13.0、Python 3.12.6。以 `git archive HEAD` 另建副本，叠加本轮手写文件，构建前核对清单和逐文件字节。排除旧构建、依赖目录及未跟踪的生成文件。已归档的历史证据逐字节保留。第四轮复跑见 `_build/m44-r4-2v89qh_6/full.log`，本轮完整回归与报告在 `_build/m44-r5-m7omikjt/candidate.log` 和同目录 `candidate-report.txt`，独立复审在 `_build/m44-audit-7p0kyj5g/final.log`。这些本地目录不随源码分发。

- 根和原 probe 模块仍只依赖 registry Fwcheck 0.3.0。新模块直接依赖父目录的 Nftcheck 0.1.0。两端调试和 release 各 11 项通过，报告字节相同。根模块每端 120 项、probe 1 项、缓存注册表旧包另 2 项通过。严格检查、格式和四包逐行对照通过。两份原公开签名除生成器首行外一致。
- 每端区间 290 项、集合 700 项及逐包费用、单链 13,058 项、iptables 3,788 项、多链 1,782 项、压力和 33 处指定变异通过。恢复后各 120 项通过。原发布归档 SHA-256 仍为 `8427d27297b7c5449b0ce89a9c2d42db2bef7ca05259ea360c736a0993af3307`。
- M4.3 清单 SHA-256 仍为 `49b13140ccc70ab95dfd2f175961d8ca1ab65c49d4d4c0e05ee1c52f87588141`。两个模型入口每端各通过 40 项和 7 批拒绝。离线 16 项通过，模拟 40 项匹配、7 案不适用。M2.4 原 28 项和 5 项离线测试通过，样例和历史 JSON 摘要不变。
- 交接副本共 108 份文件，见同目录 `handoff.log`。在副本初始化空 Git 根以隔离父目录忽略规则，执行 `moon package` 只生成本地归档。逐字节核对 97 个成员，保留原件、生成样例和两份许可证，排除独立模块及缓存。解压后 Wasm、JS 各 120 项、M4.3 离线 16 项和 M2.4 离线 5 项通过，见 `handoff-package.log`。

按[专项手算、反例和复跑命令](m44.md#复跑)运行，再在同一副本根目录执行下列回归。旧包脚本使用本机缓存，临时目录位于源码副本之外。

```sh
moon fmt --check
moon tree --json
(cd probe && moon tree --json)
for target in wasm js; do
  (cd probe && moon check --target "$target" --deny-warn && moon test --target "$target" --deny-warn)
  moon run cmd/main --target "$target" --release -- fixtures/input.nft fixtures/packets.json fixtures/after.v4
done
moon info --target 'wasm,js'
python -B scripts/check_registry.py
python -B scripts/crosscheck_ranges.py
python -B scripts/crosscheck_sets.py
python -B scripts/stress.py
python -B scripts/crosscheck.py
python -B scripts/crosscheck_iptables.py
python -B scripts/multichain_model.py
python -B scripts/crosscheck_multichain.py
python -B scripts/mutations.py
```

本轮只验证 Windows 本地。未验证 Linux、macOS 或第五轮远端 CI。未调用系统规则工具、读取宿主规则、发包、部署探针或观察内核裁决，实际包观测为零。未暂存、提交、打标签、推送或发布。新增文法时独立读端点的逻辑可能滞后，下一步可先评审公开只读端点与差分测试的方案。隔离实测、端口 0 可观测性另行评审。

## 2027-01-01（UTC） · Codex · 第五轮 M4.4 提交前复核

跨仓复审发现根测试未覆盖独立模块，打包检查也未防止它误入归档。我在[三平台 CI](../.github/workflows/ci.yml)中加入本地依赖核对、双端调试和发布测试、[手算报告](../m44/expected.txt)全文比较及根包目录排除。复跑见[专项交接](m44.md#提交前复核与-ci)。

Windows Git Bash 新副本含 109 份文件。根模块 Wasm、JS 各 120 项通过，M4.4 四组各 11 项通过，两个报告均与手算一致。`moon info`、`moon fmt` 通过，两份原接口仅生成器首行不同。97 个根包成员中无独立模块。另在试验副本将首组改判数改为 2、向根包加入独立模块文件，分别触发拒绝。日志位于 `_build/m44-ci-ncw_16q_/`。未重复合成规则和变异试验，未运行系统规则工具、发包或发布。远端验收由总负责人按最终提交核对。
