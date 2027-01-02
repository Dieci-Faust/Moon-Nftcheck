# moon-nftcheck 接手说明

**2027-01-02 UTC · 总负责人 · 联合发行。** [主仓 v0.5.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.5.0) 已通过[三平台和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53281108473)。本人在无工作区覆盖的空项目确认来自 Mooncakes，596 件与提交归档一致，Wasm 和 JS 的 SSH 收回数均为 255、128、0。0.2.0 根模块和 probe 直接依赖该版，m44 使用本地父模块。补明目的端口数组是示例返回值的第一项，单独保留 0.1.0 历史验收。本仓提交、复建、托管 CI 和上架后实装结果随发行另记在本机 `_build/release050-20270102/handoff.md`。

**2027-01-02 UTC · R15.5 发行前文档。** [README](README.md) 按 0.2.0 说明上架后的安装与用法。本次只改文档，已核对清单、版本、模拟依赖图和离线测试。主包正式安装与指纹、干净复建、推送、三平台 CI 和本包发布后安装由总负责人依次核验。见本机 `_build/release050-20270102/docs/handoff.md`。

先读 [README](README.md)、[设计记录](docs/design.md)、[路线图](ROADMAP.md) 和[开发日志](docs/development-log.md)。[GitHub 仓库](https://github.com/Dieci-Faust/Moon-Nftcheck) 的模块名是 `Dieci-Faust/moon_nftcheck`，不要根据本地目录名更改模块名。项目采用 [MIT](LICENSE)，保留 Moon-Fwcheck 的上游许可声明。

## 边界

- 核心算法、语义、诊断和关键测试使用 MoonBit。JS 入口只负责 Node 文件读取。CLI 不直接实现策略语义。
- 仅使用 `Dieci-Faust/moon_fwcheck` 公开根包。Nftcheck 0.2.0 要求 0.5.0，历史版 0.1.0 使用 0.3.0。不得导入其 internal、依赖主仓路径、修改主仓，或引入其他配套仓作为运行前提。升级时先评审公开签名、诊断行为和回归样例。
- 只用附件或合成输入。不得读取主机规则、集群凭据，修改防火墙或发包。M2.4 的外部核对仅限[固定样本的隔离检查](docs/linux-check.md)。不得降级到宿主环境或用 sudo 绕过隔离失败。其他外部验证和逐包试验另行授权。不要自动推送、建远端、打标签或发布。
- 先验证整个候选文本，再求值。未知条件不能跳过，信息不足不能归入 DROP。不得根据一次 accept 推断多链的最终裁决。同级组内名称排序只供展示。新增可修改包或状态的规则前，重新审查同级成员独立性。两侧行号分别引用。
- 先写预期、边界和反例。重要阶段在提交前安排未参与实现的子智能体独立审核，记录复现、处理结论和复测结果。

## 本地交接

**2027-01-02（UTC） · R15.5 本地发行准备。** 暂停 R16。按[路线](ROADMAP.md)和[依赖核对](docs/consumer.md#020-依赖来源)分别检查根模块、probe 与 m44。保留 `m44/moon.work` 选择本地父模块 0.2.0，去掉演练用的主包覆盖。旧版安装脚本及历史资料原样保留。M4.3 另锁新模块摘要，18 项离线测试通过。P23 使用固定历史提交。下方第七轮及更早的版本、依赖和实测仅对应当时提交。

原[仓外联调](docs/consumer.md#r155-候选联调)见 `_build/r155-20270102/nft155/handoff.md`。总负责人在隔离索引下复核根包 Wasm 和 JS 各 125 项，另用工作树版主包和 MSVC 补跑 Native 调试、发布各 125 项。见 `_build/r155-20270102/handoff.md`。这些结果仅对应本地演练。

**2027-01-01（UTC） · 总负责人完成 [M4.6 Ubuntu 专项](docs/m46.md#ubuntu-隔离内核补验)。** 用户单独授权的隔离补验已结束。两端重建与 4 份双向报告通过。四份文件各取 11 个端口，两轮共 176 条真实回环观测，128 放行、48 丢弃，均符合模型。M4.3 模拟与本次专门观测分列，保留原有默认限制，不自动重复实测。证据见本机 `_build/r7-linux-20270101/handoff.md` 和[最新日志](docs/development-log.md)。下方为 Windows 初验及历史记录。未推送、打标签或发布。

**2027-01-01（UTC） · 第七轮 M4.6 本地复核。** 路径 `D:\Projects\Moon-Ntwcheck`，实际项目 Moon-Nftcheck。基线 `main`、`checkpoint-2027-01-01-r6^{}` 均为 `6e34759c3dbc5c927687cf5ffa5328fb02954384`。本轮仅工作区候选。先读[专项交接](docs/m46.md)、[路线图](ROADMAP.md)和[最新日志](docs/development-log.md)。以下旧记录的文件数、接口增量和参数约定按各轮理解。

复制候选时用 `git ls-files -co --exclude-standard` 获取工作树路径，逐文件复制并核对字节。当前共 115 件，包含 `m44/` 的 11 件。尤其带上新增的 [files.mbt](m44/files.mbt)、[check_files.py](m44/check_files.py) 和 [docs/m46.md](docs/m46.md)。不要带旧构建、下载目录和生成样例。若副本在父仓 `_build/` 下，打包前只在新副本根目录建空 `.git/` 隔离上层忽略规则。保留原始工作树、历史包和证据目录。

从副本先验 M4.3 固定来源，再分别复跑[根模块](docs/m45.md#复跑)和[独立消费端](docs/m46.md#复跑)。Wasm、JS 调试与发布每组应为 125 和 14 项。检查依赖仍是本地父目录根包与注册表 Fwcheck 0.3.0。根接口与 CLI 均无签名增量。无参演示必须逐字节等于 `expected.txt`。进入 `m44/` 构建两个 release 产物后跑 `python -B check_files.py`，每端 14 份完整报告、53 次拒绝且无标准输出。读权限按 moonrun 策略与 Node 入口分别核对。根归档须含 M4.6 交接并排除 `m44/`、`probe/`。

运行时仅接受有序的两个规则路径。左侧读、解码、完整预检成功后再处理右侧，两侧都成功再归并解析好的切点。错误顺序、原始行列与 8,192 个代表上限必须同时保留。不要从文本猜切点或拆批求值。无参演示、运行时合成输入、M4.3 模拟、M2.4 历史工具记录和真实内核观测各自报告。真实包观测仍为零。未推送或发布，远端 CI 另验。

### 第六轮交接

**2027-01-01（UTC） · 第六轮总验收。** 三位独立复审者核对了切点、逐点证据和打包。根包 125 项及独立消费端 13 项在 Wasm、JS 调试和发布模式均通过。第六轮需带入下列三份新增文件，单用已跟踪文件会漏掉公开方法及其验证材料。复验记录见[专项交接](docs/m45.md#复核结果与范围)和[最新日志](docs/development-log.md)。仅本地验收。

**2027-01-01（UTC） · 第六轮 M4.5 本地验收。** 项目 Moon-Nftcheck 的当前目录名为 Moon-Ntwcheck。第五轮 `main` 与 `checkpoint-2027-01-01-r5^{}` 对应 `24e2fb6df1a58768c19d379fdb454be9383c2e89`。先读[专项交接](docs/m45.md)、[路线图](ROADMAP.md)和[开发日志末尾](docs/development-log.md)。新增的 [dport_cuts.mbt](dport_cuts.mbt)、[黑盒测试](dport_cuts_test.mbt)与[专项文档](docs/m45.md)都要随候选带上。未修改发布版本。以下第五轮及更早内容按当时的源码和测试数量理解。

在新目录逐字节复制跟踪文件及未跟踪源码，保留 `m44/` 九份文件，排除旧构建、下载依赖与自动生成的样例。若副本放在本仓 `_build/` 下，打包前在**新副本根目录**建空 `.git/` 隔离上层忽略规则，避免空包。运行[复跑命令](docs/m45.md#复跑)。根包 Wasm、JS 调试与 release 各 125 项，`m44/` 各 13 项，双端报告逐字节对照 `m44/expected.txt`。在根和独立模块分别运行 `moon fmt --check`、`moon info --target wasm,js`，核对相对第五轮仅新增 `Chain::dport_cuts`。根源码包应含方法、测试与交接文档，并排除 `m44/` 及 `probe/`。

两侧先完整 `parse_nft`，再取切点。消费端只归并严格递增的副本，禁止再解析原文、过滤遮蔽、拆批或把 65536 当作查询端口。匿名集合真实成员在 `members`，不能只读取其全域匹配空间。调整索引时重跑切点副本、判据、预算、两组穷举和 36 处变异。M4.3 核验器对新增文件单独锁定摘要，原始清单不能改写。离线核验现为 17 项，M2.4 的 28 项历史记录单验。实际包观测为零。远端 CI、本地推导和实测要分别记录。

### 历史交接

**2027-01-01（UTC） · 第五轮提交前复核。** 三位独立复审者核对了 M4.4 分段、资源限制和交付边界。已将[消费端检查](docs/m44.md#提交前复核与-ci)接入三平台工作流，并在 Windows 新副本验证。交付源码须带齐 `m44/` 的九份文件，含 [expected.txt](m44/expected.txt)，根源码包仍须排除该目录。远端结果按实际提交另验。内核观测仍为零。

**2027-01-01（UTC） · 第五轮 M4.4 本地验收。** 基线 `checkpoint-2027-01-01-r4^{}` 为 `e22bffcb2193c52f6711aeb77af0a767fb462f2c`，对应[第四轮 main Actions](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/53106803504)。本轮成果仍在工作区。新建副本时把 [m44/](m44/) 的手写文件、隐藏的 `.gitignore` 及 `moon.work` 一并带上，排除旧构建、依赖和生成文件。先读[专项验收](docs/m44.md)、[路线图](ROADMAP.md)及[开发日志末尾](docs/development-log.md)。禁止把本地验证当作新的远端检查或发布。

先从副本根目录跑 `python -B scripts/check_m43.py`，确认来源完整。进入 `m44/` 运行 `moon tree --json`，确认 `local/m44` 直接依赖的 Nftcheck 是父目录本地工作区成员，传递依赖仍是 registry Fwcheck 0.3.0。根模块测试不覆盖这个独立模块。按[复跑命令](docs/m44.md#复跑)分别跑 Wasm、JS，核对 11 项测试和两份输出。四份样例由构建步骤嵌入，切勿用注册表旧版或历史产物代替本仓源码。

固定源、目的与源端口，仅比较一条基础链。先用 `parse_nft` 预检两版全文，再从原文抽取端点。每侧一个完整批次，不可在比较中拆批重置预算。仅测试的逐点对照分批。保持规则与策略、两侧行列及改判和仅证据变化的区别。扩展文法前先审查切点完整性，新增反例与独立逐点预期。M4.3 固定文件和 M2.4 原件保持原样。新实测须另行授权。

**2027-01-01（UTC） · 第四轮 M4.3 复审。** 从 `checkpoint-2027-01-01-r4` 接手。先读[手算、计数判据和接入清单](docs/m43.md)、[开发日志末尾](docs/development-log.md)及[第五轮路线图](ROADMAP.md)。M4.4 先在独立 MoonBit 消费端做两组固定单链的全目的端口比较，核对 8001 改判和仅命中位置变化的区间。保留原构建、[固定清单](fixtures/m43/manifest.json)和历史证据。第五轮只做本地开发，不推送、发布、运行实机规则工具或发包。

在新源码副本中复测，排除旧 `_build/`、`.mooncakes/` 和自动生成文件。先执行 `python -B scripts/check_m43.py`，再显式加一次 `--simulation fixtures/m43/simulation.json`。运行 `python -B scripts/test_check_m43.py` 核对 16 项，另用 `python -B scripts/test_check_linux.py` 核对原 28 项。两端 release 构建后执行 `python -B scripts/crosscheck_m43.py`，每个入口应核对 40 项与 7 批错误。不得把预期、模拟或 M2.4 历史工具诊断计入 M4.3 实测。

清单固定第三轮模型文件及命令行源码的摘要。修改模型时另存可复现基线、人工复核预期后再建立新版本。遇到缺测要保留所有可能的累计值，不可清零重计或补为 DROP。下一步是评审隔离环境、计数点、来源校验和独立实测格式，需另行授权才可运行。

基线 [93f2d96](https://github.com/Dieci-Faust/Moon-Nftcheck/tree/93f2d96a88e1390951c3a6df82bae71cd0a964b3) 已发布 0.1.0。[M3.4](docs/consumer.md) 用 `python -B scripts/check_registry.py` 在独立临时模块复测旧包。Playgrounds 的历史联调直接引入两个包，不能用来证明当前源码已发布。本地 M4.1、M4.2 沿用版本号，未发布。`moon test candidate_test.mbt --target wasm --deny-warn` 和 JS 对同文输入验证源码候选。普通 CI 不要求旧包缓存，仅手动工作流额外跑注册表对照。不改主仓或消费仓。

先读[区间手算和反例](docs/port-ranges.md)。单值和等端点共用端口索引，其余规则按语句顺序进入公共列表。不可按端口展开或跳过失配候选的计费。复查 `port_range_test.mbt` 与 `port_range_wbtest.mbt`，构建两端 release 后执行 `python -B scripts/crosscheck_ranges.py`、压力、变异及 README 所列旧版回归。新增脚本仅调用本地程序和公开注册表依赖。

阅读[集合语义与交接](docs/port-sets.md)后再扩展解析器。集合内保留词界，复核缺逗号、缺括号、注释及同行后续规则的物理位置。每条集合规则只存一次，含单成员的集合也进入公共列表。保持单集合和全文限额，禁止按跨度展开。不要直接改动历史 `fixtures/official.json` 中的 `nft-set` 记录，当前预期在 `official_test.mbt` 独立验证。

## 文件与验证

| 文件 | 责任 |
| --- | --- |
| `model.mbt`、`parser.mbt`、`keywords.mbt` | 诊断、基础链、全局保留词、带行列的规则和端口索引 |
| `dport_cuts.mbt`、`dport_cuts_test.mbt` | 从完整单链返回调用方独占的目的端口切点，验证两个索引、顺序与所有权、重取裁决和超过查询限额的取值 |
| `port_set.mbt`、`port_set_test.mbt`、`port_set_wbtest.mbt` | 匿名集合的有界读取、交叠检查、成员二分、手算及候选扣费 |
| `scripts/crosscheck_sets.py` | 两端构建后运行 `python -B scripts/crosscheck_sets.py`。按原文线性查找并在临时源码中逐包核对费用，不向 CLI 增加调试字段 |
| `fixtures/m43/`、`scripts/check_m43.py`、`scripts/test_check_m43.py`、`scripts/crosscheck_m43.py` | M4.3 独立手算清单、模拟正负例、离线核验与两个入口的模型回放。无调用系统规则工具的入口 |
| `m44/compare.mbt`、`m44/main.mbt` | 独立模块，分段与整批求值、完整命中证据合并、双侧闭区间输出。只导入本仓公开根包及标准库 |
| `m44/files.mbt`、`m44/check_files.py` | 运行时普通文件限长读取、严格解码与两侧预检。双端同一构建切换样例、受限读取、坐标、整批失败和正反向逐点对照 |
| `m44/oracle_wbtest.mbt`、`m44/compare_wbtest.mbt` | 独立全枚举、逐点直接查询、故意损坏区间、坐标和来源、整批停止及上限两侧 |
| `multichain.mbt`、`multichain_test.mbt`、`tied_test.mbt` | 多链解析和求值通过显式新入口。运行 `python -B scripts/crosscheck_multichain.py` 逐字段核对 JSON 与独立预期 |
| `queries.mbt`、`reference.mbt` | 按语句顺序合并候选规则，iptables 全表预检和可选 INPUT 追踪 |
| `cmd/main/` | 参数、严格 UTF-8 输入、输出和退出码 |
| `limits.mbt`、`limits_test.mbt`、`scripts/stress.py` | 处理前预检、按批次累计预算、临界值与末条命中。两端 release 构建后运行 `python -B scripts/stress.py` |
| `multichain_contract_test.mbt`、`scripts/multichain_model.py` | [多链契约](docs/multichain.md)与先验路径。运行 `python -B scripts/multichain_model.py`，小规模枚举仅用于独立验证 |
| `scenario_test.mbt`、`parser_test.mbt`、`queries_test.mbt`、`reference_test.mbt`、`fixtures/` | 手写预期与反例。`moon.pkg` 用 `moon tool embed` 将三份原始文件和共享样本清单生成仅供测试的字符串 |
| `compatibility_test.mbt` 与 [兼容性清单](docs/compatibility.md) | 解析语义边界、固定版本资料和本项目的排版约定。诊断变化时一并核对 |
| `public_*_test.mbt` 与 [公开案例](docs/public-cases.md) | 保留上游版本、原始特征、合成改写和独立预期，避免把局部测试外推到完整规则集 |
| `scripts/crosscheck.py` | 两个 release 产物构建后执行 `python scripts/crosscheck.py`。独立模型保持线性扫描，避免复制生产索引逻辑 |
| `scripts/crosscheck_iptables.py`、`iptables_*_test.mbt` | 执行 `python -B scripts/crosscheck_iptables.py`，独立验证 filter/INPUT 的跳转、返回和逐包证据 |
| `properties_test.mbt`、`scripts/mutations.py` | [变形与变异](docs/differential.md)。运行 `python scripts/mutations.py`。重构后检查变异片段与预先指定的断言，编译失败不能当作检出 |
| `official_test.mbt`、`fixtures/official.json` | MoonBit 独立判断模型结果。用 `python -B scripts/test_check_linux.py` 离线复核存档和失败路径。改样本时先人工复核输入、工具预期及模型预期，再更新摘要和实测记录 |
| `probe/` | 独立模块，验证注册表调用。根目录测试不会替它运行 |
| `pkg.generated.mbti` | 用 `moon info --target 'wasm,js'` 更新并审阅差异。不要手改生成文件 |

主包实装后在根目录、`probe/` 和 `m44/` 分别执行 `moon tree --json`，确认 Fwcheck 均来自 registry 且版本为 0.5.0。按 README 运行两端检查和测试，以及 release 产物的四包回放，逐行比对 `fixtures/expected.txt`。原始输入修改后同步审查手写预期，不要用当前实现直接重写预期。

[CI 工作流](https://github.com/Dieci-Faust/Moon-Nftcheck/blob/main/.github/workflows/ci.yml) 使用 Windows、Linux 和 Apple Silicon macOS。仅把有实际运行记录的平台标为通过。Wasm 和 JS 共用实现，单独报告结果。新增阶段写入开发日志，列出未验证范围。仓库不跟踪 `.mooncakes/`、`_build/` 或自动生成的 `fixture_*_test.mbt`。

Mooncakes 解压后检查测试源码时不会重新执行 `dev_build`。`.moonignore` 单独控制发布内容，须保留四个生成文件和两份许可证，排除独立模块 `probe/`、`m44/` 和缓存。更改样例或打包范围时先用 `moon package` 检查归档。CI 不登录、不发布。仅在用户明确要求发布时执行注册表预检和上传。
