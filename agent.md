# moon-nftcheck 接手说明

先读 [README](README.md)、[设计记录](docs/design.md)、[路线图](ROADMAP.md) 和[开发日志](docs/development-log.md)。[GitHub 仓库](https://github.com/Dieci-Faust/Moon-Nftcheck) 的模块名是 `Dieci-Faust/moon_nftcheck`，不要根据本地目录名更改模块名。项目采用 [MIT](LICENSE)，保留 Moon-Fwcheck 的上游许可声明。

## 边界

- 核心算法、语义、诊断和关键测试使用 MoonBit。JS 入口只负责 Node 文件读取。CLI 不直接实现策略语义。
- 仅从 Mooncakes 引用 `Dieci-Faust/moon_fwcheck@0.3.0` 的根包。不得导入其 internal、依赖主仓路径、修改主仓，或引入其他配套仓作为运行前提。升级时先评审公开签名、诊断行为和回归样例。
- 只用附件或合成输入。不得读取主机规则、集群凭据，修改防火墙或发包。M2.4 的外部核对仅限[固定样本的隔离检查](docs/linux-check.md)。不得降级到宿主环境或用 sudo 绕过隔离失败。其他外部验证和逐包试验另行授权。不要自动推送、建远端、打标签或发布。
- 先验证整个候选文本，再求值。未知条件不能跳过，信息不足不能归入 DROP。不得根据一次 accept 推断多链的最终裁决。同级组内名称排序只供展示。新增可修改包或状态的规则前，重新审查同级成员独立性。两侧行号分别引用。
- 先写预期、边界和反例。重要阶段在提交前安排未参与实现的子智能体独立审核，记录复现、处理结论和复测结果。

## 文件与验证

| 文件 | 责任 |
| --- | --- |
| `model.mbt`、`parser.mbt`、`keywords.mbt` | 诊断、基础链、全局保留词、带行列的规则和端口索引 |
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
| `pkg.generated.mbti` | 用 `moon info` 更新并审阅差异。不要手改生成文件 |

在根目录和 probe 目录分别执行 `moon tree --json`，确认来源为 registry、版本为 0.3.0。按 README 运行两端检查和测试，以及 release 产物的四包回放，逐行比对 `fixtures/expected.txt`。原始输入修改后同步审查手写预期，不要用当前实现直接重写预期。

[CI 工作流](https://github.com/Dieci-Faust/Moon-Nftcheck/blob/main/.github/workflows/ci.yml) 使用 Windows、Linux 和 Apple Silicon macOS。仅把有实际运行记录的平台标为通过。Wasm 和 JS 共用实现，单独报告结果。新增阶段写入开发日志，列出未验证范围。仓库不跟踪 `.mooncakes/`、`_build/` 或自动生成的 `fixture_*_test.mbt`。

Mooncakes 解压后检查测试源码时不会重新执行 `dev_build`。`.moonignore` 单独控制发布内容，须保留四个生成文件和两份许可证，排除独立模块 `probe/` 和缓存。更改样例或打包范围时先用 `moon package` 检查归档。CI 不登录、不发布。仅在用户明确要求发布时执行注册表预检和上传。
