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

Windows，moon `0.1.20261126`，moonc `v1.0.0-rc1+3c0520448`，Node.js `26.13.0`。在仅从 Git 暂存区导出的新目录中重跑 [CI](../.github/workflows/ci.yml) 的命令，使用本地 Mooncakes 缓存，按两个目标分别记录。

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

[首次 GitHub Actions 运行](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/52064373364) 使用 moon `0.1.20261218` 和 moonc `v1.0.0-rc3`。Windows、Linux 和 macOS 上，Wasm 与 JS 各通过 probe 1 项、主模块 13 项、release 构建和四包回放。作业最终失败，原因是 rc3 在两个 `.mbti` 文件中更改了生成注释。CI 的 Git 差异检查仅豁免 rc1 和 rc3 的两种自动生成注释，继续检查公开签名。每次提交的最终结果见[三平台工作流](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/workflows/ci.yml)。
