# Mooncakes 依赖与消费端核验

## 0.2.0 依赖来源

两包上架后，在仓外空白模块按 [README](../README.md#从-mooncakes-引入-020) 安装。用 `moon tree --json` 核对调用方 → `Dieci-Faust/moon_nftcheck@0.2.0` → `Dieci-Faust/moon_fwcheck@0.5.0`。两个依赖均应来自公共注册表，调用方只直接引入 Nftcheck。

从源码复跑时，注册表只需提供 Fwcheck 0.5.0。在无临时覆盖的新副本中执行 `moon update`，再分别进入以下目录运行 `moon tree --json`，按 [CI](https://github.com/Dieci-Faust/Moon-Nftcheck/blob/main/.github/workflows/ci.yml) 核对。

| 目录 | 预期依赖 |
| --- | --- |
| 根目录、`probe/` | 各自只直接依赖 registry Fwcheck 0.5.0。`probe` 另检查 `@fw.version()` |
| `m44/` | 保留自带的 `moon.work`，从本地父目录引入 Nftcheck 0.2.0，再间接引入 registry Fwcheck 0.5.0 |

根包的 `moon test` 不覆盖两个独立模块，Mooncakes 归档也不包含它们。`python -B scripts/check_registry.py` 专验历史组合 0.1.0 → 0.3.0。

## R15.5 候选联调

以下仅用于复现上架前的本地联调。先核对主包归档的 SHA-256、ZIP 完整性与模块名和版本。用仓外临时目录中的 `fw/` 解压主包，`nft/` 放不带缓存或构建的本仓源码副本。以下 Bash 命令只在该临时目录执行，保留原工作树与注册表缓存。

```sh
(cd nft && moon work init . ../fw && moon tree --json)
(cd nft/probe && moon work init . ../../fw && moon tree --json)
(cd nft/m44 && mv moon.work moon.work.original && moon work init . .. ../../fw && moon tree --json)
for dir in nft nft/probe nft/m44; do
  (cd "$dir" && moon fmt . --check && moon info . --target wasm,js &&
    moon test . --target wasm --deny-warn && moon test . --target js --deny-warn)
done
(cd nft && moon fmt cmd/main --check && moon info cmd/main --target wasm,js && moon package)
```

三处 Fwcheck 均须指向解压目录，m44 通过父目录 Nftcheck 间接使用它。显式指定 `.` 可避免混计主包测试。工作区构建的根 CLI 位于各后端 `release/build/Dieci-Faust/moon_nftcheck/cmd/main/`，独立脚本默认使用非工作区的 `release/build/cmd/main/`。集合计费与变异脚本另建临时模块，候选验证时这些副本也需同一主包覆盖。

另一次隔离演练使用本地构造的索引，即使来源显示为 `registry`，也不能据此确认公共 Mooncakes 安装成功。正式核验需使用公共索引和干净环境。P23 按历史提交回放。

## 0.1.0 单独安装记录

[93f2d96](https://github.com/Dieci-Faust/Moon-Nftcheck/tree/93f2d96a88e1390951c3a6df82bae71cd0a964b3) 对应 [Mooncakes 0.1.0](https://mooncakes.io/docs/Dieci-Faust/moon_nftcheck@0.1.0)。2026-12-27 发布后，独立临时模块只直接添加 `Dieci-Faust/moon_nftcheck@0.1.0`。它传递引入唯一的 `Dieci-Faust/moon_fwcheck@0.3.0`。两者均为 registry，Wasm、JS 路径检查通过，下载的 61 个文件与发布包一致。[三平台 CI](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/52078464408) 属于当时的源码提交。

复跑时在仓库外新建临时模块，核对直接依赖、传递依赖、版本和来源。使用合成 TCP 查询。异级链先允许后拒绝，最终 DROP。将后链优先级改为与前链相同后，顺序未知，拒绝链必经，允许链可能到达。再令两链均拒绝，两者都可能成为停止链。两个后端分别核对。此回归只验证 0.1.0。

在本仓根目录运行 `python -B scripts/check_registry.py`。需要 Python 3.10+、MoonBit、Node 和含两个版本的 Mooncakes 索引。新环境可先 `moon update`。脚本以 `moon add --no-update` 在系统临时目录构造独立模块，检查依赖树并运行[下游测试](../scripts/consumer_test.mbt)。2027-01-01（UTC）M3.4 在 Windows 用已有 registry 缓存重跑，Wasm 和 JS 各通过 1 项。没有重新下载或重新比对那 61 个文件。

## M4.2 同版号隔离复验

M4.2 当时的 `moon.mod` 仍标 0.1.0，单看版本号无法区分当时的源码和注册表包。固定模板第 4 行为 `tcp dport PORT drop`，策略允许，分别检查 `parse_nft` 和 `parse_ruleset`。

| 入口与命令 | 输入和结果 |
| --- | --- |
| 仓外注册表模块 `python -B scripts/check_registry.py` | `440-450`、`{ 22, 440, 443, 450 }`、`{ 22, 440-450 }` 全部为 Unsupported，位置 nft:4。原来的多链路径断言仍执行 |
| 当前源码 `moon test candidate_test.mbt --target wasm --deny-warn`，另换 js | 同三份输入均能解析。440、443、450 均拒绝，439、451 均允许。22 仅在两个集合中被拒绝。两个入口的证据相同 |

本轮在 Windows 复用 registry 缓存，仓外临时模块仅直接依赖 Nftcheck。脚本先核对依赖来源、版本及两条边，再要求 Wasm、JS 各通过 2 项。源码侧的[独立回归](../candidate_test.mbt)在普通双端测试中执行。工作流配置仅在手动 `workflow_dispatch` 额外复跑旧包，日常推送与 PR 测试无需已发布 Nftcheck 的缓存。本轮没有触发远端工作流、修改版本或发布。

## Playgrounds 的历史记录

固定在 [7aa8bc9](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/7aa8bc95173bd6e963d9383a08d5141113ef16f1/bridges/nftcheck)。[模块清单](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/7aa8bc95173bd6e963d9383a08d5141113ef16f1/bridges/nftcheck/moon.mod)直接引入上述两个包。桥接用 Fwcheck 根接口复核 INPUT，和 Nftcheck 可选对照共用同一引擎。

[手写预期](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/7aa8bc95173bd6e963d9383a08d5141113ef16f1/bridges/nftcheck/fixtures/expected.txt)包含三份规则各四条查询。单链四项动作一致。跨表 HTTPS 在 entry.gate L11:9 放行后由 services.gate L3:45 拒绝，INPUT 为 L6:1 放行。同级第 1 项有两个可能拒绝位置，第 2 项仅 peers 必经，第 4 项两条同级链都必经，再到 audit。

后续[开发日志](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/0d9341fd2029d4b822ca149dc87d8d41e8e94869/docs/development-log.md#L49-L53)记录了 7aa8bc9 的[三平台验收](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/actions/runs/52080615057)。整套矩阵 23 个作业全部通过。在 Windows、Ubuntu、macOS 上，桥接模块的 Wasm、JS 各通过 9 项测试，演示、文件与 MoonCap 管道复现了 12 条手写结果。本轮只读核对该提交，未在消费仓运行或改动桥接，未触发远端 CI。两个仓库都无需作为本项目的本地路径依赖。
