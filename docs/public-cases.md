# M2.2 · 从公开测试提取的九个案例

这里检验当前模型遇到真实规则写法时的处理边界。先核对上游文法测试、保存格式或接口测试中的特征，再独立编写最小合成输入、查询及预期。上游未对这些合成包给出答案。下表中的 L 和诊断位置都指本仓测试字符串。未执行上游脚本，未加载或回放完整规则集，也不推断删减前后的策略等价。

## Netfilter 文法与保存格式

两份[固定源码归档与 SHA-256](compatibility.md)在 2026-12-27 核对。下列路径从各自归档的顶层目录起算。nftables 1.1.3 的 COPYING 区分原代码仅适用 GPLv2 与新增代码建议采用的 GPLv2 或更高版本。iptables 1.8.13 的 COPYING 收录 GPLv2。以原文件的许可声明为准。本仓没有引入上游脚本或完整样本。

| 测试 | 来源与原始特征 | 本地改写及手写预期 |
| --- | --- | --- |
| N1 | nftables `tests/py/ip/ip.t` 第 86 行，IPv4 源 /24 纯匹配 | 换成 198.51.100.14/31，命中拒绝，默认放行。.14 和 .15 命中 L4，.13 和 .16 落到 L3 |
| N2 | nftables `tests/py/inet/tcp.t` 第 12 行，TCP 目的端口 22 | 用 ip/input 和 8443，放行 L4。只交换源与目的端口后拒绝 L3 |
| N3 | nftables `tests/py/any/ct.t` 第 12 行，按已建立的连接状态放行 | 在同一行前置无条件 drop。后续未建模状态仍阻止整批，报 `unsupported nft:4:11` |
| N4 | nftables `tests/shell/testcases/chains/0021prio_0` 第 32–39、48–55 行，命名优先级加偏移 | 将矩阵缩成 ip/input，另取 `filter - 7`，显式声明策略。报 `unsupported nft:3:5` |
| I1 | iptables `wireless.txt` 第 12–13、20、28、71–72 行，源主机与端口共同控制跳转 | 新建 LAB_PASS，省去记录日志与其他规则。仅 192.0.2.81 到 8443 命中 L5 放行，分别改端口或地址都回到 L2 拒绝 |
| I2 | iptables `ipt-save-filter.txt` 第 2–3、10、16–17、60–61 行，接口与端口控制来源白名单入口 | 改为 lab9、8443、一个来源、默认放行与显式拒绝。第 2 项因接口未知报 `incomplete iptables:4 packets[1]`。仅把接口换为通配后依次拒绝 L5、放行 L6、返回后拒绝 L5 |

I1 和 I2 的目录是 `iptables/tests/shell/testcases/ipt-save/dumps/`。两例仅测试可选的 iptables 对照，沿用 Moon-Fwcheck 根包的追踪能力。nft 侧仍不支持跳转。

## Go 项目的接口和事务样例

两个项目的根 LICENSE 均为 Apache-2.0。只参考输入结构，不运行或依赖 Go、Netlink 和 Kubernetes。

| 测试 | 固定来源与原始特征 | 本地改写及手写预期 |
| --- | --- | --- |
| G1 | [google/nftables v0.3.0](https://github.com/google/nftables/blob/6f574e7fd1b4d07006d1c598cdb9b22789e5e541/nftables_test.go#L684-L701) 的日志测试将两条不同名称的链都挂在 input | 去掉日志，设置相反策略。名为 forward 的第二条链使检查停在 L5。只保留它时，按 input 的策略 L3 拒绝四项 |
| K1 | [knftables v0.0.20 的 kube-proxy 样例](https://github.com/kubernetes-sigs/knftables/blob/07e68ba62ed32b8f43e3d4d0741d048820c37c03/fake_test.go#L694-L706) 与[防火墙链中的否定集合](https://github.com/kubernetes-sigs/knftables/blob/07e68ba62ed32b8f43e3d4d0741d048820c37c03/fake_test.go#L821) | 将不同链的特征组合到新 input 链，保留 -110，另用 /26。否定集合、单独否定都停在 L4。改为正向前缀后只有第 4 项被拒绝 |
| K2 | [knftables v0.0.20](https://github.com/kubernetes-sigs/knftables/blob/07e68ba62ed32b8f43e3d4d0741d048820c37c03/fake_test.go#L56-L63) 在普通链按源主机拒绝 | 改成 input 的 203.0.113.9/32，默认放行。三个目的端口均拒绝 L4，换来源后放行 L3 |

## 复测

在仓库根目录执行以下命令。全部样例都在默认 MoonBit 测试中，无需下载归档。

```sh
moon test --target wasm --deny-warn
moon test --target js --deny-warn
```

按用例查看 [N1–N4](../public_nft_test.mbt)、[I1–I2](../public_reference_test.mbt)、[G1 和 K1–K2](../public_projects_test.mbt)。
