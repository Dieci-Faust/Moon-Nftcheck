# M2.4 · Linux 隔离工具检查

2026-12-27 在 Windows 的 Ubuntu 24.04.5 LTS（WSL2）执行。内核为 `6.18.54.1-microsoft-standard-WSL2`，使用 Python 3.12.3、nftables 1.0.9 和 iptables-restore 1.8.10（nf_tables）。[原始诊断及退出码](evidence/linux-2026-12-27.json)保存每项工具输入的 SHA-256。M2.1 中引用的 nftables 1.1.3 与 iptables 1.8.13 用于阅读源码，未运行这两个版本。

## 结果

[共享清单](../fixtures/official.json)的每一行对应一份原始样例，或只在其中一份样例里替换一处文本。`tool` 表示指定工具检查是否返回成功。`model` 表示 MoonBit 在四包查询中的结果或停止位置。`accept` 和 `reject` 在工具列只描述输入检查，和规则动作无关。

| 工具结果 | 模型给出四项裁决 | invalid | unsupported | incomplete | 合计 |
| --- | ---: | ---: | ---: | ---: | ---: |
| nft 检查通过 | 8 | 0 | 7 | 0 | 15 |
| nft 拒绝 | 0 | 6 | 0 | 0 | 6 |
| iptables-restore 检查通过 | 2 | 1 | 1 | 1 | 5 |
| iptables-restore 拒绝 | 0 | 1 | 0 | 1 | 2 |

表格及下列对照保留 M2.4 当时的模型结果。`nft-set` 的 `{ 443, 8443 }` 当时为 `unsupported nft:4`，本地 M4.2 已能给出四项裁决。[当前模型测试](../official_test.mbt)独立断言该变化，未改动存档或重新运行外部工具。

- `nft-last-never` 和 `nft-last-used` 在第 2 行收到意外词法记号诊断。原检查器会给出裁决，现报 `invalid nft:2`。表名 last、链名 last、never、used 单独使用以及表 last 配链 Never 均通过。可对照[词法依据](compatibility.md)。
- 在 ip/input 上，`srcnat` 通过，`dstnat` 报优先级表达式无效。MoonBit 对前者明确未支持，对后者报输入错误。工具也接受省略 policy、连接状态、集合、偏移、前导零端口和前缀。当时的离线模型均停止。仅凭检查通过无法得知工具实际使用的端口或前缀值。
- `ipt-unknown` 把原第 7 行跳转目标改成未声明的 ABSENT。工具返回 0，MoonBit 仍按全表拓扑诊断 FW005 停止。测试模式不能取代跳转校验。作为实现参考，iptables 1.8.13 的 `iptables/xtables-restore.c` 第 92–107 行测试分支调用 abort，`iptables/nft.c` 第 3687 行起可见相应路径。不同版本或 legacy 后端可能得到不同结果。
- `ipt-out` 工具在 INPUT 使用输出接口时报错并退出 2。缺 COMMIT 时退出 1，模型报告信息不足。指定输入接口 lab9 可以通过工具检查，但第二项查询缺少接口上下文，模型整批停止。通配输入接口为正对照。REJECT 同样能通过工具检查，模型不将其简化为 DROP。

## 日常离线复测

```sh
moon test --target wasm --deny-warn
moon test --target js --deny-warn
python -B scripts/test_check_linux.py
```

[MoonBit 测试](../official_test.mbt)独立校验基准、单处替换和模型结果。成功时逐项检查两侧动作、规则或策略、行号，失败时核对类别和位置。另有[纯离线测试](../scripts/test_check_linux.py)对比记录中的输入摘要、工具结果与诊断，模拟隔离失败、命名空间标识未变、摘要不符、无关错误和权限拒绝。三平台 CI 只做离线复测。

## 可选的隔离复测

在支持非特权用户与网络命名空间的 Linux 中，使用普通用户、Python 3.12+ 及上述工具，从仓库根目录执行以下命令。

```sh
/usr/bin/python3 -I scripts/check_linux.py
```

[脚本](../scripts/check_linux.py)不接受参数。先核对两份规则及清单的 SHA-256，在内存构造 LF 结尾的合成输入。随后创建新用户和网络命名空间，确认两个命名空间标识均已改变，限制并验证当前 UID/GID 的单用户映射。隔离失败就退出，不改系统设置或退回宿主环境。

版本查询与检查均在隔离成功后执行。命令限定为固定绝对路径和固定选项，数据由标准输入传入。使用独立的临时目录和锁文件。nft 执行 `--check --file -`，iptables-restore 执行 `--test --modprobe=/bin/false`。只使用 nf_tables 后端的数据。超时、缺少程序、权限不足、工具报错原因不符或与记录预期不符都会让脚本失败。出现差异时保留版本与原始错误，逐项核对，不自动改写预期。

检查时未读取宿主防火墙规则、提交规则或发送数据包。命名空间仍共享 Linux 内核，禁用用户态 modprobe 回退无法保证内核不自动加载模块。此处没有测量真实流量裁决、主机可达性或跨链等价性。
