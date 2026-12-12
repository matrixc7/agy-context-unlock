# agy-context-unlock

面向 Linux x86-64 版 `antigravity-cli`（`/usr/bin/agy`）的单文件零依赖本地上下文预算解锁工具。

- 解除本地 `256K` 自动压缩门禁，适用于 Google OAuth 原生通道与企业网关自定义模型。
- 恢复交互式 `/model` 菜单的 `[Tab] Context` 档位切换与 `settings.json` 持久化读取闭环。
- 为无头模式 `agy acp`（如 **Kettu**）补充 `AGY_CLI_AUTO_COMPACT_OVERRIDE` 环境变量兜底。
- 仅依赖 Python 3 标准库，通过 Go `pclntab` 符号表与唯一指令结构动态定位 5 处核心补丁，内存全量校验通过后原子更新单份备份并写盘，任一位点失配即中止且不写入磁盘。

---

## 快速开始

### 1. 检查、修补与校验

```bash
git clone https://github.com/MatrixC7/agy-context-unlock.git ~/agy-context-unlock
cd ~/agy-context-unlock

# 1. 只读检查补丁位点（不修改任何文件）
python3 agy_context_unlock.py locate --binary /usr/bin/agy

# 2. 原地修补 /usr/bin/agy（在同目录维护单份 /usr/bin/agy.agy-unlock-backup）
sudo python3 ~/agy-context-unlock/agy_context_unlock.py patch --binary /usr/bin/agy --in-place

# 3. 校验修补结果（末行应为 [+] verified: 5/5 patched）
python3 agy_context_unlock.py verify --binary /usr/bin/agy
```

### 2. 启用高预算窗口

- **交互式 CLI（`agy` / `agy -p`）**：在 `/model` 中按 `Tab` 切换 `Context` 档位（`256K` / `512K` / `900K`）并按 `Enter` 确认，配置会自动写入 `~/.gemini/antigravity-cli/settings.json` 并在后续启动生效。
- **无头 ACP 模式（`agy acp`，如 Kettu）**：该模式不读取交互式 `settings.json`，需在用户运行环境中导出 `AGY_CLI_AUTO_COMPACT_OVERRIDE=900K`（或整数 `900000`，`K` 须大写）；未设置时维持上游默认行为。
- 交互式优先级、Kettu 环境重载与完整配置步骤见 [《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md#13-补丁生效后的窗口配置方式交互式与-acp-无头模式)。

> [!WARNING]
> **请勿运行普通用户可写路径上的修补副本**：`agy` 内置后台自动更新器可能覆盖同路径的可写二进制文件。建议原地修补 `root:root` 拥有的 `/usr/bin/agy`；若使用 `--out` 生成独立副本，请自行保护写权限或设置 `AGY_CLI_DISABLE_AUTO_UPDATE=1`。

---

## 日常升级、还原与进阶命令

软件包升级 `antigravity-cli` 后，重新执行一次原地修补即可（工具会对新的干净原版原子替换同目录单份 `.agy-unlock-backup`）：

```bash
# 升级后重新修补
sudo python3 ~/agy-context-unlock/agy_context_unlock.py patch --binary /usr/bin/agy --in-place

# 从单份备份原子还原
sudo python3 ~/agy-context-unlock/agy_context_unlock.py restore --binary /usr/bin/agy
```

- 全部 5 个子命令（`locate`、`patch`、`verify`、`restore`、`pacman-hook`）及参数说明见 [子命令速查表](docs/cli-and-support-scope.md#11-子命令速查表)。
- Arch Linux / Pacman 升级自动修补 Hook（可选方式）部署步骤见 [Pacman Hook 配置说明](docs/cli-and-support-scope.md#15-部署方式二可选arch-linux--pacman-升级自动修补-hook)。
- 离线单测与辅助验证脚本（`tools/gdb_verify.py`、`verify_live.py`、`tools/mitm_capture.py`）见 [第 2 节验证工具说明](docs/cli-and-support-scope.md#2-验证抓包与离线测试工具)。

---

## 兼容性

- **适用范围**：Linux x86-64 命令行版 `/usr/bin/agy`（不适用于桌面端 IDE），主脚本仅需 Python 3 标准库。
- **`main` 与历史归档 Tag**：
  - `main`：面向 `antigravity-cli` `1.5.19+` 的单一补丁形态（`settings-window` 兼容上游兜底 `je` 的 `rel8`/`rel32`，以及 Store 指针装载的 `disp8`/`disp32` 两种编码；已实测 `1.5.19`–`1.5.30`）；未来上游版本若改变符号或指令结构，脚本会直接报错退出且不写入磁盘（不预设尚未发布的未来版本均已实测通过）。
  - `v1.5.29`：精简治理后的 `1.5.19`–`1.5.29` 归档版本（`2.5.0`，单一补丁形态，仅支持 `settings-window` 的 `disp8` 装载）。
  - `v1.5.28`：精简治理前的归档版本，保留 `1.5.3`–`1.5.28` 多布局、静态构建表、`self-test`、`install` 启动器与 `default-clamp`，与当前 `main` 不等同。
  - `v1.5.19`、`v1.5.18`、`v1.5.5`：更早阶段的历史归档标签。
- 完整支持范围、历史标签对照与退出码见 [《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md#41-支持范围与版本归档策略)。
- 引擎下游仍按 `min(设定值, MaxTokens - MaxOutputTokens)` 保护输出预留，各模型家族生效上界（历史实测样本）见 [《原理与使用指南》](docs/overview-and-guide.md#14-不同模型家族与思考强度的官方-maxoutputtokens-差异)。

---

## 文档导航

| 文档 | 内容概要 |
|---|---|
| **[《原理与使用指南》](docs/overview-and-guide.md)** | 本地压缩触发机制、三种 Token 口径、当前 `1.5.19+` 读取链路、ACP 兜底与历史双通道对比 |
| **[《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md)** | 全部 5 个子命令选项、Kettu 完整配置、部署与还原、验证工具、退出码契约与故障排查 |
| **[《二进制补丁与脚本实现详解》](docs/binary-patch-internals.md)** | ELF64 / Go `pclntab` 解析、统一补丁规格与 5 处核心补丁汇编及相对跳转计算 |
| **[《技术报告：Google OAuth 原生通道》](docs/mechanism-native-oauth.md)** | 历史取证报告（`1.5.1` 原始样本）：原生通道路径、TLS 抓包与逐轮实测数据 |
| **[《技术报告：企业网关通道》](docs/mechanism-enterprise-gateway.md)** | 历史取证报告（`1.5.1` 原始样本）：`/v1beta` 网关自定义模型推导链路与对比实验 |

---

## 配套项目与致谢

以下同系列项目职责正交，可独立或组合使用：

- **[`antigravity-context-unlock`](https://github.com/MatrixC7/antigravity-context-unlock)**：解除 Antigravity 桌面端引擎（`language_server`）的本地上下文自动压缩限制。
- **[`antigravity-uipatch`](https://github.com/MatrixC7/antigravity-uipatch)**：解锁 Antigravity 桌面端隐藏工作台、开发者持久化开关与上下文用量指示器。
- **[`agy-switch-cli`](https://github.com/MatrixC7/agy-switch-cli)**：面向 Linux 环境的 `agy` 多账号管理、配额巡检与凭据切换工具。

社区线索参考：[google-antigravity/antigravity-cli Issue #1245](https://github.com/google-antigravity/antigravity-cli/issues/1245)、[afengblog：Google Antigravity 256K 上下文窗口限制与无头模式政策变更](https://afengblog.com/blog/antigravity-256k-context-discrepancy.html) 及 [linux.do topic/3117832](https://linux.do/t/topic/3117832)。

在机制梳理、脚本实现、文档撰写与实测验证中，主要工作由以下大语言模型协作完成：**Gemini 3.8 Flash**、**Gemini 4 Argon**、**Gemini 4 Neon**、**DeepSeek V4.1 Flash 1017** 与 **GPT-6.1 Sol**；仓库维护者提供了需求设定、运行环境与实机测试条件。谨致谢意。

---

## 许可证

本项目基于 [MIT License](LICENSE) 发布。
