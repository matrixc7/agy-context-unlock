# agy-context-unlock

> [!NOTE]
> **项目归档说明**：自 `antigravity-cli` `1.6.0` 起，上游已原生支持通过环境变量 `AGY_CLI_AUTO_COMPACT_OVERRIDE` 覆盖本地自动压缩阈值，并移除了旧版单模型白名单与 `settings.json` 门禁。经对干净 `1.6.0` 二进制的反汇编核实，无论交互式 `agy` / `agy -p` 还是无头 `agy acp`（如 Kettu），在正常模型目录下均**不再需要任何二进制补丁**，可直接还原并使用无补丁原版 `/usr/bin/agy`。本仓库保留用于查阅逆向记录、辅助验证工具及 `1.5.x` 历史归档标签（`v1.5.5`–`v1.5.30`）。

面向 Linux x86-64 版 `antigravity-cli`（`/usr/bin/agy`）的本地上下文窗口自动压缩研究与历史补丁仓库。

- **`1.6.0+` 现状（无需补丁）**：在运行环境中导出 `AGY_CLI_AUTO_COMPACT_OVERRIDE`（支持整数如 `900000`、`K`/`M` 简写如 `900K`/`0.5M` 或百分比如 `80%`），即可在交互式 CLI 与无头 `agy acp` 中将自动压缩阈值覆写在服务端默认阈值（实测 `512K`）之上，最终生效上限受模型物理输出预留 `min(设定值, MaxTokens - MaxOutputTokens)` 钳位。
- **`1.5.x` 历史补丁线**：`1.5.x` 时代用于恢复 `/model` Context 档位与 `settings.json contextWindow` 持久化的 5 处补丁线归档于 Git 标签 **`v1.5.30`**（更早里程碑见 `v1.5.29`、`v1.5.28`、`v1.5.19`、`v1.5.18`、`v1.5.5`）。
- **当前 `main` 保留内容**：保留 `agy_context_unlock.py`（`2.7.0`，仅含面向极窄边缘场景的 `model-gate` 与 `acp-override` 2 处补丁，常规使用不再需要）、单文件零依赖实现，以及仍可直接用于无补丁 `1.6.0` 的只读验证工具（`tools/gdb_verify.py`、`verify_live.py`、`tools/mitm_capture.py`）。

---

## `1.6.0+` 零补丁用法（直接配置环境变量）

在 `antigravity-cli` `1.6.0+` 上，**无需执行 `patch`**，只需在对应进程环境中设置 `AGY_CLI_AUTO_COMPACT_OVERRIDE`：

- **交互式 CLI（`agy` / `agy -p`）**：在 `~/.zshrc`、`~/.bashrc`、`~/.profile` 或 `~/.config/environment.d/*.conf` 中导出：
  ```bash
  export AGY_CLI_AUTO_COMPACT_OVERRIDE=900K
  ```
  - 启动 `agy` 后，`/context` 会显示 `Auto-compact at 900.0k tokens (overridden by AGY_CLI_AUTO_COMPACT_OVERRIDE=900K)`，`/model` 会显示 `Context overridden by ...`。
  - **小窗口模型提示**：当某模型目录声明的 `MaxTokens > 0` 且设定值大于 `MaxTokens`（例如给 `512K` 模型传 `900K`）时，上游不会向下钳位，而是会忽略该变量并退回服务端默认阈值。若日常会混用不同窗口大小的模型，可改用百分比写法（如 `export AGY_CLI_AUTO_COMPACT_OVERRIDE=85%`）。
- **无头 ACP 模式（`agy acp`，如 Kettu）**：
  - ACP 宿主进程不会继承交互式 Shell 的 `~/.zshrc` / `~/.bashrc`，需在宿主或 Kettu 的用户环境中导出同一环境变量（或写入 `~/.config/environment.d/*.conf` 后在 Kettu 重载环境并新开会话）。
  - `1.6.0` 已在每回合 `prepareTurnRequest` 中原生解析该变量并写入 `CheckpointConfig.MaxTokenLimit`，同样无需二进制补丁。
- **`settings.json` 中的 `contextWindow`**：`1.6.0+` 上游已移除该字段（解析时按未知字段忽略），请清理并改用上述环境变量。`1.5.x` 旧版用法见标签 [`v1.5.30`](https://github.com/MatrixC7/agy-context-unlock/tree/v1.5.30)。
- 交互式与 Kettu 完整配置步骤、验证工具说明及退出码契约见 [《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md#13-窗口配置方式交互式与-acp-无头模式)。

---

## 从旧补丁迁移回无补丁原版（还原与移除 Hook）

如果此前使用本工具修补过 `/usr/bin/agy` 或安装了 Pacman Hook，升级至 `1.6.0+` 后可直接还原回无补丁原版并清理 Hook：

```bash
# 从同目录单份备份原子还原无补丁原版 /usr/bin/agy
sudo python3 ~/agy-context-unlock/agy_context_unlock.py restore --binary /usr/bin/agy

# 移除可选的 Pacman 自动修补 Hook 与系统目录副本（如有）
sudo rm -f /etc/pacman.d/hooks/99-agy-context-unlock.hook
sudo rm -rf /usr/local/share/agy-context-unlock
```

- 若此前通过包管理器重装或覆盖过 `/usr/bin/agy`，也可直接通过发行版包管理器重装 `antigravity-cli` 获取干净原版。
- 全部 5 个子命令（`locate`、`patch`、`verify`、`restore`、`pacman-hook`）及边缘兜底补丁用法见 [子命令速查表](docs/cli-and-support-scope.md#11-子命令速查表)。
- 针对无补丁 `1.6.0` 仍可直接使用的辅助验证脚本（`tools/gdb_verify.py`、`verify_live.py`、`tools/mitm_capture.py`）见 [第 2 节验证工具说明](docs/cli-and-support-scope.md#2-验证抓包与离线测试工具)。

---

## 兼容性与历史归档 Tag

- **适用范围**：Linux x86-64 命令行版 `/usr/bin/agy`（不适用于桌面端 IDE），主脚本仅需 Python 3 标准库。
- **`main` 与历史归档 Tag**：
  - `main`（归档定格态，`2.7.0`）：面向 `antigravity-cli` `1.6.0+`；日常场景无需打补丁，脚本内保留的 `model-gate` 与 `acp-override` 仅作边缘兜底参考，遇到旧版 `1.5.x` 布局（仍含 `store.(*Store).ContextWindowChoice`）会直接报错退出且不写入磁盘。
  - `v1.5.30`：`1.5.x` 最终归档版本（`2.6.0`，5 处补丁：`ui-selector` / `store-gate` / `settings-window` / `model-gate` / `acp-override`；覆盖 `settings.json contextWindow` 与 `/model` Context 档位；已实测 `1.5.19`–`1.5.30`）。
  - `v1.5.29`：精简治理后的 `1.5.19`–`1.5.29` 归档版本（`2.5.0`，5 补丁，`settings-window` 仅支持 `disp8` 装载）。
  - `v1.5.28`：精简治理前的归档版本，保留 `1.5.3`–`1.5.28` 多布局、静态构建表、`self-test`、`install` 与 `default-clamp`。
  - `v1.5.19`、`v1.5.18`、`v1.5.5`：更早阶段的历史归档标签。
- 完整支持范围、历史标签对照与退出码见 [《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md#41-支持范围与版本归档策略)。
- 引擎下游仍按 `min(设定值, MaxTokens - MaxOutputTokens)` 保护输出预留，各模型家族生效上界（历史实测样本）见 [《原理与使用指南》](docs/overview-and-guide.md#14-不同模型家族与思考强度的官方-maxoutputtokens-差异)。

---

## 文档导航

| 文档 | 内容概要 |
|---|---|
| **[《原理与使用指南》](docs/overview-and-guide.md)** | `1.6.0+` 原生环境变量覆盖链路、默认阈值与物理容量、ACP 行为、`1.5.x` 历史双通道对比与证据边界 |
| **[《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md)** | `1.6.0+` 环境变量与 Kettu 配置、还原与移除 Hook、验证工具、全部 5 个子命令选项、退出码契约与故障排查 |
| **[《二进制补丁与脚本实现详解》](docs/binary-patch-internals.md)** | ELF64 / Go `pclntab` 解析、`1.6.0+` 原生覆盖控制流与保留的 2 处边缘补丁汇编细节 |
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
