# agy-context-unlock

面向 Linux x86-64 版 `antigravity-cli`（`/usr/bin/agy`）的上下文窗口阈值兼容补丁工具。

- `antigravity-cli` `1.6.0` 起，上游已原生支持通过环境变量 `AGY_CLI_AUTO_COMPACT_OVERRIDE` 指定自动压缩阈值（支持 `900000` / `900K` / `0.5M` / `80%`，对全部模型生效，并在 `agy acp` 中按回合生效）；未设置时仍按服务端默认阈值（实测 `512K`）自动压缩，物理目录窗口为 `1M`。
- 1.6.0 同时移除了 `settings.json` 的 `contextWindow` 字段、`/model` 的 Context 档位与 `AutoCompactWindow` 中的单模型白名单门禁。旧的 5 处补丁线归档于 Git 标签 **`v1.5.30`**。
- 当前 `main` 面向 `1.6.0+`，保留 2 处仍有意义的二进制补丁：
  - `model-gate`：企业网关 / 自定义模型（`SelectedModelOverride` 非空）下强制写入 `CheckpointConfig.MaxTokenLimit`；
  - `acp-override`：无头 `agy acp` 中 `ServerBackend.ContextWindow()` 为空时，回退读取 `AGY_CLI_AUTO_COMPACT_OVERRIDE`。
- 仅依赖 Python 3 标准库，通过 Go `pclntab` 符号表与唯一指令结构动态定位 2 处补丁；内存全量校验通过后原子更新单份备份并写盘，任一位点失配即中止且不写入磁盘。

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

# 3. 校验修补结果（末行应为 [+] verified: 2/2 patched）
python3 agy_context_unlock.py verify --binary /usr/bin/agy
```

> 只使用原生 `AGY_CLI_AUTO_COMPACT_OVERRIDE` 的 OAuth 原生模型用户，1.6.0+ 下无需补丁即可解锁；仍建议执行 `patch` 以覆盖企业网关 / 自定义模型，并保留 ACP 兜底。

### 2. 启用高预算窗口

- **交互式 CLI（`agy` / `agy -p`）**：导出原生环境变量（优先级最高）：
  ```bash
  export AGY_CLI_AUTO_COMPACT_OVERRIDE=900K
  ```
  支持整数（`900000`）、`K`/`M` 简写（`900K`、`0.5M`）或百分比（`80%`，按模型窗口计算）。`/context` 会显示 `Auto-compact at 900.0k tokens (overridden by AGY_CLI_AUTO_COMPACT_OVERRIDE=900K)`，`/model` 会显示 `Context overridden by ...`。
- **无头 ACP 模式（`agy acp`，如 Kettu）**：ACP 宿主进程不会继承交互式 Shell 的 `~/.zshrc`，需要在宿主 / Kettu 的用户环境中同样导出 `AGY_CLI_AUTO_COMPACT_OVERRIDE=900K`（或写入 `~/.config/environment.d/*.conf` 后重载环境并新开会话）。
- **`settings.json` 的 `contextWindow`**：`1.6.0+` 上游已不再读取该字段；请改用上述环境变量。旧版 `1.5.x` 的 `/model` 档位与 `settings.json` 用法见标签 [`v1.5.30`](https://github.com/MatrixC7/agy-context-unlock/tree/v1.5.30)。
- 交互式与 ACP 的完整配置、Kettu 重载步骤与网关模型说明见 [《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md#13-窗口配置方式交互式与-acp-无头模式)。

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
  - `main`：面向 `antigravity-cli` `1.6.0+` 的 2 补丁形态（`model-gate` + `acp-override`，已实测 `1.6.0`）；遇到旧版 `1.5.x` 布局（仍含 `store.(*Store).ContextWindowChoice`）会直接报错退出且不写入磁盘。未来上游版本若改变符号或指令结构，脚本同样报错退出且不写入磁盘。
  - `v1.5.30`：1.5.x 最终归档版本（`2.6.0`，5 处补丁：`ui-selector` / `store-gate` / `settings-window` / `model-gate` / `acp-override`；覆盖 `settings.json contextWindow` 与 `/model` Context 档位；已实测 `1.5.19`–`1.5.30`）。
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
| **[《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md)** | 全部 5 个子命令选项、Kettu 完整配置、部署与还原、验证工具、退出码契约与故障排查 |
| **[《二进制补丁与脚本实现详解》](docs/binary-patch-internals.md)** | ELF64 / Go `pclntab` 解析、2 处核心补丁汇编及相对跳转计算 |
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
