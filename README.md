# agy-context-unlock

面向 Linux x86-64 版 `antigravity-cli`（`/usr/bin/agy`）的零依赖本地上下文预算解锁工具。

- 解除本地 `256K` 自动压缩限制，支持 Google OAuth 原生通道与企业网关自定义模型。
- 恢复交互式 `/model` 菜单的 `[Tab] Context` 档位切换与 `settings.json` 持久化闭环。
- 打通 `agy acp` 无头模式（如 **Kettu**）对 `AGY_CLI_AUTO_COMPACT_OVERRIDE` 环境变量的支持。
- 仅依赖 Python 3 标准库，通过 Go 符号表动态定位 5 处补丁位点，先内存预演校验、后原子写盘与备份轮换。

---

## 快速开始

### 1. 检查、修补与校验

```bash
git clone https://github.com/MatrixC7/agy-context-unlock.git ~/agy-context-unlock
cd ~/agy-context-unlock

# 1. 只读检查补丁位点（不修改任何文件）
python3 agy_context_unlock.py locate --binary /usr/bin/agy

# 2. 原地修补 /usr/bin/agy（自动备份原版；已收录构建无需 --allow-unknown）
sudo python3 ~/agy-context-unlock/agy_context_unlock.py patch \
  --binary /usr/bin/agy --in-place --yes --allow-system --allow-unknown

# 3. 校验修补结果（末行应为 [+] verified: 5/5 patched）
python3 agy_context_unlock.py verify --binary /usr/bin/agy
```

### 2. 启用高预算窗口

- **交互式 CLI（`agy` / `agy -p`）**
  - 启动 `agy` 后输入 `/model`，按 `Tab` 将 `Context` 切至 `900K`（或 `512K`）并按 `Enter` 确认。
  - 该选项会自动写入 `~/.gemini/antigravity-cli/settings.json`（亦可手动设置 `"contextWindow": "900K"`）并持久生效。
- **Kettu（`agy acp` 无头模式）**
  - `agy acp` 不读取交互式 `settings.json`，需通过环境变量传入上限（未设置时维持原厂默认行为）。
  - 在 Shell 或用户会话环境（如 `~/.profile`、`~/.zshrc`、`~/.bashrc` 或 `~/.config/environment.d/*.conf`）中导出 `AGY_CLI_AUTO_COMPACT_OVERRIDE=900K`（或 `900000`，`K` 须大写）。
  - 在 Kettu 中点击 **设置 → Harness → 重新加载环境**（或重启 Kettu），随后**新开会话**即可生效。
  - 在 **设置 → Harness → Google Antigravity** 中确认 **程序** 使用已修补的 `/usr/bin/agy`，并留意 **自动更新** 不会切换到 ACP Registry 的未修补副本。

> [!WARNING]
> **请勿运行可写路径上的修补副本**：`agy` 内置后台自动更新器会覆盖同路径的可写二进制文件。请原地修补 `root:root` 拥有的 `/usr/bin/agy`，或采用免 root 的 `install --patch`（自动 `chmod 0555`）并配合 `AGY_CLI_DISABLE_AUTO_UPDATE=1`。

---

## 日常升级、还原与命令速查

软件包升级 `antigravity-cli` 后，重新执行一次原地修补即可（脚本会自动轮换旧版备份，避免 `restore` 误降级）：

```bash
# 升级后重新修补
sudo python3 ~/agy-context-unlock/agy_context_unlock.py patch \
  --binary /usr/bin/agy --in-place --yes --allow-system --allow-unknown

# 卸载还原为原版二进制
sudo python3 ~/agy-context-unlock/agy_context_unlock.py restore --binary /usr/bin/agy
```

<details>
<summary><b>可选：配置 Arch Linux / Pacman 升级自动修补 Hook</b></summary>

Pacman Hook 由 `libalpm` 以 `root` 直接调用且不展开 `~` / `$HOME`，需先将脚本安装至系统只读目录：

```bash
sudo install -D -o root -g root -m 0755 \
  ~/agy-context-unlock/agy_context_unlock.py \
  /usr/local/share/agy-context-unlock/agy_context_unlock.py

sudo mkdir -p /etc/pacman.d/hooks
sudo python3 /usr/local/share/agy-context-unlock/agy_context_unlock.py pacman-hook \
  --script-path /usr/local/share/agy-context-unlock/agy_context_unlock.py \
  --write /etc/pacman.d/hooks/99-agy-context-unlock.hook
```

</details>

| 子命令 | 用途说明 |
|---|---|
| `locate --binary /usr/bin/agy` | 只读检查 Go 符号表与补丁位点状态 |
| `patch --binary /usr/bin/agy --in-place --yes --allow-system [--allow-unknown]` | 原地应用 5 处核心补丁（加 `--dry-run` 仅预演不写盘） |
| `verify --binary /usr/bin/agy` | 只读校验 5 处必选补丁是否均已生效 |
| `restore --binary /usr/bin/agy` | 从同目录备份原子还原原版二进制 |
| `pacman-hook --script-path <绝对路径> --write <Hook路径>` | 生成并写入 Pacman `PostTransaction` 自动修补 Hook |
| `install --patch --scope all --window 900000 [--allow-unknown]` | 可选方式（免 root）：在 `~/.local` 生成只读副本与 `agy-unlock` 启动器 |

全部命令选项、验证脚本（`tools/gdb_verify.py`、`verify_live.py`、`tools/mitm_capture.py`）与离线单测见 [《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md)。

---

## 兼容性

- **适用范围**：Linux x86-64 命令行版 `/usr/bin/agy`（不适用于桌面端 IDE），仅需 Python 3 标准库。
- **版本支持与 Tag**：
  - `main`：持续维护分支，支持 `antigravity-cli >= 1.5.3`。
  - `v1.5.28`：最新已验证里程碑，覆盖 `1.5.3`–`1.5.28`（新增 `1.5.28` 的 rel32 上游兜底跳转适配）。
  - `v1.5.19`：上一已验证里程碑，覆盖 `1.5.3`–`1.5.19`。
  - `v1.5.18`：更早的里程碑，覆盖 `1.5.3`–`1.5.18`。
  - `v1.5.5`：历史补丁线，覆盖 `1.5.1`–`1.5.5`（不含 `acp-override`）。
- **兼容性自检**：运行 `python3 agy_context_unlock.py locate --binary /usr/bin/agy` 即可确认当前版本是否可修补，未收录构建在 `patch` 时追加 `--allow-unknown`。完整版本段矩阵见 [《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md#41-支持范围与版本归档策略)。
- **模型安全钳位**：设为 `900K` 后，引擎仍按 `min(设定值, MaxTokens - MaxOutputTokens)` 保护输出预留，各模型家族（`Argon` / `Flash`、`Claude 5.5`、`Carbon` / `Neon` 及企业网关模型）的生效上界见 [《原理与使用指南》](docs/overview-and-guide.md)。

---

## 文档导航

详细原理、底层汇编、全部命令选项与双通道取证报告均收纳于 [`docs/`](docs/)：

| 文档 | 内容概要 |
|---|---|
| **[《原理与使用指南》](docs/overview-and-guide.md)** | 本地压缩触发机制、三种 Token 口径、持久化闭环、Kettu ACP 兜底与双通道对比 |
| **[《CLI 命令参考、安全机制与支持契约》](docs/cli-and-support-scope.md)** | 全部命令选项、部署方式、版本段实测矩阵、验证工具、退出码契约与故障排查 |
| **[《二进制补丁与脚本实现详解》](docs/binary-patch-internals.md)** | ELF64 + Go `pclntab` 符号解析、5 处核心补丁汇编对比与跨版本布局演进 |
| **[《技术报告：Google OAuth 原生通道》](docs/mechanism-native-oauth.md)** | 原生通道代码路径、`ContextWindowMetadata` 构造汇编、TLS 抓包与逐轮实测 |
| **[《技术报告：企业网关通道》](docs/mechanism-enterprise-gateway.md)** | `/v1beta` 网关自定义模型推导链路、反向代理抓包与多模型对比实验 |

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
