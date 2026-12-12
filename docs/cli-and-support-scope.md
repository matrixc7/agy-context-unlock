# CLI 命令参考、安全机制与支持契约

> 本文档是当前 `main`（`agy_context_unlock.py --version` 输出 `2.6.0`）的唯一操作参考，收录全部 5 个子命令及选项、交互式与无头 ACP 窗口配置步骤、原地修补与 Pacman Hook 部署方式、辅助验证工具、安全边界、退出码契约与故障排查。
> - 原理导读、模型输出预留与历史双通道实验见 [《原理与使用指南》](overview-and-guide.md)。
> - ELF64 / Go `pclntab` 解析与 5 处核心补丁汇编细节见 [《二进制补丁与脚本实现详解》](binary-patch-internals.md)。
> - `1.5.1` 历史取证报告（原样归档）见 [《Google OAuth 原生通道技术报告》](mechanism-native-oauth.md) 与 [《企业网关通道技术报告》](mechanism-enterprise-gateway.md)。

---

## 1. CLI 子命令与全部选项详解（`agy_context_unlock.py`）

### 1.1 子命令速查表

| 子命令 | 是否修改磁盘文件 | 核心作用 |
|---|:---:|---|
| `locate` | 否（纯只读） | 解析 ELF64 与 Go `pclntab` 符号表，列出全部 5 处核心补丁位点的虚拟地址、文件偏移与状态（`patchable` / `already patched` / `NOT FOUND`） |
| `patch` | 是（加 `--dry-run` 或已全部修补时不写盘） | 在内存中全量校验并应用全部 5 处核心补丁；默认写入 `<BINARY>.patched`，加 `--in-place` 时维护同目录单份 `.agy-unlock-backup` 并原子覆盖目标文件 |
| `verify` | 否（纯只读） | 逐项校验目标二进制中 5 处核心补丁的生效状态，并输出可机读汇总与退出码 |
| `restore` | 是 | 从备份文件（默认 `<BINARY>.agy-unlock-backup`）原子还原目标二进制并保留备份权限 |
| `pacman-hook` | 仅带 `--write` 时写盘 | 生成或原子写入 Arch Linux / EndeavourOS / CachyOS 的 Pacman `PostTransaction` Hook 文件 |

### 1.2 全局与各子命令选项说明

- **顶层选项**
  - `--version`：打印脚本版本号（当前 `main` 输出 `agy-context-unlock 2.6.0`）并退出。
  - `-h` / `--help`：打印顶层或对应子命令的帮助信息。
- **全部子命令共享选项**
  - `--binary <path>`：目标 `agy` 二进制路径，默认 `/usr/bin/agy`。
  - `--json`：由于共用参数注册函数，5 个子命令均接受该开关，但当前仅 `locate` 实际输出 JSON；其余子命令会忽略该开关并维持纯文本输出。
- **`patch` 专属选项**
  - `--out <path>`：指定修补后二进制的输出路径；未传 `--in-place` 且未传 `--out` 时，默认写入 `<BINARY>.patched`。若 `--out` 经路径解析或 `samefile`（含符号链接、硬链接）指向源二进制自身且未传 `--in-place`，脚本会以退出码 `2` 拒绝覆写。
  - `--in-place`：原地覆盖源二进制，该参数本身即表示覆写确认。写盘前会按第 1.4 节规则维护同目录单份 `<BINARY>.agy-unlock-backup`。
  - `--dry-run`：仅在内存中解析并预演全部 5 处补丁，不写入备份或目标文件。
- **`restore` 专属选项**
  - `--backup <path>`：手动指定要还原的备份路径，默认 `<BINARY>.agy-unlock-backup`。
- **`pacman-hook` 专属选项**
  - `--package <name>`：Hook 监听的 Pacman 软件包名，默认 `antigravity-cli`。
  - `--script-path <path>`：写入 Hook `Exec` 行的 `agy_context_unlock.py` 路径，默认取当前正在运行脚本的解析后绝对路径。
  - `--write <path>`：将生成的 Hook 内容以 `0644` 权限原子写入指定路径（例如 `/etc/pacman.d/hooks/99-agy-context-unlock.hook`）；省略时输出到标准输出。

### 1.3 补丁生效后的窗口配置方式（交互式与 ACP 无头模式）

本节是窗口配置的唯一操作说明。应用 5 处核心补丁后，交互式与无头 ACP 模式按以下规则生效：

- **交互式 CLI：通过 `/model` 菜单切换（自动持久化）**
  - 启动 `agy` 后输入 `/model` 打开模型选择器。
  - 按 `Tab` 键在默认、`256K`、`512K`、`900K` 四档之间循环切换 `Context` 指示器。
  - 按 `Enter` 键确认后，`agy` 会将 `"contextWindow": "900K"` 写入 `~/.gemini/antigravity-cli/settings.json` 并刷新当前会话，后续启动自动读取。
- **交互式 CLI：直接编辑 `settings.json`（持久化）**
  - 在 `~/.gemini/antigravity-cli/settings.json` 中手动写入 `"contextWindow": "900K"`（亦可设为 `"512K"` 或 `"256K"`）。
  - 交互模式与 `agy -p` 启动时均会读取该字段；未设置时保持上游原有兜底分支（`1.5.19+` 包含 `gemini_api_key` 提供方的 `512K` 默认档）。
- **环境变量 `AGY_CLI_AUTO_COMPACT_OVERRIDE`（交互式最高优先级 + ACP 无头模式主入口）**
  - 这是 `agy` 上游自带的环境变量。
  - 在交互式 CLI（`agy` / `agy -p`）中，其优先级高于 `settings.json`，可用于单次指定整数阈值，例如：
    ```bash
    AGY_CLI_AUTO_COMPACT_OVERRIDE=600000 agy -p "hello"
    ```
  - 在无头 ACP 模式（`agy acp`，如 **Kettu**）中，`agy` 不会初始化交互式 `store.Manager`，也不读取 `settings.json` 中的 `"contextWindow"`。按以下步骤启用（未设置或格式无效时维持上游默认行为）：
    - 在 Shell 或用户会话环境（如 `~/.profile`、`~/.zshrc`、`~/.bashrc` 或 `~/.config/environment.d/*.conf`）中导出 `AGY_CLI_AUTO_COMPACT_OVERRIDE=900K`（亦可填写整数如 `900000`，`K` 须大写）。
    - 在 Kettu 中点击 **设置 → Harness → 重新加载环境**（或重启 Kettu），将环境变量载入运行环境。
    - 在 **设置 → Harness → Google Antigravity** 中确认 **程序** 指向已修补的 `/usr/bin/agy`，并留意 **自动更新** 不会切换到 ACP Registry 的未修补副本。
    - **新开一个 Google Antigravity 会话**，使 Kettu 以更新后的环境拉起 `agy acp` 子进程。

### 1.4 部署方式一：原地修补与单份备份语义

```bash
git clone https://github.com/MatrixC7/agy-context-unlock.git ~/agy-context-unlock
cd ~/agy-context-unlock

# 1. 只读检查 5 处核心补丁位点
python3 agy_context_unlock.py locate --binary /usr/bin/agy

# 2. 原地修补 /usr/bin/agy（或改用 --out /path/to/agy.patched 输出独立副本）
sudo python3 ~/agy-context-unlock/agy_context_unlock.py patch --binary /usr/bin/agy --in-place

# 3. 校验 5 处补丁状态
python3 agy_context_unlock.py verify --binary /usr/bin/agy
```

原地修补（`--in-place`）仅在同目录维护**单份** `<BINARY>.agy-unlock-backup`，不再执行全量内存重放哈希校验，也不再自动生成带旧 SHA 前 8 位后缀的轮换副本。具体分支如下：

- **5 处补丁均已存在**：直接打印 `unchanged` 并以退出码 `0` 返回，不修改备份或目标文件。
- **源二进制不含本工具补丁**：若备份不存在或其 SHA256 与当前源二进制不同，先读取磁盘上的源二进制原字节并通过同目录临时文件 + `fsync` + 保留权限 + `os.replace` 原子写入 `<BINARY>.agy-unlock-backup`；若内容相同则跳过重写。
- **源二进制已含部分本工具补丁（1–4 处）且备份已存在**：打印 `keeping existing backup: ...` 并直接保留既有备份，不做重放校验，也不保证既有备份必然属于当前版本或未修改原件。
- **源二进制已含部分本工具补丁（1–4 处）且备份缺失**：将当前磁盘源字节原子写入 `<BINARY>.agy-unlock-backup` 作为恢复现场（输出标注 `backup (current partially patched binary)`，不称其为干净备份）。
- **风险与兜底说明**：若系统上曾遗留早于当前版本的旧备份且源二进制处于部分修补态，执行 `restore` 可能还原到旧版 `agy`；此时通过发行版包管理器重新安装当前版 `antigravity-cli` 再运行 `patch` 即可恢复。此外，过去旧版工具若在 `/usr/bin/` 留下了带 SHA 后缀的历史备份文件，当前脚本不会自动删除，可由维护者自行核对后清理。
- **防内置自动更新器覆盖**：`/usr/bin/agy` 属主为 `root:root`，普通用户运行的后台更新器不会覆写。若改用 `--out` 生成用户目录副本，请自行限制写权限或设置 `AGY_CLI_DISABLE_AUTO_UPDATE=1`。

> 若需要免 root 的独立包装启动器（旧 `install` 子命令），请查阅历史归档标签 `v1.5.28` 的文档；当前 `main` 已移除该路径。

### 1.5 部署方式二（可选）：Arch Linux / Pacman 升级自动修补 Hook

在 Arch Linux、EndeavourOS 或 CachyOS 上，可配置 Pacman `PostTransaction` Hook 在 `antigravity-cli` 安装或升级后自动执行 `patch --binary /usr/bin/agy --in-place`。仓库同时提供了静态模板 [pacman/99-agy-context-unlock.hook](../pacman/99-agy-context-unlock.hook)。

- Pacman Hook 由 `libalpm` 直接解析并经 `execv(3)` 执行，不经过 shell，因此 `Exec` 行中的 `~` 与 `$HOME` 不会被展开，必须填写完整绝对路径。
- 因 Hook 以 `root` 权限运行，可使用系统文件安装命令 `sudo install -D` 先将单文件脚本复制到 `root:root` 拥有且普通用户不可写的目录，再生成 Hook（亦可将 `--script-path` 直接指向仓库内的 `agy_context_unlock.py` 绝对路径）：

```bash
sudo install -D -o root -g root -m 0755 \
  ~/agy-context-unlock/agy_context_unlock.py \
  /usr/local/share/agy-context-unlock/agy_context_unlock.py

sudo mkdir -p /etc/pacman.d/hooks
sudo python3 /usr/local/share/agy-context-unlock/agy_context_unlock.py pacman-hook \
  --script-path /usr/local/share/agy-context-unlock/agy_context_unlock.py \
  --write /etc/pacman.d/hooks/99-agy-context-unlock.hook
```

若采用系统目录副本，更新仓库后需重新执行上述 `sudo install -D` 覆盖 `/usr/local/share/agy-context-unlock/agy_context_unlock.py`。

### 1.6 还原与移除 Hook

```bash
sudo python3 ~/agy-context-unlock/agy_context_unlock.py restore --binary /usr/bin/agy
sudo rm -f /etc/pacman.d/hooks/99-agy-context-unlock.hook
sudo rm -rf /usr/local/share/agy-context-unlock
```

---

## 2. 验证、抓包与离线测试工具

### 2.1 `locate` 与 `verify`

- `locate`：只读解析 Go 符号表并检查全部 5 处补丁位点，输出命中的符号与函数内偏移（加 `--json` 仅输出单个 JSON 对象）。
- `verify`：只读检查全部 5 处补丁的修补态字节是否齐全，并通过退出码 `0` / `1` 与末行文本给出三态结果。

### 2.2 GDB 零 Token 动态寄存器验证（`tools/gdb_verify.py`）

通过 GDB 启动 `agy`（运行期自动设置 `AGY_CLI_DISABLE_AUTO_UPDATE=1` 并将 `stdin` 重定向自 `/dev/null`），在 `backend.(*ServerBackend).buildCascadeConfigInternal` 返回前截获寄存器并终止进程（不发出模型推理请求）。5 个断点偏移由 `acp-override` 与 `model-gate` 位点及函数内写入/返回指令动态推导，面向 `1.5.19+` 结构布局。

- `--binary <path>`：待测 `agy` 二进制路径，默认 `/usr/bin/agy`。
- `--models <list>`：逗号分隔的模型名列表，默认 `Gemini 4 Argon (High),Gemini 3.8 Flash (High)`。
- `--proxy <url>`：出站代理地址，默认继承 `HTTPS_PROXY`，未设置时回退 `http://127.0.0.1:2080`。
- `--override <value>`：可选，运行期传入 `AGY_CLI_AUTO_COMPACT_OVERRIDE`（默认不设置，用于清除继承值并观察 `settings.json` 效果）。

```bash
python3 ~/agy-context-unlock/tools/gdb_verify.py --binary /usr/bin/agy
```

> `tools/gdb_verify.py` 在 GDB 子进程正常结束并打印 `events` 与 `status` 后即返回退出码 `0`，不会依据 `status` 值自动改为非零退出码；判断是否验证成功时需同时查看输出中的 `events` 与 `status=killed_before_config_return`。

### 2.3 端到端长对话实测验证（`verify_live.py`）

生成确定性随机英文填充文件或多轮 NDJSON 输入驱动 `agy` 跨过 `256K` 上下文，再以只读方式（`mode=ro` 与 `PRAGMA query_only=ON`）读取 `~/.gemini/antigravity-cli/conversations/<uuid>.db` 的 `gen_metadata` 表，仅输出数值统计与检查点字段，不打印对话正文。

| 选项 | 默认值 | 说明 |
|---|---|---|
| `--binary <path>` | `/usr/bin/agy` | 待测 `agy` 二进制路径 |
| `--model <name>` | `Gemini 3.8 Flash (High)` | 测试模型名 |
| `--mode <files\|stream>` | `files` | `files` 让模型读取填充文件；`stream` 发送多轮 NDJSON 用户消息 |
| `--files <N>` | `6` | `files` 模式下生成的 400 KB 填充文件个数 |
| `--turns <N>` | `30` | `stream` 模式下发送的用户轮数 |
| `--turn-bytes <N>` | `60000` | `stream` 模式下每轮填充字节数 |
| `--window <tokens>` | `900000` | 传递给 `agy` 的窗口覆盖值（范围 `1..1000000`） |
| `--no-override` | 否 | 负向对照：清除子进程环境中的 `AGY_CLI_AUTO_COMPACT_OVERRIDE` |
| `--proxy <url>` | 继承 `HTTPS_PROXY` | 模型 API 使用的 HTTPS 代理（未设置时为空） |
| `--timeout <sec>` | `2400` | 运行超时时间（秒） |
| `--workdir <dir>` | 自动临时目录 | 指定父目录并在其下新建 `run-<timestamp>` 子目录（显式指定时不自动删除） |
| `--keep` | 否 | 保留自动创建的临时工作目录 |
| `--allow-failure` | 否 | 即使 `agy` 非零退出仍尝试解析已生成的会话数据库 |

```bash
python3 ~/agy-context-unlock/verify_live.py \
  --binary /usr/bin/agy --model "Gemini 3.8 Flash (High)" \
  --files 6 --window 900000 --proxy http://127.0.0.1:7890
```

### 2.4 TLS 脱敏流量抓包插件（`tools/mitm_capture.py`）

适用于 `mitmproxy` / `mitmdump` 的只读脱敏插件，仅记录 `streamGenerateContent`、`generateContent` 与 `fetchAvailableModels` 的 JSON 键树结构、配置数值字段与模型容量摘要，不写入消息正文、工具输出、文件内容或鉴权头，输出文件权限设为 `0600`。

- 环境变量 `CAPTURE_OUT`：指定 JSONL 输出路径，默认 `/tmp/agy-tls-capture.jsonl`。

```bash
CAPTURE_OUT=/tmp/agy-capture.jsonl mitmdump -s ~/agy-context-unlock/tools/mitm_capture.py -p 8080
```

### 2.5 离线单元测试套件

包含 `tests/test_parser.py` 与 `tests/test_safety.py`。模块加载时通过 `_pick_clean_target()` 按固定顺序检查 `/usr/bin/agy.agy-unlock-backup` 与 `/usr/bin/agy`，选取首个 5 处核心补丁均处于 `clean` 状态的 `1.5.19+` 二进制作为只读 `CLEAN_BIN` 夹具并在两份测试间共享；若本机不存在符合条件的未修补二进制，依赖真实二进制的测试类会自动跳过（跳过不代表已完成真实二进制覆盖），其余纯单元测试正常执行：

```bash
python3 -B -m unittest discover -s ~/agy-context-unlock/tests -v
```

---

## 3. 安全机制与已知运行边界

- **符号边界与唯一结构校验**：全部 5 处核心补丁均通过 Go `pclntab` 解析目标函数范围 `[fn.va, fn.end)`（`_plausible_base` 校验基址时要求可执行映射 `va_to_off(..., executable=True)`），并在函数内要求精确唯一匹配、目标 `call rel32` 校验、位移范围校验及 `settings-window` 上游兜底目标/函数末尾边界保护。
- **内存全量预演、失配零写入**：`patch` 在内存中依次应用全部 5 处补丁；任一位点失败即以退出码 `3` 返回，不写入备份或目标文件。
- **原子落盘与权限保留**：备份更新、修补输出、`restore` 与 `pacman-hook --write` 均复用 `_atomic_write`（同目录临时文件、`flush` + `fsync`、`chmod` 保留权限位、`os.replace` 及异常清理）。
- **明确不防的场景**：不防同 UID 恶意进程或手工篡改文件；不提供指定 syscall 持续故障下的补偿状态机；不做多实例并发原地修补加锁；不维护静态 SHA256 白名单。
- **模型物理窗口钳位**：下游引擎仍按 `min(设定值, MaxTokens - MaxOutputTokens)` 保护输出预留，各模型家族详情（历史样本）见 [《原理与使用指南》](overview-and-guide.md#14-不同模型家族与思考强度的官方-maxoutputtokens-差异)。企业网关的 `/v1beta/models` 若不下发真实 `maxTokens`，调用小窗口模型时请切回匹配档位或通过 `AGY_CLI_AUTO_COMPACT_OVERRIDE` 限流。
- **不适用于桌面端 IDE**：桌面端引擎 `language_server` 请使用 `antigravity-context-unlock`。

---

## 4. 支持范围、输出与退出码契约及故障排查

### 4.1 支持范围与版本归档策略

| 项目 | 说明 |
|---|---|
| 目标平台 | Linux x86-64（ELF64 小端序 Go 1.18+ 二进制） |
| 运行依赖 | 主脚本仅依赖 Python 3 标准库（`tools/gdb_verify.py` 另需 `gdb`，`tools/mitm_capture.py` 另需 `mitmproxy`） |
| 当前 `main` | 面向 `antigravity-cli` `1.5.19+` 的 `store.(*Store).AutoCompactWindow` 单一补丁形态（`settings-window` 自动兼容 `rel8`/`rel32` 上游兜底跳转与 `disp8`/`disp32` Store 指针装载；已实测 `1.5.19`–`1.5.30`）；通过符号与唯一结构匹配定位，不内置 SHA256 构建表或绝对地址表。若未来版本改变符号或结构，脚本会报错退出且不修改文件（不声称尚未发布的构建均已实测） |
| 历史归档标签 | **`v1.5.29`** 为精简治理后的 `1.5.19`–`1.5.29` 归档线（`2.5.0`，单一补丁形态，仅支持 `settings-window` 的 `disp8` 装载）；**`v1.5.28`** 为精简治理前的归档线（覆盖 `1.5.3`–`1.5.28` 多布局，并保留 `KNOWN_BUILDS`、`ANCHORS_BY_BUILD`、`self-test`、`install` 与 `default-clamp`，与当前 `main` 不等同）；**`v1.5.19`**、**`v1.5.18`** 为更早里程碑；**`v1.5.5`** 为 `1.5.1`–`1.5.5` 历史补丁线（不含 `acp-override`） |

### 4.2 输出约定

- **`patch` 与 `verify` 末行结论**（下文 `N` 表示实际逐字节发生变化的 `changed_bytes`，可能小于补丁替换指令的总跨度；`patch` 行中的 `K` 表示本次新应用的补丁数 `1`–`5`，全干净输入下为 `5`；`verify` 部分修补行中的 `K` 表示当前已修补数 `1`–`4`）：

| 命令 / 场景 | 末行格式 |
|---|---|
| `patch` 成功 | `[+] patched <目标> (K applied, N bytes)` |
| `patch` 幂等重复执行 | `[=] unchanged <目标> (5 already present, nothing written)` |
| `patch --dry-run` | `[+] dry run ok <目标> (K would be applied, N bytes); no file written` |
| `patch` 位点失败（写至 `stderr`） | `[-] patch failed <目标>; binary not modified` |
| `verify` 全部已修补 | `[+] verified: 5/5 patched` |
| `verify` 完全未修补 | `[=] not patched: 0/5 present (run patch)` |
| `verify` 部分修补 | `[!] partial: K/5 patched (restore, then re-patch)` |

- **`locate` 输出形态**
  - 纯文本模式：输出二进制元信息头部与 5 行补丁位点表（`patchable` / `already patched` / `NOT FOUND`），不设统一汇总末行。
  - `--json` 模式：禁止输出文本头部与表格，仅向标准输出打印单个 JSON 对象。成功时包含 `binary`、`sha256`、`go`、`symbols`（键为补丁名、值为函数虚拟地址）与 `patches`（`{"status": "clean" | "patched"}`）；任一补丁解析失败时，对应 `symbols[key]` 为 `null`、`patches[key]` 为 `{"status": "error", "error": "..."}`，其余补丁仍照常输出；`Unlocker` 初始化抛出 `BinaryError`（如非 ELF 文件）时输出 `{"binary": "...", "error": "..."}`。

### 4.3 退出码契约

| 退出码 | `agy_context_unlock.py` | `verify_live.py` | `tools/gdb_verify.py` |
|---:|---|---|---|
| `0` | `patch` 成功 / 幂等无变更 / `--dry-run` 通过；`verify` 命中 `5/5`；`locate` 纯文本模式完成（含单项 `NOT FOUND`）；`locate --json` 全部 5 项成功；`restore` 或 `pacman-hook` 成功 | 成功跨过 `256K` 且未发生 `<= 256K` 的早期压缩 | 正常跑完 GDB 并打印 `events` 与 `status`（不以 `status` 判定成败） |
| `1` | `verify` 命中 `0..4/5`（含 `UNKNOWN`）；`locate --json` 存在任一项解析错误；ELF / Go 初始化抛出 `BinaryError` | 未跨过 `256K` 或发生早期压缩 | GDB 子进程异常退出时由 `subprocess.run(..., check=True)` 抛出非零错误 |
| `2` | 命令行 `argparse` 参数错误（含已移除的旧子命令或开关）；目标文件不存在；`patch --out` 指向源二进制且未传 `--in-place`；`restore` 备份不存在 | 参数非法（如 `--window` 超出 `1..1000000`）或目标二进制不存在 | 目标二进制不存在，或无法推导断点偏移 |
| `3` | `patch` 中任一核心补丁位点缺失、歧义或越界（未写入备份或目标文件） | 运行日志或流输出中未找到会话 ID | — |
| `4` | — | `agy` 子进程非零退出且未传 `--allow-failure` | — |

### 4.4 常见故障排查

- **`patch` 报错提示 `unrecognized arguments` 或 `invalid choice`**
  - 原因：命令或既有 Pacman Hook 仍携带当前 `main` 已移除的旧参数（`--yes`、`--allow-system`、`--allow-unknown`、`--patches`、`--with-default-clamp`）或旧子命令（`self-test`、`install`）。
  - 处理：改用 `patch --binary /usr/bin/agy --in-place` 并按第 1.5 节重新生成 Hook；若确需旧能力，请切换到归档标签 `v1.5.28`。
- **`patch` 报错位点未命中（退出码 `3`，如 `store.(*Store).AutoCompactWindow` 找不到符号或指令失配）**
  - 原因：目标为 `1.5.18` 及更早版本，或未来新版 `agy` 调整了目标符号与指令布局。
  - 处理：目标文件未被修改。旧版本请检出对应历史标签（见第 4.1 节）；若为更新的上游版本，请先运行 `python3 agy_context_unlock.py locate --binary /usr/bin/agy` 留存输出并反馈 Issue。
- **`agy acp` / Kettu 中设置了 `AGY_CLI_AUTO_COMPACT_OVERRIDE` 但未生效**
  - 排查要点：
    - 运行 `python3 agy_context_unlock.py verify --binary /usr/bin/agy`，确认 `acp-override` 状态为 `PATCHED`。
    - 确认变量值中的 `K` 为大写（如 `900K` 或整数 `900000`）。
    - 确认 Kettu 使用的是已修补的 `/usr/bin/agy` 而非自动下载的未修补副本，且已重载环境并新开会话；完整配置步骤见 [第 1.3 节](#13-补丁生效后的窗口配置方式交互式与-acp-无头模式)。
- **Pacman 升级后 Hook 未自动修补**
  - 原因：Hook 文件中的 `Exec` 行使用了 `~` 或 `$HOME`（`libalpm` 不展开），或仍包含已移除的旧参数。
  - 处理：按第 1.5 节使用 `pacman-hook --script-path <绝对路径> --write ...` 重新生成，并核对 `Exec` 行仅包含 `patch --binary /usr/bin/agy --in-place`。
