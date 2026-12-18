# 二进制补丁与脚本实现详解（`agy_context_unlock.py`）

> 本文档面向开发者与逆向工程读者，说明当前 `main`（`agy_context_unlock.py --version` 输出 `2.7.0`，面向 `antigravity-cli` `1.6.0+` 的 2 补丁形态）的单文件结构、ELF64 与 Go `pclntab` 动态解析流程、2 处核心补丁的机器码前后对照与相对跳转计算。
> - `1.5.x` 的 5 补丁形态（`ui-selector` / `store-gate` / `settings-window` / `model-gate` / `acp-override`）及更早的静态地址表与演进记录请查阅历史 Git 标签 `v1.5.30`、`v1.5.29`、`v1.5.28`、`v1.5.19`、`v1.5.18` 与 `v1.5.5`。
> - 全部 CLI 选项、单份备份语义、部署方式与退出码见 [《CLI 命令参考、安全机制与支持契约》](cli-and-support-scope.md)。
> - 面向新手的原理导读见 [《原理与使用指南》](overview-and-guide.md)；`1.5.1` 历史取证报告（原样归档）见 [《Google OAuth 原生通道技术报告》](mechanism-native-oauth.md) 与 [《企业网关通道技术报告》](mechanism-enterprise-gateway.md)。

---

## 1. 单文件架构分区

`agy_context_unlock.py` 保持单文件、零第三方依赖（仅使用 Python 3 标准库），便于直接复制部署供 Pacman Hook 调用。文件内部按以下职责顺序分区：

- **ELF64 读取层（`Section`、`Segment`、`ELFFile`）**：校验 ELF64 小端序与 x86-64（`e_machine == 0x3E`），提供 `va_to_off(va, executable=False)`（按 section 优先、segment 次之映射；仅 `GoSymbols._plausible_base` 传入 `executable=True` 以过滤 `SHF_EXECINSTR` / `PF_X`，`Unlocker.func_bytes` 使用默认 `executable=False`）、反向 `off_to_va(off)`，以及扫描 `SHT_RELA` 提取 `R_X86_64_RELATIVE`（type `8`）重定位表。
- **Go 符号解析层（`GoFunc`、`GoSymbols`）**：定位 Go 1.18+ `pclntab` 主函数表并构建函数名到 `[va, end)` 的索引。
- **补丁规格（`Patch`、`PatchResult`）**：`Patch` 为冻结数据类，仅包含 `key`、`symbol`、`description` 与单一显式定位函数引用 `inspect`，不保存示意占位字节。
- **核心修补器与注册表（`Unlocker`、`PATCHES`）**：`Unlocker` 初始化时先拒绝旧 `1.5.x` 布局（仍含 `store.(*Store).ContextWindowChoice`），再提供 2 个同签名的定位器方法（`_inspect_model_gate`、`_inspect_acp_override`），统一返回 `(state, file_offset, va, resolved_new_bytes)`（`state` 为 `"clean"` 或 `"patched"`）；`inspect_patch(p)` 每次直接读取当前内存 `self.data` 的目标函数切片并调用 `p.inspect`（不做定位缓存）；`apply(p)` 仅修改内存 `bytearray` 并返回状态为 `"applied"` 或 `"already"` 的 `PatchResult`。`PATCHES` 在 `Unlocker` 定义后一次性声明并直接绑定这 2 个方法引用。
- **CLI 命令与持久化原语**：`cmd_locate`、`cmd_patch`、`_ensure_backup`（单份备份）、`_atomic_write`（同目录临时文件 + `flush` + `fsync` + `chmod` + `os.replace`）、`cmd_verify`、`cmd_restore`、`PACMAN_HOOK_TEMPLATE`、`cmd_pacman_hook`、`build_parser` 与 `main`。

---

## 2. ELF64 与 Go `pclntab` 动态符号解析

```mermaid
flowchart TD
    Read["读取 ELF64 x86-64 小端序二进制"] --> Reloc["解析节/段表与 R_X86_64_RELATIVE 重定位"]
    Reloc --> FindTab["GoSymbols._find_pclntab 搜索 0xFFFFFFF1 0x00 0x00"]
    FindTab --> Filter["校验 minLC(1/2/4)、ptrSize(8)、nfunc、首函数名 ASCII 与表界"]
    Filter --> Mod["_moduledata_texts 检查是否存在 slot+0xa0 == slot+0xb0 != 0"]
    Mod --> Base["GoSymbols._find_text_base 依次尝试 moduledata、header textStart、.text+0x80、.text"]
    Base --> Plaus["_plausible_base 以 va_to_off(..., executable=True) 抽检函数入口字节"]
    Plaus --> Build["_build 按 (entryoff, funcoff, name) 排序并推导 [va, end)"]
```

- `GoSymbols.find(suffix)` 先查精确键，再匹配 `.suffix` 或 `/suffix` 后缀；若命中多个不同 `(entryoff, va)` 直接抛出歧义错误 `BinaryError`。
- 本脚本不内置 `sha256` 已知构建表或绝对虚拟地址锚表；跨版本定位依赖以下 Go 符号：
  - `store.AutoCompactOverrideSpec`
  - `backend.ContextWindow.MaxTokenLimit`
  - `backend.(*ServerBackend).buildCascadeConfigInternal`
  - `proto.Equal`（以及调用目标 `backend.(*ServerBackend).ContextWindow`）
  - 旧布局探测：`store.(*Store).ContextWindowChoice`（存在即判定为 `1.5.x` 并拒绝）

---

## 3. `1.6.0+` 原生阈值覆盖链路概要

`antigravity-cli` `1.6.0` 起，上下文阈值覆盖由上游原生环境变量承担，`settings.json` 的 `contextWindow`、`/model` Context 档位与 `AutoCompactWindow` 白名单门禁均已移除（流程图与使用口径见 [《原理与使用指南》第 1.3 节](overview-and-guide.md)）：

- `store.AutoCompactOverrideSpec()` 读取并 `TrimSpace` 环境变量 `AGY_CLI_AUTO_COMPACT_OVERRIDE`。
- `store.AutoCompactOverride(effectiveModelTokens)` 将整数、`K`/`M` 简写或百分比解析为 token 数（如 `900K` → `900000`）。
- `store.(*Store).AutoCompactWindow()` 在环境变量非空时返回 `(window, source)`；未设置时回退到服务端默认阈值（`1.6.0` 实测 `512K`）。
- 交互式路径经 `store.(*Manager).syncContextWindow` → `ServerBackend.SetContextWindow` 进入 `buildCascadeConfigInternal`；ACP 路径在 `server.(*Server).prepareTurnRequest` 中通过 `autoCompactOverrideLimit` 按回合应用。
- 本工具的 2 处补丁分别处理 `buildCascadeConfigInternal` 中的两个边界：`model-gate` 取消 `SelectedModelOverride` 的 `proto.Equal` 门禁（企业网关 / 自定义模型需要），`acp-override` 在 `ServerBackend.ContextWindow()` 为空时兜底读取环境变量（无头 ACP）。

---

## 4. 两处核心补丁逐项详解（`1.6.0+`）

> 下文指令偏移（如 `+0x0`、`+0x5`）均为相对补丁位点的示意偏移，并非特定版本的绝对虚拟地址。`patch` 输出的修改字节数（`changed_bytes`）按替换前后实际不等的字节逐个统计，可能小于补丁跨度。

### 补丁 1：`model-gate`（4 字节，实际改 1 字节，符号锚定）

- **目标符号**：`backend.(*ServerBackend).buildCascadeConfigInternal`
- **定位器**：`Unlocker._inspect_model_gate`
- **作用**：OAuth 原生模型在 `proto.Equal` 返回真时本就会写入 `CheckpointConfig.MaxTokenLimit`；企业网关 / 自定义模型的 `SelectedModelOverride` 非空时 `proto.Equal` 返回假，上游会跳过写入。本补丁把条件跳转改为无条件跳转。
- **锚定与校验**：通过 `_find_unique_call` 定位函数内唯一的 `call proto.Equal`，要求其后紧跟 `test %al, %al`（`84 c0`）与 `jne`（`75`）或 `jmp`（`eb`），并由 `_validate_exit_stub` 校验紧随其后的退出桩为 `mov disp8|disp32(%rsp), %rcx`、零或多个 `nop` 填充、`jmp rel8|rel32`，且跳转位移与退出桩长度严格相等。
- **指令对比**：
  ```text
  修改前:
    +0x0: 84 c0                test %al, %al
    +0x2: 75 <stub_len>        jne  <write_max_token>
    +0x4: ...                  # exit stub: mov disp(%rsp), %rcx; [nop...]; jmp ret

  修改后:
    +0x0: 84 c0                test %al, %al
    +0x2: eb <stub_len>        jmp  <write_max_token>
  ```

### 补丁 2：`acp-override`（19 字节核心 + 尾部 `nop` 填充，符号锚定）

- **目标符号**：`backend.(*ServerBackend).buildCascadeConfigInternal`
- **定位器**：`Unlocker._inspect_acp_override`（复用 `_build_acp_core`）
- **锚定与顺序独立性**：
  - 通过 `_find_unique_call` 定位函数内唯一的 `call backend.(*ServerBackend).ContextWindow`，随后只读调用 `_inspect_model_gate` 借用 `mg_va + 4` 处的退出桩虚拟地址。由于 `_inspect_model_gate` 同时接受 `clean` 与 `patched` 两种状态，`acp-override` 与 `model-gate` 的应用顺序相互独立，无须先应用 `model-gate`。
  - 校验原槽位依次为 `call backend.ContextWindow.MaxTokenLimit`、`test %eax, %eax; jne <stub_len>`（`85 c0 75`）、合法退出桩，且总槽位长度 `slot_len = 9 + skip_len >= 19`、槽位后紧跟 `mov %eax, disp(%rsp)`（`89 44 24`）。
  - 核心序列为 19 字节（两个 `call rel32` 与一个跳向退出桩的 `je rel8` 均做位移范围检查），槽位大于 19 字节时在末尾补 `nop`（`0x90`）。
- **指令对比**：
  ```text
  修改前（slot_len >= 19B）:
    +0x0: e8 <rel32>           call backend.ContextWindow.MaxTokenLimit
    +0x5: 85 c0                test %eax, %eax
    +0x7: 75 <stub_len>        jne  <after_slot>
    +0x9: ...                  # exit stub: mov disp(%rsp), %rcx; [nop...]; jmp ret

  修改后（19B 核心 + 尾部 nop）:
    +0x0: 48 85 db             test %rbx, %rbx
    +0x3: 75 05                jne  +0xa
    +0x5: e8 <rel32>           call store.AutoCompactOverrideSpec
    +0xa: e8 <rel32>           call backend.ContextWindow.MaxTokenLimit
    +0xf: 85 c0                test %eax, %eax
    +0x11: 74 <rel8>           je   <model_gate_exit_stub>
    +0x13: [90 ...]            nop padding
  ```
- **Go 运行时元数据说明**：此前针对早期 `1.5.7` / `1.5.14` 样本的静态分析曾记录该槽位处于单一常量 `pcsp`、`UnsafePoint = -1` 与单一 `StackMapIndex` 区间内；该结论属于历史样本证据，当前 `agy_context_unlock.py` 不会在每次修补时动态解析或校验 `pcsp` / `StackMapIndex`。
- **与 `tools/gdb_verify.py` 的偏移约定**：`tools/gdb_verify.py` 从 `PATCHES` 按 `key` 取出 `model-gate` 与 `acp-override` 并调用 `inspect_patch`，其中 `GDB_VERIFY_OFF_LIMIT` 使用 `acp_va + (15 if acp_state == "patched" else 5)`（对应上述 `+0xf` 与 `+0x5` 处的 `MaxTokenLimit` 返回点）。若未来调整 `acp-override` 的发射指令布局，需同步更新 `tools/gdb_verify.py` 中的该偏移。

---

## 5. 命令行用法与验证入口

全部 5 个子命令参数、单份备份与原子恢复语义、Pacman Hook 部署方式、GDB / 在线 / `mitmproxy` 验证工具及退出码契约均集中维护于 [《CLI 命令参考、安全机制与支持契约》](cli-and-support-scope.md)，历史版本的实测数据与 GDB 寄存器记录留存于对应归档标签（`v1.5.5`、`v1.5.18`、`v1.5.19`、`v1.5.28`、`v1.5.29`、`v1.5.30`）。
