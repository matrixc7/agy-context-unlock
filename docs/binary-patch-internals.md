# 二进制补丁与脚本实现详解（`agy_context_unlock.py`）

> 本文档面向开发者与逆向工程读者，说明当前 `main`（`agy_context_unlock.py --version` 输出 `2.6.0`，面向 `antigravity-cli` `1.5.19+` 单一补丁形态）的单文件结构、ELF64 与 Go `pclntab` 动态解析流程、5 处核心补丁的机器码前后对照与相对跳转计算。
> - `1.5.18` 及更早版本的旧布局、静态地址表与演进记录请查阅历史 Git 标签 `v1.5.5`、`v1.5.18`、`v1.5.19` 与 `v1.5.28`。
> - 全部 CLI 选项、单份备份语义、部署方式与退出码见 [《CLI 命令参考、安全机制与支持契约》](cli-and-support-scope.md)。
> - 面向新手的原理导读见 [《原理与使用指南》](overview-and-guide.md)；`1.5.1` 历史取证报告（原样归档）见 [《Google OAuth 原生通道技术报告》](mechanism-native-oauth.md) 与 [《企业网关通道技术报告》](mechanism-enterprise-gateway.md)。

---

## 1. 单文件架构分区

`agy_context_unlock.py` 保持单文件、零第三方依赖（仅使用 Python 3 标准库），便于直接复制部署供 Pacman Hook 调用。文件内部按以下职责顺序分区：

- **ELF64 读取层（`Section`、`Segment`、`ELFFile`）**：校验 ELF64 小端序与 x86-64（`e_machine == 0x3E`），提供 `va_to_off(va, executable=False)`（按 section 优先、segment 次之映射；仅 `GoSymbols._plausible_base` 传入 `executable=True` 以过滤 `SHF_EXECINSTR` / `PF_X`，`Unlocker.func_bytes` 使用默认 `executable=False`）、反向 `off_to_va(off)`，以及扫描 `SHT_RELA` 提取 `R_X86_64_RELATIVE`（type `8`）重定位表。
- **Go 符号解析层（`GoFunc`、`GoSymbols`）**：定位 Go 1.18+ `pclntab` 主函数表并构建函数名到 `[va, end)` 的索引。
- **补丁规格与匹配辅助（`Patch`、`PatchResult`、`wildcard_pattern`、`match_pattern`、`SETTINGS_WINDOW_PATTERNS`）**：`Patch` 为冻结数据类，仅包含 `key`、`symbol`、`description` 与单一显式定位函数引用 `inspect`，不保存示意占位字节。
- **核心修补器与注册表（`Unlocker`、`PATCHES`）**：`Unlocker` 提供 5 个同签名的定位器方法（`_inspect_ui_selector`、`_inspect_store_gate`、`_inspect_settings_window`、`_inspect_model_gate`、`_inspect_acp_override`），统一返回 `(state, file_offset, va, resolved_new_bytes)`（`state` 为 `"clean"` 或 `"patched"`）；`inspect_patch(p)` 每次直接读取当前内存 `self.data` 的目标函数切片并调用 `p.inspect`（不做定位缓存）；`apply(p)` 仅修改内存 `bytearray` 并返回状态为 `"applied"` 或 `"already"` 的 `PatchResult`。`PATCHES` 在 `Unlocker` 定义后一次性声明并直接绑定这 5 个方法引用。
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
- 本脚本不内置 `sha256` 已知构建表或绝对虚拟地址锚表；跨版本定位完全依赖以下 7 个 Go 符号：
  - `model.SelectorModel.offersContextWindow`
  - `store.(*Store).AutoCompactWindow`
  - `store.(*Store).ContextWindowChoice`
  - `store.AutoCompactOverrideSpec`
  - `backend.ContextWindow.MaxTokenLimit`
  - `backend.(*ServerBackend).buildCascadeConfigInternal`
  - `proto.Equal`（以及调用目标 `backend.(*ServerBackend).ContextWindow`）

---

## 3. 交互式 `/model` 持久化符号链概要

`/model` 的写入侧持久化已由上游实现，补丁仅恢复读取侧与门禁放行（面向新手的流程图与使用口径见 [《原理与使用指南》第 1.3 节](overview-and-guide.md#13-交互式-model-菜单与-settingsjson-的上下文配置是如何持久化的为什么原版不生效)）：

- 快捷键提示渲染 `model.SelectorModel.gaugeHints` 与当前值回显 `model.SelectorModel.windowFor` 均先询问 `model.SelectorModel.offersContextWindow`。
- 确认选择时经 `SelectorModel.selectRow` → `SelectorModel.windowToSave` → `store.(*Manager).SetContextWindow` → `store.(*Manager).WriteCliSettings` 写入 `~/.gemini/antigravity-cli/settings.json`，并经 `store.(*Manager).syncContextWindow` 调用 `store.(*Store).AutoCompactWindow`。
- 在公开发布构建中，`AutoCompactWindow` 的白名单仅放行单个模型，且环境变量为空后的回退分支检查 `featureProvider`（始终为 `nil`），绕过了同包辅助函数 `store.(*Store).ContextWindowChoice`（负责读取并经 `backend.ParsePresetContextWindow` 校验 `"256K"` / `"512K"` / `"900K"`）。

---

## 4. 五处核心补丁逐项详解（`1.5.19+`）

> 下文指令偏移（如 `+0x0`、`+0x5`）均为相对补丁位点的示意偏移，并非特定版本的绝对虚拟地址。`patch` 输出的修改字节数（`changed_bytes`）按替换前后实际不等的字节逐个统计，可能小于补丁跨度。

### 补丁 1：`ui-selector`（6 字节，固定字节匹配）

- **目标符号**：`model.SelectorModel.offersContextWindow`
- **定位器**：`Unlocker._inspect_ui_selector`（复用 `_inspect_fixed`，要求函数内 `old` 恰好命中 1 次）
- **指令对比**：
  ```text
  修改前 (49 89 e4 49 81 ec):
    +0x0: 49 89 e4             mov  %rsp, %r12
    +0x3: 49 81 ec ...         sub  $<framesize>, %r12   # 仅覆盖前 3 字节

  修改后 (b8 01 00 00 00 c3):
    +0x0: b8 01 00 00 00       mov  $0x1, %eax
    +0x5: c3                   ret
  ```

### 补丁 2：`store-gate`（匹配 11 字节，固定字节匹配）

- **目标符号**：`store.(*Store).AutoCompactWindow`
- **定位器**：`Unlocker._inspect_store_gate`（复用 `_inspect_fixed`）
- **作用**：将白名单未命中时的 `mov $-1, %rax` 改为 `xor %rax, %rax` 加 4 个 `nop`，使后续 `test %rax, %rax; jl` 不再跳转至空返回路径。
- **指令对比**：
  ```text
  修改前 (48 c7 c0 ff ff ff ff 48 85 c0 7c):
    +0x0: 48 c7 c0 ff ff ff ff mov  $-1, %rax
    +0x7: 48 85 c0             test %rax, %rax
    +0xa: 7c <rel8>            jl   <empty_return>

  修改后 (48 31 c0 90 90 90 90 48 85 c0 7c):
    +0x0: 48 31 c0             xor  %rax, %rax
    +0x3: 90 90 90 90          nop; nop; nop; nop
    +0x7: 48 85 c0             test %rax, %rax
    +0xa: 7c <rel8>            jl   <empty_return>
  ```

### 补丁 3：`settings-window`（21–28 字节，通配 + 动态跳转）

- **目标符号**：`store.(*Store).AutoCompactWindow`（返回 `(window string, source string)` 共 4 个字：`%rax/%rbx` 与 `%rcx/%rdi`）
- **定位器**：`Unlocker._inspect_settings_window`
- **匹配与生成规则**：
  - 使用通配表 `SETTINGS_WINDOW_PATTERNS`，按版本匹配两种 Store 指针装载形态（其余指令相同），要求函数内合计恰好匹配 1 处（零命中或多命中均抛出 `BinaryError`）：

    | 形态 | 模式（`??` 为通配） | `mov` 长度 | 适用版本 |
    |---|---|---:|---|
    | `disp8` | `48 8b 54 24 ?? 48 8b 72 ??` | 5 | `1.5.19`–`1.5.29` |
    | `disp32` | `48 8b 94 24 ?? ?? ?? ?? 48 8b 72 ??` | 8 | `1.5.30+` |

  - 复制匹配到的整条 `mov disp(%rsp), %rdx`，清除 `ModRM.reg`（`mov[2] &= 0xC7`）改为加载到 `%rax`，并核对 `mov[3] == 0x24`（`(%rsp)` SIB 寻址）。`disp8` 与 `disp32` 分别产出 `mov 0x78(%rsp),%rax` 与 `mov 0x80(%rsp),%rax`。
  - 计算 `call store.(*Store).ContextWindowChoice` 的 32 位有符号相对位移并校验范围：`rel = choice_va - (site_va + mov_len + 5)`。
  - 通过 `_parse_test_then_jcc` 解析紧随匹配模式之后的 `test %r64, %r64; je <target_idx>`，同时兼容 `rel8`（`74 cb`，2 字节）与 `rel32`（`0f 84 cd`，6 字节，应对 `1.5.28+` 函数增长后的长跳转）。
  - 调用 `_encode_jcc_near(target_idx - (i + je_off))` 以函数切片内相对偏移换算并选择最短可达 `je` 编码（`target_idx` 与 `i` 均为函数 `blob` 偏移，`je_off = mov_len + 5 + 3`）。
  - 末尾写入 `31 c9 31 ff c9 c3`（清零第二字符串返回寄存器 `%ecx`/`%edi` 后 `leave; ret`），并校验注入序列既不覆盖原上游跳转目标（`i < target_idx < i + len(new_bytes)`），也不越过函数末尾（`i + len(new_bytes) > len(blob)`）。
- **指令对比**（`disp8` / `0x78` 示意；`1.5.30+` 的 `disp32` 形态首条为 `48 8b 94 24 80 00 00 00`，其余相同）：
  ```text
  修改前:
    +0x0: 48 8b 54 24 78       mov  0x78(%rsp), %rdx        # Store 指针
    +0x5: 48 8b 72 58          mov  0x58(%rdx), %rsi        # featureProvider
    +0x9: 48 85 f6             test %rsi, %rsi
    +0xc: 74 <r8> / 0f 84 <r32> je  <upstream_fallback>     # 上游默认兜底（含 512K）

  修改后（disp8：21B 或 25B；disp32：24B 或 28B）:
    +0x0: 48 8b 44 24 78       mov  0x78(%rsp), %rax        # disp32 时为 48 8b 84 24 80 00 00 00
    +0x5: e8 <rel32>           call store.(*Store).ContextWindowChoice
    +0xa: 48 85 db             test %rbx, %rbx              # settings.json 是否含预设
    +0xd: 74 <r8> / 0f 84 <r32> je  <upstream_fallback>     # 无预设则跳回原上游目标
    ... : 31 c9                xor  %ecx, %ecx              # 清零 source.ptr
    ... : 31 ff                xor  %edi, %edi              # 清零 source.len
    ... : c9 c3                leave; ret
  ```
- **已修补态识别**：`_find_settings_window_patched` 扫描 `48 8b 44 24`（`disp8`）或 `48 8b 84 24`（`disp32`）开头的 `mov disp(%rsp),%rax; e8 <rel32 -> ContextWindowChoice>`，后接 `test %r64, %r64; je (rel8|rel32)` 与 `31 c9 31 ff c9 c3`；多命中时同样抛出 `BinaryError`。

### 补丁 4：`model-gate`（4 字节，实际改 1 字节，符号锚定）

- **目标符号**：`backend.(*ServerBackend).buildCascadeConfigInternal`
- **定位器**：`Unlocker._inspect_model_gate`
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

### 补丁 5：`acp-override`（19 字节核心 + 尾部 `nop` 填充，符号锚定）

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

全部 5 个子命令参数、单份备份与原子恢复语义、Pacman Hook 部署方式、GDB / 在线 / `mitmproxy` 验证工具及退出码契约均集中维护于 [《CLI 命令参考、安全机制与支持契约》](cli-and-support-scope.md)，历史版本的实测数据与 GDB 寄存器记录留存于对应归档标签（`v1.5.5`、`v1.5.18`、`v1.5.19`、`v1.5.28`、`v1.5.29`）。
