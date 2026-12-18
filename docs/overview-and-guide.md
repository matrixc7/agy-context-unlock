# 原理与使用指南：`antigravity-cli`（`agy`）的上下文压缩机制与解锁方案

> **版本与归档说明**：本项目已归档；本文档对应归档定格态 `main`（`agy_context_unlock.py --version` 输出 `2.7.0`，面向 `antigravity-cli` `1.6.0+`）。自 `1.6.0` 起，上游已原生支持在交互式与无头 ACP 模式下通过 `AGY_CLI_AUTO_COMPACT_OVERRIDE` 覆盖自动压缩阈值，日常使用不再需要任何二进制补丁。`1.5.x` 的 5 补丁形态、`settings.json contextWindow` 与 `/model` Context 档位已归档于 Git 标签 `v1.5.30`。第 1.2、1.4 与第 2 节中的逐轮 Token 数值、模型目录容量与双通道对照数据均来自 `1.5.1` 历史实测样本（未随每次上游版本重新跑网复测，不声称未来版本的服务端默认策略保持不变）；`1.6.0` 的默认阈值（`512K`）、目录容量（`1M`）与原生覆盖链路为 `2026-12-18` 本机 TUI 实测与干净二进制反汇编核实结果。
> - 全部 5 个子命令选项、Kettu 完整配置、部署与退出码见 [《CLI 命令参考、安全机制与支持契约》](cli-and-support-scope.md)。
> - ELF64 / Go `pclntab` 解析与 2 处核心补丁汇编细节见 [《二进制补丁与脚本实现详解》](binary-patch-internals.md)。
> - `1.5.1` 历史取证报告（原样归档）见 [《Google OAuth 原生通道技术报告》](mechanism-native-oauth.md) 与 [《企业网关通道技术报告》](mechanism-enterprise-gateway.md)。

---

## 1. 核心机制问答

### 1.1 长对话中的历史消息压缩，是由 Google 服务端执行的还是由 `agy` 客户端执行的？

自动压缩**由本地 `agy` 客户端主动发起**（`checkpoint.shouldCheckpoint` / `checkpoint.MaybeCreateCheckpoint`），主生成请求体不包含 `checkpoint_config` 或 `max_token_limit` 字段。当对话累积达到本地自动压缩阈值时，客户端会依次执行三步：

1. **发起独立摘要请求**：向模型 API 发送一个独立的 `streamGenerateContent` 请求，将此前对话历史浓缩为延续摘要。
2. **写入本地 Checkpoint 记录**：在 `~/.gemini/antigravity-cli/conversations/<uuid>.db` 的 `steps` 表中记录一条 `type=23` 的 Checkpoint 步骤。
3. **替换历史并发送新请求**：在本地将旧消息替换为摘要，再发出本轮真正的主请求（请求体积大幅缩小）。

阈值来源随上游版本变化：

- `1.5.1` 历史样本：服务端实验策略值与本地兜底为 `256,000` tokens。
- `1.6.0` 实测：Google OAuth 模型默认阈值为 **`512K`（server default）**；模型目录中 `maxTokens = 1,048,576`（物理 1M），默认策略把自动压缩阈值定在 512K。`/context` 会显示 `Auto-compact at 512.0k tokens (server default)` 并提示用 `AGY_CLI_AUTO_COMPACT_OVERRIDE` 覆盖。

### 1.2 为什么本地数据库估算到 `357,142`（甚至 `368,959`）才触发 `256,000` 预算压缩？

因为“本地诊断估算值”与“服务端报告的实际输入 Token 数”使用两套不同口径。以 `1.5.1` 历史样本（Argon）为例：

| 计量口径 | 数据来源 | `1.5.1` 样本转折点前末轮 | 真实含义 |
|---|---|---:|---|
| **① 模型宣告值与策略值** | 启动时 `fetchAvailableModels` 响应 | `maxTokens = 1,048,576`<br>`max_token_limit = 256,000` | 服务端宣告的最大输入容量与建议归档阈值 |
| **② 客户端本地诊断估算**<br>（`estimated_tokens_used`） | 本地 `TrajectoryChatConverter` 写入 SQLite `gen_metadata` | **`357,142`** | 客户端本地诊断估算值，并非服务端 SSE 返回；在英文填充词样本中比服务端口径高约 40% |
| **③ 服务端 SSE 报告用量**<br>（`usageMetadata.promptTokenCount`） | 流式响应末尾返回 | **`248,479`** | 服务端对该次请求实际计算的输入 Token 数 |

在同一样本的下一轮，独立摘要请求的 `promptTokenCount` 为 `256,515`（恰好跨过 `256,000`），写入 `type=23` 本地 Checkpoint 后，替换历史的主请求降至 `10,750`（本地估算 `14,947`，`truncation_reason = 2`）。详细逐轮数据见历史取证报告 [《Google OAuth 原生通道技术报告》](mechanism-native-oauth.md)。

### 1.3 `1.6.0+` 的阈值覆盖链路是怎样的？为什么现在不再需要 `settings.json` 补丁？

`1.6.0` 将覆盖入口收敛为上游原生环境变量 `AGY_CLI_AUTO_COMPACT_OVERRIDE`，并移除了 `1.5.x` 的 `settings.json` `contextWindow` 字段、`/model` Context 档位与单模型白名单门禁：

```mermaid
flowchart TD
    Env["环境变量 AGY_CLI_AUTO_COMPACT_OVERRIDE（整数 / K / M / %）"] --> Spec["store.AutoCompactOverrideSpec()（TrimSpace）"]
    Spec --> Override["store.AutoCompactOverride(maxTokens)"]
    Override -->|"未设置 / 非法 / 超过 maxTokens"| Default["回退服务端默认阈值（1.6.0 实测 512K server default）"]
    Override -->|"交互式：store.(*Store).AutoCompactWindow()"| Sync["syncContextWindow -> ServerBackend.SetContextWindow"]
    Sync --> Build["backend.(*ServerBackend).buildCascadeConfigInternal"]
    Build --> Gate["proto.Equal(ConversationModel, SelectedModelOverride)：交互式指针恒等直接放行"]
    Gate --> Write["写入 CascadeConfig.CheckpointConfig.MaxTokenLimit（+0xc）"]
    Override -->|"无头 ACP：acpLanguageServer.SendUserCascadeMessage"| Prep["prepareTurnRequest -> autoCompactOverrideLimit"]
    Prep --> Overlay["mergeTurnOverlay 直接合并 MaxTokenLimit（不经 proto.Equal）"]
    Write --> Merge["augmentConversationalConfigWithExperiment：用户配置覆写服务端 512K 默认"]
    Overlay --> Merge
    Merge --> Clamp["ClampCheckpointConfigForModelInfo：min(设定值, MaxTokens - MaxOutputTokens)"]
```

- **交互式 CLI（`agy` / `agy -p`）**：设置环境变量即可；`/context` 与 `/model` 会直接显示覆盖值（`overridden by AGY_CLI_AUTO_COMPACT_OVERRIDE=900K`）。经反汇编核实，交互式路径从不写入 `conversationModels` 映射，`ConversationModel(convID)` 恒回退返回 `sb.selectedModelOverride`，因此 `proto.Equal` 两侧为同一指针（包括二者同为 `nil` 时也经 `ifaceeq` 返回 `true`），无论 Google OAuth 原生模型还是企业网关 / 自定义模型，**均无需任何二进制补丁**即可写入 `CheckpointConfig.MaxTokenLimit`。
- **无头 ACP（`agy acp`，如 Kettu）**：`1.6.0` 在 `server.bootBackend` 中为 `acpLanguageServer.SendUserCascadeMessage` 挂载了 `prepareTurnRequest` 钩子，每回合调用 `autoCompactOverrideLimit` 按当前会话模型的 `MaxTokens` 解析该环境变量，并直接经 `mergeTurnOverlay` 合并进 `req.CascadeConfig.CheckpointConfig.MaxTokenLimit`（不经过 `proto.Equal`）。因此正常模型目录下**同样无需二进制补丁**；仓库保留的 `acp-override` 补丁仅在模型目录不可用（`currentModel` 失败）时作为极窄边缘兜底，且仅支持整数与大写 `K`。
- **下游优先级与超限行为**：
  - 在 `config.augmentConversationalConfigWithExperiment` 中，用户覆盖的 `CheckpointConfig.MaxTokenLimit` 会在末尾通过 `MergeCascadeConfigsWithOverwrites` 覆写在服务端默认/实验策略（`512K`）之上，随后仅受 `ClampCheckpointConfigForModelInfo` 的物理输出预留钳位。
  - 在 `store.AutoCompactOverride` 中，若当前模型声明了 `maxTokens > 0` 且设定值大于 `maxTokens`（例如给 `512K` 模型传入 `900K`），上游会直接忽略覆盖并退回服务端默认阈值（而非向下钳位）；若日常会切换不同窗口大小的模型，改用百分比（如 `85%`）可避免被忽略。
- **`settings.json` 的 `contextWindow`**：`1.6.0` 已从 `types.Settings` 中移除该字段，启动解析时按未知字段丢弃；`/model` 菜单也不再提供 Context 档位。需要旧行为请使用归档标签 [`v1.5.30`](https://github.com/MatrixC7/agy-context-unlock/tree/v1.5.30)。

### 1.4 不同模型家族与思考强度的官方 `maxOutputTokens` 差异

在 `agy` 配置组装链路中，用户设定的窗口上限（如 `"900K"` → `900,000`）下游仍会经过钳位：

$$\text{最终生效预算} = \min\big(\text{用户设定值},\ \text{MaxTokens} - \text{MaxOutputTokens}\big)$$

以下为 `1.5.1` 历史样本期间观测到的原生目录参数（同一模型家族内 Low / Medium / High 思考强度的 `maxOutputTokens` 相同；`1.6.0` 实测目录 `maxTokens` 仍为 `1,048,576`，具体输出预留以实际运行为准）：

| 原生通道模型家族（`1.5.1` 历史样本） | 总窗口 `maxTokens` | 最大输出 `maxOutputTokens` | 物理输入上界 | 样本未设档位默认预算 | 设为 `"900K"` 时生效预算 |
|---|---:|---:|---:|---:|---:|
| **Gemini 4 Argon / Gemini 3.8 Flash** | `1,048,576` | `65,536` | `983,040` | `256,000` | `900,000` |
| **Claude Opus 5.5 / Claude Sonnet 5.5** | `1,000,000` | `128,000` | `872,000` | `840,000` | `872,000` |
| **Gemini 4 Carbon** | `1,048,576` | `262,144` | `786,432` | `256,000` | `786,432` |

### 1.5 无头 ACP 模式（如 Kettu）如何生效？

外部宿主以 `agy acp` 无头模式拉起进程时，交互式 Shell 的 `~/.zshrc` / `~/.bashrc` 不会自动继承，`settings.json` 也不参与 ACP 阈值解析。因此：

- 必须在 **ACP 宿主 / Kettu 的用户环境** 中导出 `AGY_CLI_AUTO_COMPACT_OVERRIDE=900K`（或百分比如 `85%`，亦可写入 `~/.config/environment.d/*.conf` 后重载环境）。
- `1.6.0` 在 `acpLanguageServer.SendUserCascadeMessage` → `prepareTurnRequest` → `autoCompactOverrideLimit` 中按回合原生解析该变量并直接合并进 `req.CascadeConfig.CheckpointConfig.MaxTokenLimit`（不经 `proto.Equal`），正常模型目录下无需任何二进制补丁。
- 仓库保留的 `acp-override` 补丁仅在模型目录未就绪（`currentModel` 返回 `false`）导致原生路径跳过覆盖时，在 `buildCascadeConfigInternal` 中作为边缘兜底读取 `AutoCompactOverrideSpec()`（且仅支持整数与大写 `K`）。
- 环境变量未设置、格式无效或超过当前模型目录 `MaxTokens` 时，保持上游默认行为（`512K` server default）。
- Kettu 的完整环境变量配置与重载步骤见 [《CLI 命令参考、安全机制与支持契约》第 1.3 节](cli-and-support-scope.md#13-窗口配置方式交互式与-acp-无头模式)。

---

## 2. 两条通道对比（`1.5.1` 历史样本）

下表汇总 `1.5.1` 历史实验期间 Google OAuth 原生通道与 `/v1beta` 企业网关通道的核心差异；原始抓包与逐模型数据见 [《Google OAuth 原生通道技术报告》](mechanism-native-oauth.md) 与 [《企业网关通道技术报告》](mechanism-enterprise-gateway.md)。

| 对比维度 | Google OAuth 原生通道 | 企业网关 / 自定义模型通道 |
|---|---|---|
| **通信端点** | `daily-cloudcode-pa.googleapis.com/v1internal:*` | 网关 `/v1beta/models/*:streamGenerateContent` |
| **模型清单返回内容** | 下发 `maxTokens` 及 `max_token_limit` 等实验策略 | 仅返回名称与描述，不下发 `maxTokens` 与 Checkpoint 策略 |
| **默认 `256,000` 来源（`1.5.1` 样本）** | 服务端实验策略值与本地兜底 | 客户端按自定义模型推导并经本地 `min(x, 256000)` 钳位 |
| **主请求是否含上限字段** | 否 | 否（仅含 `contents`、`tools`、`generationConfig`、`systemInstruction`） |
| **未修补压缩点（DB 估算）** | Argon / Flash：约 `356K`–`369K`（SSE 约 `248K`） | Argon / Flash：`355,610` / `355,586`；DeepSeek V4.1 Flash：`315,097` |
| **当前（`1.6.0+`）配置方式** | 原生 `AGY_CLI_AUTO_COMPACT_OVERRIDE`（无需补丁） | 原生 `AGY_CLI_AUTO_COMPACT_OVERRIDE`（交互式与 ACP 正常目录下均无需补丁；若网关不下发 `maxTokens` 请按模型真实窗口手动限值） |

- 企业网关下 Gemini（约 `355K`）与 DeepSeek（约 `315K`）的本地 DB 估算值差异源于分词密度与估算比例不同，样本中两者的 `maxctx` 均为 `256,000`。
- 在 `1.5.1` 样本解锁 `"900K"` 后，原生 Argon / Flash 分别连续运行至本地 DB 估算 `840,522` 与 `869,213` tokens 且未触发自动压缩；网关自定义模型在 `gen_metadata` 中记录 `max_context_tokens = 900,000`。

---

## 3. 常见认知误区与证据边界

- **请求体字节数不等于 Token 数**：`1.5.1` 样本中约 `1.08 MB`–`1.14 MB` 的 JSON 主请求对应服务端 SSE 报告约 `24.8 万` tokens（本地 DB 估算约 `355K`–`357K`），不能据此等同于已实测 `1M` tokens。
- **`367K` 并非 `1,048,576 × 0.35` 公式**：它只是 `1.5.1` 样本英文填充文本下 `estimated_tokens_used` 偏高约 40% 产生的经验区间，底层预算参数为 `256,000`。
- **`truncation_reason = 0` 的观测边界**：客户端发送层可通过历史消息与随机事实（needle）检索验证未发生本地压缩；服务端云端推理引擎内部日志不可直接观测，因此不能将 `HTTP 200` 与 `reason = 0` 作为云端零转换的绝对证明。
- **设定 `900K` 不代表突破物理容量**：原生模型仍受 `MaxTokens - MaxOutputTokens` 钳位保护；企业网关下若调用未宣告 `maxTokens` 且真实窗口较小的模型（如 `128K` / `256K`），超限时上游 API 会返回错误，请按实际容量下调 `AGY_CLI_AUTO_COMPACT_OVERRIDE`（例如 `80%` 或具体 token 数）。
- **默认阈值不是固定的 256K**：`1.6.0` 实测 Google OAuth 模型为 `512K` server default；该值由服务端策略决定，可能随账号、模型或上游版本变化，请以 `/context` 显示为准。
