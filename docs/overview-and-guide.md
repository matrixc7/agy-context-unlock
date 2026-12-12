# 原理与使用指南：`antigravity-cli`（`agy`）的上下文压缩机制与解锁方案

> **版本与证据说明**：本文档的符号链路对应当前 `main`（面向 `antigravity-cli` `1.5.19+` 单一补丁形态；Store 指针装载按版本使用 `disp8` 或 `disp32` 两种编码）。第 1.2、1.4 与第 2 节中的逐轮 Token 数值、模型目录容量与双通道对照数据均来自 `1.5.1` 历史实测样本（未随每次上游版本重新跑网复测，不声称未来版本的服务端默认策略保持不变）。`1.5.18` 及更早版本的旧补丁线保存在历史 Git 标签 `v1.5.5`、`v1.5.18`、`v1.5.19` 与 `v1.5.28`。
> - 全部 5 个子命令选项、Kettu 完整配置、部署与退出码见 [《CLI 命令参考、安全机制与支持契约》](cli-and-support-scope.md)。
> - ELF64 / Go `pclntab` 解析与 5 处核心补丁汇编细节见 [《二进制补丁与脚本实现详解》](binary-patch-internals.md)。
> - `1.5.1` 历史取证报告（原样归档）见 [《Google OAuth 原生通道技术报告》](mechanism-native-oauth.md) 与 [《企业网关通道技术报告》](mechanism-enterprise-gateway.md)。

---

## 1. 核心机制问答

### 1.1 长对话中的历史消息压缩，是由 Google 服务端执行的还是由 `agy` 客户端执行的？

在 `1.5.1` 历史抓包与逆向样本中，自动压缩**由本地 `agy` 客户端主动发起**，主生成请求体中不包含 `checkpoint_config` 或 `max_token_limit` 字段。

当对话累积达到本地上下文预算上限（在 `1.5.1` 样本中为 `256,000` tokens；`1.5.19+` 上游对 `gemini_api_key` 提供方新增了 `512K` 默认兜底）时，客户端会依次执行三步：

1. **发起独立摘要请求**：向模型 API 发送一个独立的 `streamGenerateContent` 请求，将此前对话历史浓缩为延续摘要（continuation summary）。
2. **写入本地 Checkpoint 记录**：在 `~/.gemini/antigravity-cli/conversations/<uuid>.db` 的 `steps` 表中记录一条 `type=23` 的 Checkpoint 步骤。
3. **替换历史并发送新请求**：在本地将旧消息替换为摘要，再发出本轮真正的主请求（请求体积大幅缩小）。

### 1.2 为什么本地数据库估算到 `357,142`（甚至 `368,959`）才触发 `256,000` 预算压缩？

因为“本地诊断估算值”与“服务端报告的实际输入 Token 数”使用两套不同口径。以 `1.5.1` 历史样本（Argon）为例：

| 计量口径 | 数据来源 | `1.5.1` 样本转折点前末轮 | 真实含义 |
|---|---|---:|---|
| **① 模型宣告值与策略值** | 启动时 `fetchAvailableModels` 响应 | `maxTokens = 1,048,576`<br>`max_token_limit = 256,000` | 服务端宣告的最大输入容量与建议归档阈值 |
| **② 客户端本地诊断估算**<br>（`estimated_tokens_used`） | 本地 `TrajectoryChatConverter` 写入 SQLite `gen_metadata` | **`357,142`** | 客户端本地诊断估算值，并非服务端 SSE 返回；在英文填充词样本中比服务端口径高约 40% |
| **③ 服务端 SSE 报告用量**<br>（`usageMetadata.promptTokenCount`） | 流式响应末尾返回 | **`248,479`** | 服务端对该次请求实际计算的输入 Token 数 |

在同一样本的下一轮，独立摘要请求的 `promptTokenCount` 为 `256,515`（恰好跨过 `256,000`），写入 `type=23` 本地 Checkpoint 后，替换历史的主请求降至 `10,750`（本地估算 `14,947`，`truncation_reason = 2`）。详细逐轮数据见历史取证报告 [《Google OAuth 原生通道技术报告》](mechanism-native-oauth.md)。

### 1.3 交互式 `/model` 菜单与 `settings.json` 的上下文配置是如何持久化的？为什么原版不生效？

`agy` 原生已实现“写入侧”持久化，但“读取侧”在公开发布构建中被白名单与内部 `FeatureFlagReader` 门禁阻断。当前 `1.5.19+` 的完整符号链路与 5 处核心补丁位置如下：

```mermaid
flowchart TD
    UI["交互式 /model 菜单（补丁 ui-selector 放开所有模型可见）"] -->|Tab + Enter| Save["store.(*Manager).SetContextWindow → WriteCliSettings"]
    Save -->|写入 contextWindow| File["~/.gemini/antigravity-cli/settings.json"]
    Start["启动 agy 或切换模型"] --> Sync["store.(*Manager).syncContextWindow"]
    Sync --> Resolve["store.(*Store).AutoCompactWindow（返回 window, source 四字）"]
    Resolve --> Gate1["白名单检查（补丁 store-gate 放行所有模型）"]
    Gate1 --> Env{"AGY_CLI_AUTO_COMPACT_OVERRIDE 非空？"}
    Env -->|是| Build
    Env -->|否| Choice["补丁 settings-window → store.(*Store).ContextWindowChoice"]
    File -.-> Choice
    Choice --> HasPreset{"settings.json 是否含预设？"}
    HasPreset -->|是（清零 %ecx/%edi 返回）| Build
    HasPreset -->|否（rel8/rel32 je）| Upstream["保留原上游兜底分支（含 gemini_api_key 默认 512K）"]
    Build["backend.(*ServerBackend).buildCascadeConfigInternal"] --> GetCW["ServerBackend.ContextWindow()"]
    GetCW --> Acp["若返回空串（无头 agy acp）：补丁 acp-override → store.AutoCompactOverrideSpec()"]
    Acp --> Limit["backend.ContextWindow.MaxTokenLimit()"]
    Limit --> Gate3["proto.Equal 校验（补丁 model-gate 改为无条件跳转）"]
    Gate3 --> Write["写入 CheckpointConfig.MaxTokenLimit（+0xc）"]
```

应用 5 处核心补丁后（实际修改字节数由 `patch` 输出的 `changed_bytes` 决定）：

- **交互式 CLI**：`/model` 切换 → 写入 `settings.json` → 启动自动读取 `ContextWindowChoice` → 写入 `CheckpointConfig.MaxTokenLimit` 形成闭环；未在 `settings.json` 中设置预设时，跳回上游原有兜底分支而不吞掉上游默认值。
- **无头 ACP 模式**：当 `ServerBackend.ContextWindow()` 返回空串时，由 `acp-override` 兜底读取 `AGY_CLI_AUTO_COMPACT_OVERRIDE`。

### 1.4 不同模型家族与思考强度的官方 `maxOutputTokens` 差异

在 `agy` 配置组装链路中，用户设定的窗口上限（如 `"900K"` → `900,000`）下游仍会经过 `utils.ClampCheckpointConfigForModelInfo` 钳位：

$$\text{最终生效预算} = \min\big(\text{用户设定值},\ \text{MaxTokens} - \text{MaxOutputTokens}\big)$$

以下为 `1.5.1` 历史样本期间观测到的原生目录参数（同一模型家族内 Low / Medium / High 思考强度的 `maxOutputTokens` 相同；若上游后续调整目录，以实际运行为准）：

| 原生通道模型家族（`1.5.1` 历史样本） | 总窗口 `maxTokens` | 最大输出 `maxOutputTokens` | 物理输入上界 | 样本未设档位默认预算 | 设为 `"900K"` 时生效预算 |
|---|---:|---:|---:|---:|---:|
| **Gemini 4 Argon / Gemini 3.8 Flash** | `1,048,576` | `65,536` | `983,040` | `256,000` | `900,000` |
| **Claude Opus 5.5 / Claude Sonnet 5.5** | `1,000,000` | `128,000` | `872,000` | `840,000` | `872,000` |
| **Gemini 4 Carbon** | `1,048,576` | `262,144` | `786,432` | `256,000` | `786,432` |

### 1.5 无头 ACP 模式（如 Kettu）为何不读取 `settings.json`？

外部宿主以 `agy acp` 无头模式拉起进程时，不会创建交互式 `store.Manager`，也不会调用 `ServerBackend.SetContextWindow()`，因此 `ServerBackend.ContextWindow()` 始终返回空字符串，`store.(*Store).AutoCompactWindow` 不会被调用。

第 5 处补丁 `acp-override` 在 `buildCascadeConfigInternal` 调用 `ServerBackend.ContextWindow()` 之后检查字符串长度 `%rbx`：

- 非空时（交互式已设定）直接跳过，保持交互式原有优先级不变。
- 为空时调用二进制内置的 `store.AutoCompactOverrideSpec()`（读取并去空白 `AGY_CLI_AUTO_COMPACT_OVERRIDE`），再交给 `backend.ContextWindow.MaxTokenLimit()` 解析（支持 `"900K"` / `"512K"` / `"256K"` 或整数如 `"900000"`，`K` 须大写）。
- 环境变量未设置或解析结果为 `0` 时，跳转复用 `model-gate` 后的退出桩，维持上游默认行为。

Kettu 的完整环境变量配置与重载步骤见 [《CLI 命令参考、安全机制与支持契约》第 1.3 节](cli-and-support-scope.md#13-补丁生效后的窗口配置方式交互式与-acp-无头模式)。

---

## 2. 两条通道对比（`1.5.1` 历史样本）

下表汇总 `1.5.1` 历史实验期间 Google OAuth 原生通道与 `/v1beta` 企业网关通道的核心差异；原始抓包与逐模型数据见 [《Google OAuth 原生通道技术报告》](mechanism-native-oauth.md) 与 [《企业网关通道技术报告》](mechanism-enterprise-gateway.md)。

| 对比维度 | Google OAuth 原生通道 | 企业网关 / 自定义模型通道 |
|---|---|---|
| **通信端点** | `daily-cloudcode-pa.googleapis.com/v1internal:*` | 网关 `/v1beta/models/*:streamGenerateContent` |
| **模型清单返回内容** | 下发 `maxTokens` 及 `max_token_limit=256000` 等实验策略 | 仅返回名称与描述，不下发 `maxTokens` 与 Checkpoint 策略 |
| **默认 `256,000` 来源（`1.5.1` 样本）** | 服务端实验策略值与本地兜底 | 客户端按自定义模型推导并经本地 `min(x, 256000)` 钳位 |
| **主请求是否含上限字段** | 否 | 否（仅含 `contents`、`tools`、`generationConfig`、`systemInstruction`） |
| **未修补压缩点（DB 估算）** | Argon / Flash：约 `356K`–`369K`（SSE 约 `248K`） | Argon / Flash：`355,610` / `355,586`；DeepSeek V4.1 Flash：`315,097` |
| **修补后配置方式** | `/model`、`settings.json` 或环境变量 | `/model`、`settings.json` 或环境变量 |

- 企业网关下 Gemini（约 `355K`）与 DeepSeek（约 `315K`）的本地 DB 估算值差异源于分词密度与估算比例不同，样本中两者的 `maxctx` 均为 `256,000`。
- 在 `1.5.1` 样本解锁 `"900K"` 后，原生 Argon / Flash 分别连续运行至本地 DB 估算 `840,522` 与 `869,213` tokens 且未触发自动压缩；网关自定义模型在 `gen_metadata` 中记录 `max_context_tokens = 900,000`。

---

## 3. 常见认知误区与证据边界

- **请求体字节数不等于 Token 数**：`1.5.1` 样本中约 `1.08 MB`–`1.14 MB` 的 JSON 主请求对应服务端 SSE 报告约 `24.8 万` tokens（本地 DB 估算约 `355K`–`357K`），不能据此等同于已实测 `1M` tokens。
- **`367K` 并非 `1,048,576 × 0.35` 公式**：它只是 `1.5.1` 样本英文填充文本下 `estimated_tokens_used` 偏高约 40% 产生的经验区间，底层预算参数为 `256,000`。
- **`truncation_reason = 0` 的观测边界**：客户端发送层可通过历史消息与随机事实（needle）检索验证未发生本地压缩；服务端云端推理引擎内部日志不可直接观测，因此不能将 `HTTP 200` 与 `reason = 0` 作为云端零转换的绝对证明。
- **设定 `900K` 不代表突破物理容量**：原生模型仍受 `MaxTokens - MaxOutputTokens` 钳位保护；企业网关下若调用未宣告 `maxTokens` 且真实窗口较小的模型（如 `128K` / `256K`），超限时上游 API 会返回错误，请按实际容量下调档位或设置 `AGY_CLI_AUTO_COMPACT_OVERRIDE`。
