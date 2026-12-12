# `fx` 架构逆向调研（一）：内核边界、副作用反转与生产级 Agent Loop 状态机

> **调研基准**
> - **目标仓库**：`https://github.com/vercel-labs/fx`（Zig 0.17+ 实现）
> - **Commit SHA**：`040dd265e0fb150f95a98e406fa64c4c0ce30b83`
> - **Commit 日期**：`2026-12-11 21:04:10 -0500`（`Merge pull request #5724`）
> - **代码规模**：`src/` 共 1,069 个源码文件、25 个架构边界检查脚本、73 组 TLA+ 形式化模型（341 个 `.tla` 规约）
> - **覆盖命题**：命题 1（内核边界与副作用反转）& 命题 2（Agent Loop 状态机与核心不变量）

---

## 一、命题 1：内核边界与副作用反转

`fx` 的核心架构挑战在于：用**同一套 Zig 核心代码**同时支撑 4 个高度异构的运行载体——原生交互式 TUI、单次无头脚本 `fx ask`、多客户端 JSON-RPC `fx acp` 服务、以及嵌入式 JS SDK `libfx`（浏览器/Node WASM 与 Node-API 原生扩展）。决定其架构寿命的第一刀，体现在**编译期裁剪边界、纯 Sans-IO 决策核提取、宿主能力反转与 CI 静态边界守门**四个层次。

### 1.1 四大编译产物与 `build_options` 裁剪矩阵

`build.zig:61-77, 532-544, 581-651` 通过编译期选项（`build_options`）与独立 Module（`session_manager`）将同一源码树编译为 4 个形态迥异的产物：

| 编译产物 | 入口文件 | `wasm_surface` / `napi_surface` | `libfx` | `libfx_kernel` | `builtin_tools` | `trace_log` | 线程模型与优化 | 承载产品形态 |
|---|---|---|---|---|---|---|---|---|
| **`fx`** 原生二进制 | `src/main.zig` (21,593L) | `.none` (`build.zig:65`) | `false` (`:68`) | `false` (`:76`) | `true` (`:70`) | `true` (`:69`) | 多线程，按 `-Doptimize` | 交互 TUI、`fx ask`、`fx acp`、内置 `__fx_runner__` 沙箱执行器 |
| **`fx-term.wasm`** | `src/wasm_term_main.zig:1-15` → `main.zig:runWasmTerminal` | `.term` (`build.zig:535`) | `true` (`:536`) | `false` (`:542`) | `true` (`:541`) | `true` (`:540`) | `single_threaded=true`, `.small` | 浏览器完整终端 UI（驱动 xterm.js） |
| **`fx-core.wasm`** | `src/wasm_core_main.zig:1-210` → `acp_server.run` | `.core` (`build.zig:535`) | `true` (`:536`) | `true` (`:542`) | `false` (`:541`) | `false` (`:540`) | `single_threaded=true`, `.small`, 1 MiB 栈 | 最小无头 ACP 内核（供 `sdk/engine.js` 驱动） |
| **`libfx.node`** | `src/napi_core_main.zig:1-1636` → `acp_server.runWithTransport` | `.core` (`build.zig:596`) | `true` (`:597`) | `true` (`:605`) | `false` (`:604`) | `false` (`:602`) | 后台 `std.Thread`，强制 `napi_optimize = .safe` (`:581, 618`) | Node-API 原生扩展，运行最小 `libfx` ACP 内核 |

关键边界机制：
1. **编译期内核开关消除死代码（`src/core/cli/acp_runner.zig:1-128`）**：`KernelSwitch` 在测试构型为 `bool`，在生产构型为 `void`，使 `minimalKernel()`、`allowsAcpMcp()`、`allowsNativeTools()` 成为基于 `build_options.libfx_kernel` 的编译期常量。开启 `libfx_kernel=true` 后，本地工具实现、MCP 宿主桥、缓存预热器、CLI 诊断与 E2E 测试桩全部被死代码消除（但 `src/builtins/tools.zig:828-851` 保留 `names_only` 列表防止 MCP 工具别名与内置名冲突）。
2. **宿主全反转的最小核心入口（`src/wasm_core_main.zig:1-210`）**：编译期断言 `wasm_surface == .core` 且 `libfx_kernel == true`，并将 `acp_server.run` 仅绑定到 JS 宿主导入：`js_host_attachments.store`、`session_sink.snapshotDoor(&js_host_session_store.wire)`、`js_host_journal.flush`、`provider_auth_mode = .host_managed` 与 `js_host_provider_set`。内核中**不包含任何本地凭证、文件系统访问或内置工具执行逻辑**。
3. **N-API 协作脉冲桥接（`src/napi_core_main.zig:1-800`）**：在独立 `std.Thread` 上跑 ACP 内核，通过 UNIX `socketpair` (`ReadyNotifier`)、加锁 `InputQueue`/`OutputQueue`、`AttachmentTable` 和 `FetchBridge` 与 JS 事件循环通信；`FetchBridge` 每 50ms 返回一次 `-3` 协作脉冲，让 Zig 线程在等待 JS `fetch` 期间能及时轮询取消与 steering。
4. **物理隔离的 `session_manager` 模块（`build.zig:109, 635, 709-754`）**：作为独立 `std.Build.Module`（根为 `src/core/session_manager/api.zig`）编译，外部只能经 `@import("session_manager")` 访问；WASM 目标禁用持久本地日志时，`src/core/session/session_sink.zig:280-324` 直接将 `SessionSink.v2` 分支类型设为 `noreturn`。

### 1.2 内核保留逻辑 vs. 宿主反转副作用清单

| 关注点 | 严格留在 Core 内部 | 反转到外部 Host / Adapter 接口 |
|---|---|---|
| **运行时能力矩阵** | `src/core/hosts/runtime_profile.zig:4-122`（22 个编译期布尔值 `Profile`，区分 `native`/`wasm`） | `src/core/hosts/native.zig:1-688` vs. `src/core/hosts/wasm.zig:1-32` |
| **OS 杂项服务** | `src/core/hosts/host.zig:1-433`（`Capabilities`/`UrlOpener`/`TerminalTitle`/`SecretStore`/`Clipboard` vtable + `unavailable_*` 降级） | 原生子进程/Keychain 实现（`native.zig`）vs. WASM `extern "fx"` 宿主桩 |
| **工作区与文件 IO** | 路径安全解析与修改契约（`src/core/tooling/file_mutation_contract.zig`、`tool_admission.zig`） | 本地 POSIX 文件系统 vs. `src/core/hosts/js_host_workspace.zig:1-871`（`extern "fx"` 虚拟工作区） |
| **进程执行** | 唯一进程入口门 `process_group.zig`、命令策略 `src/core/tooling/command_policy.zig` | 本地前景监督进程/PTY、外部沙箱 `__fx_runner__`（WASM 下 `process_control = false`） |
| **HTTP / LLM 传输** | 统一请求序列化、SSE 归约器与重试策略（`stream_provider.zig`、`gateway_step.zig`、`vercel_protocol.zig` 等） | 原生 `net_proxy.open` HTTP 池 vs. N-API `FetchBridge` vs. WASM `extern "fx"` `fx_http_stream_*`（`sdk/engine.js:transportFetch`） |
| **工具执行** | 工具调度、批处理与并行编排（`tool_dispatch.zig`、`tool_batch.zig`、`parallel_execution.zig`） | 内置工具（`builtin_tools=true`）、MCP 宿主/`tool_bridge`、或宿主反向 RPC 工具（`js_host_tools.zig:1-97` / `libfx/tool_call`） |
| **审批交互** | 8 阶段准入流水线与规则判定（`permissions.zig`、`permission_prompter.zig`） | TUI 审批模态框、ACP `session/request_permission`、无头策略（`cli_ask.zig`）、父 Agent 冒泡检查（`Prompter.parent_checks`） |
| **UI 与展示渲染** | 仅会话态模型 `src/core/agents/agent.zig:1-200`（严禁依赖屏幕/终端）、`observation.Event` | `src/ui/` + `src/core/app/`（TUI）、`cli_ask.zig` `OutputMode`、ACP `session/update`、`sdk/engine.js:normalizeTurn` |
| **会话持久化** | 唯一持久化门面 `src/core/session/session_sink.zig:59-324`（`SessionSink` 4 态：`.none`/`.v2`/`.journal`/`.snapshot_store` 与 12 项 `Fact.keeps()` 能力矩阵） | 本地 v2 WAL（`session_manager` + `session_adapter.zig`）、宿主持久日志（`libfx_journal.zig` + `js_host_journal.zig`）、快照门（`js_host_session_store.zig`） |
| **时钟、等待与 Steering** | 纯 Sans-IO 状态机显式接收 `now_ms` 参数；`AgentRuntimeDeps.take_steering_boundary` 与 `cooperative_transport_pulse` | 原生 `io_mod.milliTimestamp()` + `std.Io.Mutex/Condition` vs. WASM `js_host_steering.zig` + 50ms 协作脉冲 |

### 1.3 纯 Sans-IO / 零分配 / 零时钟决策内核（最值得借鉴的架构模式）

`fx` 最亮眼的设计哲学之一（`RULES.md` R1.5）是将**所有棘手的状态决策剥离为“无 IO、无时钟、无线程、无堆分配、无全局可变状态”的纯函数模块**，且全部配以 TLA+ 规约与 CI AST 边界强制检查：

1. **模型请求恢复机（`src/core/recovery/recovery.zig` 2,722L，对应 `tests/tla/recovery/Recovery.tla`）**：
   - 唯一入口：`pub fn step(state: *State, event: Event, now_ms: u64) Plan`（`:30`）。
   - 输入 12 类结构化失败（网络中断、离线、流停滞、不可读、限流、过载、5xx、拒绝更新、账号拒绝、401、内容过滤等，`:89`）与事件（`start`/`failed`/`wait_done`/`responding`/`succeeded`/`cancel`/`continue_now`/`sign_in_*`/`close`，`:45`）。
   - 输出 `Plan`（`:140`）：包含定长 32 字节二进制持久化记录 `Record = [32]u8`（`:165`）、重试降级标志 `Send`（如 `no_fast`、`no_effort_updates`，`:152`）、状态行文案结构体 `Status`（`:168`）及终止判定。同时提供 `stopsTurn(crashes: u8) bool`（`:291`）防止重启崩溃死循环。
2. **宿主安全让出决策机（`src/core/quiesce/quiesce.zig` 155L，对应 `tests/tla/recovery/Resume.tla`）**：
   - `pub fn step(state: *State, event: Event) Decision`（`:69`），仅返回 `.proceed` 或 `.yield`。
   - **核心活性不变量**：无论 `stop_at_ms` 截止时间多紧或 `stop_requested` 是否已置位，每个 Prompt 的**第一次 `.request` 边界永远返回 `.proceed`**（`:88-91`），确保多跳持久执行必有前向进展；`.compaction` 与 `.other` 边界永不让出（`:82-84`）；仅在第一次请求之后的 `.request` 落盘边界允许安全让出。
3. **中断/让出续跑策略（`src/core/continuation/continuation.zig` 96L，对应 `tests/tla/durable/Resumption.tla`）**：
   - `answer(Recorded) -> Answer`（`:38`）：已记录结果的工具调用保留原结果，未记录的统一填充精确锁定的提示文本 `unfinished_call_output`（`"fx stopped while this tool was running, so it may have partly run. Check its effects before running it again."`，`:73`）。
   - `notice(Stop, Told) -> Notice`（`:60`）：`.yielded` 属于宿主正常暂停，绝不注入打断提示；`.interrupted` 仅在 `.untold` 时注入一次 `resume_notice`（`"Resuming from unexpected session interruption."`，`:70`），保证后续请求仍维持前缀单调扩展（`AtMostOneNotice`）。
4. **其余纯核心**：
   - `src/core/agent/runtime/resend_strategy.zig:1-93`：`select(Delivery, ToolEvidence) -> Strategy`（无 IO/时钟/分配）。
   - `src/core/tool_repair/tool_repair.zig:1-480`：纯 Arena 参数校验与有界修复。
   - `src/core/session_manager/fold.zig:1-1412`：纯函数日志折叠与批验证（`plan`/`apply`/`encodeState`/`decodeSnapshotState`）。

### 1.4 CI 机械化架构边界守门（25 个边界脚本）

`fx` 没有把模块边界停留在文档口号上，而是构建了基于 Zig 编译器真实 AST（`scripts/zig_facts.zig` 1,333L + `scripts/check_boundaries.py` 1,540L + `scripts/check_libfx_boundary.py` 170L）的 25 个 `scripts/check-*-boundary.sh` 门禁：
- **零 UI 渗透（`check-libfx-boundary.sh`、`check-agents-boundary.sh`）**：从 `wasm_core_main.zig` 和 `napi_core_main.zig` 做传递 `@import` 闭包扫描，任何路径（含 symlink、comptime 分支、test 块）触达 `src/ui/` 或 `src/core/app/` 即构建失败。
- **单门禁资源控制（`DoorScan` 原语）**：
  - `check-process-door-boundary.sh`：除 5 处审计白名单外，全库进程启动必须经 `process_group.zig`。
  - `check-request-door-boundary.sh`：除固定白名单外，全库网络请求/Socket/DNS 必须经 `net_proxy.open`。
  - `check-session-log-writer-boundary.sh`：只有 `session_adapter.zig::Session.writeHeld` 可向会话日志追加写入。
  - `check-session-store-boundary.sh`：`src/acp/` 只能通过 `session_sink.zig` 访问存储，禁止直接 `switch` 拆开底层存储类型或声明 `extern`。
  - `check-thread-start-boundary.sh` & `check-worker-wait-boundary.sh`：禁止新增裸 `std.Thread.spawn`/`.detach()`，并强制条件变量等待经过 `WorkerRuntime.waitForChange*` 以兼容单线程 WASM。
- **纯度与前门约束**：`check-recovery-boundary.sh`、`check-continuation-boundary.sh`、`check-compactor-boundary.sh`、`check-indexer-boundary.sh`、`check-hooks-boundary.sh`、`check-child-env-boundary.sh`、`check-tool-bridge-boundary.sh` 等分别锁死各模块只能从同名入口文件导入且不得私自引入 IO/子进程/时钟。

### 1.5 Core ↔ 外部世界双向通信协议

```mermaid
flowchart TB
    subgraph Surfaces["外部宿主与客户端表面"]
        TUI["TUI App (src/ui + src/core/app)"]
        ASK["Headless CLI (fx ask)"]
        ACP["ACP JSON-RPC Server (fx acp)"]
        SDK["libfx JS/Node/WASM SDK (engine.js / durable.js)"]
    end

    subgraph Downward["下行控制指令 (Host -> Core)"]
        D1["TUI: PendingSubmission -> WorkerRuntime WorkItem / cancelRunningTurn / holdForRestart"]
        D2["ACP/libfx: 25 AcpMethod (session/prompt, session/cancel, libfx/steer|withdraw|handoff|yield|follow_up|checkpoint|restore)"]
        D3["宿主回调应答: PermissionDecision / HostToolResult / FetchChunk / JournalFlushAck"]
    end

    subgraph Core["Agent Core (orchestrator.zig + Pure Sans-IO Cores)"]
        ORCH["processQueuedPromptLoop"]
        PURE["Pure Cores: recovery / quiesce / continuation / resend_strategy / tool_repair / fold"]
        SINK["SessionSink (none / v2 / journal / snapshot_store)"]
    end

    subgraph Upward["上行事件流与反向副作用请求 (Core -> Host)"]
        U1["AgentRuntimeDeps (~65 回调) + WorkerEvent (32 变体) + EventQueue"]
        U2["observation.Event (19 语义钩子) -> libfx/hook"]
        U3["ACP session/update (9 类增量) + 反向 RPC (session/request_permission, libfx/tool_call, libfx/journal_append/flush)"]
        U4["fx ask --stream-events (4 类 NDJSON) / --json 单对象 / durable.js Lease-Ranked UI Stream"]
    end

    Surfaces --> Downward --> Core
    Core --> Upward --> Surfaces
    ORCH <--> PURE
    ORCH --> SINK
```

#### 上行事件流（Core → Host）
1. **内部回调与队列层**：
   - `AgentRuntimeDeps`（`src/core/agent/runtime/deps.zig:289-545`）：约 **65 个**类型化回调函数，涵盖文本发射（`TextEmission` 8 变体）、推理增量、工具生命周期、diff 块、命令输出完成、恢复状态、系统/钩子/上下文通知、HTTP 错误、用量上报、回合终结、历史传播、检查点/恢复记录与压缩提交。
   - `WorkerEvent`（`src/core/agent/worker_runtime.zig:828-945`）：**32 个变体**，经头部索引 FIFO `EventQueue(Event)`（`src/core/agent/event_queue.zig:1-153`）跨线程传给 TUI 主循环。
   - `observation.Event`（`src/core/agent/runtime/observation.zig:1-195`）：**19 个语义观测事件**（`turn.start/end`、`step.start/end`、`model.request/response/error`、`tool.call/result/error`、`permission.request/decision`、`wait.start/end`、`mcp.*`、`delegation`），经 `src/acp/libfx_hooks.zig:1-614` 转为 `libfx/hook` JSON-RPC 通知（`captureContent` 上限 64 KiB）。
2. **ACP / `libfx` 外部协议层（`src/acp/types.zig:1-788`、`src/acp/server.zig:204`）**：
   - `session/update` 通知：`agent_message_chunk`、`agent_thought_chunk`、`user_message_chunk`、`notice`、`tool_call`、`tool_call_update`、`available_commands_update`、`session_info_update`、`usage_update`。
   - Core 向宿主发起的反向副作用 RPC：`session/request_permission`、`libfx/tool_call`、HTTP fetch 桥、`libfx/journal_append`（带可选 `"barrier":true`，`libfx_journal.zig:393`）、`libfx/journal_flush`、`libfx/hook`。
   - 回合终结 `StopReason`：`end_turn`、`cancelled`、`max_tokens`、`refusal`、`yielded`、`error`、`step_limit`。
3. **无头 CLI 与 JS SDK 层**：
   - `fx ask`（`src/core/cli/cli_ask.zig:4570-4720, 5680-5920`）：支持 6 种 `OutputMode`（`quiet`/`json`/`stream_events`/`raw`/`terminal`/`terminal_no_color`）；`--stream-events` 发射严格 4 类 NDJSON（`turn_start`、`tool_start`、`tool_end`、`result`）。
   - `sdk/engine.js:normalizeTurn` 规范化为异步迭代器（`text_delta`/`reasoning_delta`/`user_message`/`tool_start`/`tool_end`）；`sdk/durable.js:1588, 2619, 3348` 用租约纪元 `uiRanker` 对持久化 UI NDJSON 流去重保序。

#### 下行控制指令（Host → Core）
1. **内部工作线程与提交门**：
   - `PendingSubmission`（`src/core/session/submission_state.zig:12-270`）：状态流 `awaiting_frame → awaiting_adoption → adopted → awaiting_auth/awaiting_hook_check → queued`，后备 FIFO `held` 队列上限 `64` 条。
   - `WorkerRuntime`（`src/core/agent/worker_runtime.zig:407-1590, 2716-3260`）：接收 `WorkItem`（`QueuedPrompt` 携带 `AgentTurnSettings`）、`cancelRunningTurn(turn_id, keep, reach)`、`stopTurn`、steering 入队及 `holdForRestart`（`Ctrl+G` 热升级让出）。
2. **外部 ACP & `libfx` 控制方法（`src/acp/server.zig:89-160` 共 25 个 `AcpMethod`）**：
   - 标准 ACP：`initialize`、`authenticate`、`session/{new,load,list,resume,fork,remove,prompt,cancel,set_mode,set_config_option}`、`mcp/message`、`_fx/session/history`。
   - `libfx/*` 扩展制御方法（`server.zig:130-140`）：`libfx/{new,checkpoint,restore,snapshot,journal_open,journal_images,steer,withdraw,handoff,yield,follow_up}`。其中 `libfx/steer`（上限单条 64 KiB、64 条、总量 1 MiB，`src/acp/libfx_steering.zig`）在 `.reply` 阶段可直接打断流式回复并在本步重入；`libfx/handoff` 请求在下一安全点结束当前回合；`libfx/yield` 请求在下一模型请求前安全让出（要求启用 journal，`server.zig:2430`）。

### 1.6 架构审视：`fx` 边界的 6 处真实泄漏与妥协

尽管 `fx` 的纯核心和边界脚本已属业界顶尖水准，源码仍暴露出 6 处明显的历史债与边界泄漏，**`rx` 在 Day 1 必须避免重蹈覆辙**：

1. **隐式进程全局状态渗透核心**：
   - `src/core/shared/io.zig:12-30, 82-109` 暴露全局 `io_mod.getIo()`（注释直言“数千处调用点直接访问 `getIo`”），导致 `orchestrator.zig:9039`、`session_adapter.zig:2679`、`cancel_marker.zig:59` 绕过显式依赖注入。
   - `src/core/shared/close_latch.zig:21-36`（全局关闭原子锁与 `threadlocal runs_close`）、`src/core/agent/runtime/request_recovery.zig:137-138`（全局侵入式活动请求链表）、`src/core/session/cancel_marker.zig:72-93`（全局后台取消标记线程）均耦合进核心执行流，使多租户/进程内多独立 Agent 实例隔离困难。
2. **线程/互斥锁模型泄漏到单线程 WASM**：
   - `worker_runtime.zig:997-2244` 硬编码 `std.Io.Mutex/Condition`；为在单线程 `fx-term.wasm` 存活，被迫引入 `waitThroughPulse`（解锁 → 调 `App.cooperativeTransportPulse` → 睡 50ms → 重加锁，`worker_runtime.zig:2175-2221`、`main.zig:570-602`），`request_recovery.zig:10-13` 亦被迫 25ms 轮询。同时 `scripts/check_boundaries.py:405-519` 仍有 **114 处**历史裸 `std.Thread.spawn`/`.detach()` 白名单（含 `closer.zig:414`、`parallel_execution.zig:266`）。
3. **极端“上帝文件”（God Files）**：
   - `session_adapter.zig` **26,409L**、`main.zig` **21,593L**、`orchestrator.zig` **18,208L**（单个函数 `processQueuedPromptLoop` 跨越 **6,465 行** `L10902-17366`！）、`subagent/tool_host.zig` **16,924L**、`gateway/client.zig` **14,816L**、`worker_runtime.zig` **14,723L**、`cli_ask.zig` **14,119L**、`tool_admission.zig` **13,700L**、`acp/prompt.zig` **11,193L**（顶部直接 import ~110 个模块）。
4. **TUI 展示逻辑反向渗入核心编排器**：
   - `AgentRuntimeDeps`（`deps.zig:289-545`）塞入了 `ask_out_of_credits`、`diff_marker_styles`（ANSI 样式）、`push_interactive_notice`（`visibility=.full_only`）；`WorkerEvent`（`worker_runtime.zig:846-847`）直接带 `open_model_picker` / `open_google_api_key_picker`；`assistant_stream.zig:52-63, 187-217` 把 Markdown 表格/代码块解析的 `SemanticPresentationSink` 嵌进核心流通道；`orchestrator.zig:13871-13895` 管理 TUI 视觉分组 `active_presentation_group_id` 并为终端换行推送字面量 `"\n"`。
5. **三端宿主胶水重复装配**：
   - `main.zig`、`cli_ask.zig` 和 `acp/prompt.zig:3544-3633` 各自手工拼装 ~65 个 `AgentRuntimeDeps` 回调，已导致微妙行为分叉（如 ACP 中 `deps.session_log_turns = false`、`flush_assistant_stream_per_content_chunk = host_target.is_wasm`）。
6. **线协议命名漂移**：
   - `src/protocol/spec/sh-fx.md:3, 411-471` 承认 `sh.fx` 规范仍为未实现草稿；生产代码实际跑的是不符合 ACP 扩展规范的 16 个 `libfx/*` 方法、26 个 `_meta.fx.*` 键和规范禁止的 `clientCapabilities.libfx` 字段；且 `libfx_journal.zig:6-12` 不得不为 `writeJsonStr` 在存储边界上打洞引入 `src/acp/jsonrpc.zig`。

> **对 Rust `rx` 的第一刀启示**：在 Rust 中**不要**把整个 Orchestrator 做成难写的纯手写 Sans-IO 协程，而是采用**“分层混合架构”**：
> 1. **纯 Sans-IO 决策内核 crate（`rx-state`）**：`no_std`/纯 `std`、零 IO、零时钟、零异步，承载 `RecoveryMachine`、`QuiesceMachine`、`ContinuationPolicy`、`ResendStrategy`、`SessionFold`、`ContextWindowPlan` 等所有高风险状态机，方便属性测试与确定性回放。
> 2. **运行时无关异步内核 crate（`rx-core`）**：仅依赖纯 trait（`ModelProvider`、`Tool`、`SessionStore`、`PermissionGate`、`Clock`、`EventSink`）与 `futures`/标准异步原语，**不依赖 `tokio` 运行时、不依赖终端/UI、绝不保留进程全局状态**。宿主适配层（`rx-cli`/`rx-tui`/`rx-acp`/`rx-napi`/`rx-wasm`）统一消费同一套结构化 `AgentEvent` 流，彻底消除 65 回调胶水与 TUI 泄漏。

---

## 二、命题 2：生产级 Agent Loop 状态机与核心不变量

### 2.1 完整 Turn 生命周期状态机与源码调用链

核心调用链：`Submission / ACP handlePrompt (acp/prompt.zig:1913) / cli_ask` → `processAgentPrompt (orchestrator.zig:8286)` → `TurnFinalizationGuard (finalization.zig:32)` → `processQueuedPromptInner (:9005)` → `processQueuedPromptLoop (:10902-17366)`。

```mermaid
stateDiagram-v2
    [*] --> Submitted: "TUI PendingSubmission / ACP session/prompt / cli_ask"
    Submitted --> PreFlight: "TurnHooks.sessionStart & userPromptSubmit\n恢复 ExecutionMemory + 验证图片快照"
    PreFlight --> TerminalFatal: "recovery.stopsTurn(crashes) 命中崩溃循环\n(零模型调用直接止损)"
    PreFlight --> StepPrepare: "构建 stable_prefix + 投影 history_messages"

    state StepLoop {
        StepPrepare --> OverflowCompact: "超预算 / 413 / 溢出重试"
        OverflowCompact --> PreRequestBarrier: "保存 CompactionSource 并压缩"
        StepPrepare --> PreRequestBarrier: "persistRecoveryCheckpoint + 刷盘 32B recovery.Record"

        PreRequestBarrier --> YieldHold: "quiesce.step == .yield\n(非首请求 且 达截止/Ctrl+G)"
        YieldHold --> TerminalYielded: "holdForRestart == .stop (TurnYielded)"
        YieldHold --> StepPrepare: "reopenAfterYield / steer reopenForRebuild"

        PreRequestBarrier --> ModelStreaming: "disarmCacheWarming -> streamMainCompletion"
        ModelStreaming --> ConfirmWriter: "流完成 -> confirm_session_writer"
        ModelStreaming --> RequestRecovery: "网络/SSE/429/5xx/401/超限/中断"

        RequestRecovery --> PreRequestBarrier: "401 delivery_safe 刷凭证重放\n或 recovery.step 退避等待后重发"
        RequestRecovery --> ReconcileNoTools: "resend_strategy == .reconcile_tool\n(tool_choice=none)"
        ReconcileNoTools --> TerminalFatal: "模型违规发起工具调用\n(finishUncertainToolReview)"
        RequestRecovery --> TerminalInterrupted: "用户取消 / 预算耗尽 / 致命错误"

        ConfirmWriter --> OutputCutClassify: "finish == .length_limited\n(classifyCutReplyCalls + output_limit)"
        ConfirmWriter --> ToolPipeline: "tool_calls.len > 0"
        ConfirmWriter --> StopHooksAndFinal: "无工具调用 (纯文本完成)"
        OutputCutClassify --> ToolPipeline: "存在完整已准入工具调用"
        OutputCutClassify --> StepPrepare: "注入 output_limit 提示继续本回合"

        ToolPipeline --> ToolIntentBarrier: "参数校验/修复 + PreToolUse\nappendAssistantToolCallStep + appendRunningToolCalls(barrier)"
        ToolIntentBarrier --> BatchAdmit: "leadingParallelGroup (read_only / subagent / host / serial)"
        BatchAdmit --> ToolExecute: "串行完成本批全部权限准入与审批"
        ToolExecute --> ToolResults: "runParallelCalls (原生) / runSequentialCalls (WASM)\n按原始调用顺序回填结果 + PostToolUse"
        ToolResults --> DoomLoopCheck: "drainPendingUserSuffix (steering)"
        DoomLoopCheck --> TerminalFatal: "触发畸形参数(3)/终端校验(2)/重复Shell失败(3)止损"
        DoomLoopCheck --> StepPrepare: "allowsStep(limit, step) 通过 -> 下一 Step"
        DoomLoopCheck --> TerminalStepLimit: "达到 max_agent_steps"

        StopHooksAndFinal --> StepPrepare: "Stop Hook 续跑 或 .finalizing 收到 Steering"
        StopHooksAndFinal --> FinalCheckpoint: "persistFinalReplyCheckpoint (.delivering_response)"
        FinalCheckpoint --> TerminalCommitted: "finishCommonAssistantTerminal -> Guard.finish"
    }

    TerminalCommitted --> [*]
    TerminalInterrupted --> [*]
    TerminalYielded --> [*]
    TerminalStepLimit --> [*]
    TerminalFatal --> [*]
```

关键阶段源码锚点：
- **步数递增与 Steering 不耗步（`orchestrator.zig:11171, 12239, 12461`）**：循环头为 `while (agent_steps.allowsStep(config.agent_step_limit, step)) : (step += @intFromBool(!steering_joins_step))`。若在首包回复落定前被用户 steering 打断并重拼请求，`steering_joins_step = true`，不消耗步数配额。
- **流后单写者复核（`orchestrator.zig:5774-5786`）**：模型流返回后、任何工具执行前调用 `deps.confirm_session_writer`，防止锁失活/租约被抢占后脑裂执行副作用。
- **工具意图持久屏障（`orchestrator.zig:5665-5689, 14788-14798`）**：必须先持久化 `appendAssistantToolCallStep` 与带屏障的 `appendRunningToolCalls`（`tool_intent`），然后才允许启动第一个工具。
- **终态回答先落盘再提交（`orchestrator.zig:5911-5943, 6021-6025, 17201`）**：在最终提交前写入 `.delivering_response` 检查点；若此时崩溃，重启后 `deliversSavedResponse` 直接投递已生成文本而不重复调用 LLM。

### 2.2 状态单一事实源（内存 vs. 磁盘）

#### 1. 磁盘事实源：v2 `session_manager` 三层 POSIX WAL（`src/core/session_manager/`）
本地持久化位于 `~/.fx/sessions/v2/{id}/`，采用严苛的三层分层存储：
- **L0 操作系统存储门（`storage.zig:1-560`）**：目录 `0700`、普通文件 `0600`、不可变大对象 Blob `0400`（`:23-26`）。全部打开强制 `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_RESOLVE_BENEATH` 并校验 `st.kind == .file` 后才清 `O_NONBLOCK`（`:204-238`），彻底堵死 symlink 穿越与 FIFO 挂死。提供 `fsync`/`syncDir`/`setLength`/非阻塞 `flock`（2000ms 内每 10ms 轮询退避，超时报 `error.Busy`，`session.zig:37-41, 1658-1672`）与硬链接 `link`。
- **L1 位置化 CRC32C JSONL + 内容寻址 Blob（`log.zig:1-350`, `schema.zig:1-230`）**：
  - 固定位置头格式：`{"v":<1|2>,"seq":<u64>,"ts":<ms>,"kind":"<Kind>",...,"crc":"<8-hex-crc32c>"}\n`，热路径直接按偏移解析，免通用 JSON 解析器开销。
  - **15 种事件 `schema.Kind`（`schema.zig:35-53`）**：`session_created`、`turn_started`、`item`、`compacted`、`turn_committed`、`turn_interrupted`、`set`（11 种 `SetKey`）、`child_spawned`、`child_finished`、`snapshot`、`closed`、`input_accepted`、`input_delivered`、`input_withdrawn`、`turn_cancelling`（D108）。
  - 单行硬上限 `4 MiB`（`log.zig:22`）；超限载荷先落盘为 `{id}/blobs/{sha256}`（`.pending.<rand>.tmp` → `fsync` → `rename` → `syncDir`，权限 `0400`，`session.zig:779-856`），日志中仅存 `{"$blob":"<sha256>"}`（`session_adapter.zig:9870-9885`），写入日志前由 `checkBlobRefs` 校验 Blob 已就位。
  - **O(1) 尾部探测与撕裂截断（`log.zig:36-68, 173-258, 332-350`）**：使用硬件 ARMv8 CRC32C / Slicing-by-8 Castagnoli；`Scanner` 区分 `.clean`、`.torn{cut_at}`（仅最后一行未写完或校验坏，可写打开时直接 `ftruncate(cut_at) + fsync` 愈合）、`.corrupt{at}`（非尾部损坏或 `seq` 断层，降级只读拒绝破坏现场）、`.newer_version{v}`（高版本只读打开，`RULES.md` R3.5）。
- **L2 折叠、三锁层级、惰性发布与选择性刷盘（`fold.zig:1-620`, `session.zig:1-1680, 2044-2550`）**：
  - **先校验后写入**：纯函数 `fold.plan`（`fold.zig:412-470`）原子验证整批事件合法性（如最多 1 个 `open_turn`、`item`/`turn_cancelling`/`turn_committed` 必须在开回合内、`turn_cancelling` 每回合至多一次），违规整批拒绝且零落盘。
  - **三锁层级（`session.zig:13-15, 192-221, 451-494`）**：进程间 `flock` → 内存 `Session.mutex`（规划与顺序写入）→ `Session.sync_mutex`（串行 `fsync`）。利用 `SeqCell written_seq` 在 `Session.mutex` 外执行 `fsync`，允许新日志追加与磁盘刷盘流水线重叠。
  - **惰性发布（`Phase.held → Phase.live`，`session.zig:183-190, 632-722`）**：`openNew` 不写磁盘；直到第一个 `turn_started` 才在 `.tmp/{id}/` 中完整准备 `log.jsonl` + `fsync` + `lock` + `syncDir` 后原子 `rename` 到 `{id}`。保证任何可见会话都有完整第 1 行。
  - **分级 `fsync` 与 64 KiB 滚动快照（`session.zig:31-44, 1445-1463`）**：仅对关键状态迁移（`turn_committed`、`turn_interrupted`、`turn_cancelling`、`child_spawned/finished`、`set.{permissions,usage,moved_files}`）强制 `fsync`；普通 `item` 与 `input_*` 依赖 OS 页缓存有序性。每累计 `64 KiB` 日志及每次 `compacted` 后追加一行 `snapshot`，使 `openResume` 从最新快照折叠仅需约 `0.4ms`。
  - **崩溃恢复（`openResume` + `repair()`，`session.zig:1520-1656, 2044-2094`）**：加锁 → 截断撕裂尾 → 折叠最新快照 → 若存在 `open_turn` 则追加 `turn_interrupted`（含 `open_turn_cancelling` 记 `.cancel`，否则 `.crash`）→ 清理悬空子 Agent（`.interrupted` 或 `.lost`）→ `syncThrough`。

#### 2. 适配门禁、异步取消标记与 `libfx` 宿主日志
- **单写者证明令牌（`src/core/session/session_adapter.zig:2678-2765`）**：所有写入必须先经 `admit(events) -> error{TurnEndHeld}!Admitted`，再持 `Admitted` 令牌调用 `writeHeld`。当进程进入优雅关闭打标（`close_latch.marksBegan()`），`admit` 拒绝任何未完成回合的终止记录（防止把正常关闭误写为取消/失败），仅放行已真正完成的 `commit_completes` 防止丢失已生成的回答。
- **异步持久取消标记（`src/core/session/cancel_marker.zig:1-209`，D108）**：UI/SIGINT 线程只翻转原子 `cancel_flag` 并调用 async-signal-safe 的 `futexWake`，绝不在输入路径阻塞磁盘；后台单任务 `markerMain` 异步为取消中的会话刷盘 `turn_cancelling`（锁忙时 5ms 重试），确保哪怕随后的 `kill -9` 也能区分“用户主动取消”与“意外崩溃”。
- **宿主驱动 `libfx` Journal（`src/core/agent/runtime/journal.zig:70-113`, `src/core/session/libfx_journal.zig:306-395`）**：Schema v1..v6、11 种事件（`turn_committed`、`turn_progress` [支持基于 `base_seq` + `ExecutionHashes.extends` 的增量 `delta`]、`tool_intent`、`turn_progress_cleared`、`history_replaced`、`input_accepted`、`input_withdrawn`、`turn_yielded`、`tool_result`、`turn_resumed`、`turn_cancelling`）。关键屏障事件通过 `libfx/journal_append` (`barrier:true`) + 锁外 `libfx/journal_flush` 等待宿主存储确认。
- **内存态与 LLM 投影（`src/core/session/session.zig:1503-1620, 2639-3155`）**：内存 `Agent.history: ArrayList(HistoryTurn)` 是持久日志的工作镜像；发往模型前由 `appendHistoryRangeChatMessages` & `appendExecutionMemoryChatMessages` 投影为标准 `[]ChatMessage`，自动跳过已被后续续跑覆盖的旧中断回合（`isSupersededResume`），将接续回合以 `.steering_continuation` 无缝衔接，并按时间序严格交错 `context_notes`、steering、assistant `tool_calls`、配对 `.tool` 结果和 `permission_feedback`。

### 2.3 协议完整性不变量（History Invariants）与 Rust 编译期映射

`fx` 通过多层防御确保下一轮发给 LLM 的历史消息**绝对合法**（不会因悬空 `tool_use`、截断 JSON 或非法角色交替触发 400 死锁）：

| 异常场景 | `fx` 运行时防御机制与源码位置 | Rust 类型系统（ADT / Typestate）编译期兜底方案 |
|---|---|---|
| **工具执行中 `Ctrl+C` / 崩溃** | 1. 执行前屏障落盘 `tool_intent` (`orchestrator.zig:14798`)；<br>2. 崩溃恢复 `answerRunning` (`libfx_journal.zig:1016-1041`) 为已落盘调用保留原 `tool_result`，为未完成调用自动补全合成 `.tool` 结果 `continuation.unfinished_call_output` (`continuation.zig:38,73`)；<br>3. 若崩溃早于 `tool_intent` 落盘，则 `forgetUnrecordedCalls` (`:979-984`) 直接丢弃未落账的 assistant 响应；<br>4. 实时取消由 `interruption.zig:21-303` + `session.zig:3037-3054` 强制配对输出 `tool_calls` 与 `.tool` 错误结果。 | 用 **ADT 绑定对**代替松散消息数组：`HistoryStep::ToolExchange { call: AssistantToolTurn, results: NonEmptyVec<PairedToolResult> }`，其中 `PairedToolResult` 只能通过消费 `PendingToolCallId` 构造，使“有 `tool_use` 无 `tool_result`”在类型上不可表达！ |
| **SSE 流式断连 / 网络中断** | `resend_strategy.select(Delivery, ToolEvidence)` (`resend_strategy.zig:12-71`) 精确区分 5 态：`definitely_unsent`/`none` → 原样重发；`proven_unexecuted` → 重新生成工具；`confirmed` → 续跑；`repeatable` → 重试只读搜索；`uncertain` → 强制以 **`tool_choice = none`** 重发对账（`orchestrator.zig:12367-12492`），若模型仍违规发工具调用立即止损 `finishUncertainToolReview`。 | 用枚举 `DeliveryEvidence` 穷尽匹配生成 `ResendPlan`，在 `ResendPlan::Reconcile` 中类型化锁死 `ToolChoice::None`，杜绝漏分支。 |
| **输出超长截断 / 半截 JSON 参数** | 1. `.length_limited` 触发 `classifyCutReplyCalls` + `output_limit.decide` (`orchestrator.zig:13833-13856`)，剥离残缺调用仅执行完整调用或注入截断提示继续；<br>2. 纯函数 `tool_repair.zig:18-267`（≤1 MiB、深度 ≤64、最多 2 轮）执行“先按工具自有 `decode` 校验，仅修复失败字段，修复后再校验”策略（不污染合法参数，仍无效则原样返错给模型自愈）。 | 将 `ToolCallArgs` 拆分为 `RawToolArgs`（流式阶段）与 `ValidatedToolArgs`（已通过 Schema 校验/修复），执行器签名仅接受 `ValidatedToolArgs`。 |
| **中途切换模型 / Provider** | `keepOnlyReplayOf` (`session.zig:3131-3136`) 与 `projectProviderReplay` (`types.zig:2802-2817`) 校验 `ProviderReplay.source.matches(target)`，不匹配时剥离加密推理签名与供应商私有块；若是供应商压缩块则自动替换为确定性 `replay_fallback` 文本；非便携 Tool Call ID 在出站层透明映射（详见文档 02）。 | 为 `ProviderOpaqueBlock` 附加强类型 `ProviderAuthorityKey`，由投影函数 `fn project_for(target: &ProviderAuthorityKey) -> WireMessages` 强制做权限校验与降级。 |
| **非法角色交替 / 重复终结** | 1. `v1` `validateConversationTransition` (`session_event.zig:427-479`) 与测试守卫 `expectReplyablePromptTail` (`support.zig:240-258`) 拒绝以 assistant 结尾的非法预填充请求；<br>2. `TurnFinalizationGuard` (`finalization.zig:32-635`) 4 态（`open → emitted/fatal/yielded`）保证单回合绝不双提交或双写中断记录。 | 使用 **Affine Typestate** `OpenTurnGuard`：所有终结方法（`commit(self)`、`interrupt(self)`、`yield_turn(self)`）均按值消费 `self`，`Drop` 仅作防泄漏断言，编译期根除重复提交！ |

### 2.4 并发调度、外部干预与止损重试策略

1. **工具并发模型（前缀同质分批 + 写操作严格串行，无细粒度路径锁）**：
   - `leadingParallelGroup`（`src/core/agent/runtime/parallel_execution.zig:23-155`）从当前批次头部切出同质可并行前缀：
     - **`.read_only`**：内置只读工具（`glob_files`/`read_file`/`read_tool_result`/`grep_files`/`web_fetch`/`web_search`），仅在 `.auto`/`.yolo` 模式且非 subagent 时并行（`orchestrator.zig:14850-14856`）。
     - **`.subagent`**：目标 `agent` 名称**互不相同**的连续 subagent 调用（重名即形成串行屏障，`:99-126`）。
     - **`.host`**：标记为非写入/幂等的宿主工具（`host_concurrent`，`sdk/engine.js:1074-1078`），上限 `max_parallel_host_calls = 16`（`:128`）。
     - **`.none`（串行栅栏）**：所有写文件（`write_file`/`edit_file`）、`shell`、MCP/动态工具、或携带 `vision_mode == .required` / `context_delta` 的调用一律严格串行执行——因此**无需复杂的文件路径锁表**，天然杜绝并发写同一文件的竞争。
   - **串行准入 + 并行执行 + 顺序回填**：同组全部权限判定先在主回合线程串行完成（`orchestrator.zig:14961-15126`），原生环境经每槽独立 `ArenaAllocator` 线程并行执行（`parallel_execution.zig:228-335`），WASM 自动降级为 `runSequentialCalls`（`orchestrator.zig:15224`），最终严格按原始 `tool_calls` 下标顺序回填结果（`tool_batch.zig:assembleParallelToolResults`），并校验只读并行槽不得夹带副作用载荷（`parallel_execution.zig:457-473`）。
2. **外部干预收敛（Interrupt / Steering / Queue）**：
   - **显式取消**：置 `cancel_flag` + 唤醒 `cancel_marker` → 立即终止流式请求或运行中工具 → 单次落盘中断回合。
   - **运行中 Steering（`worker_runtime.zig:2716`、`libfx_steering.zig`）**：`libfx` 明确区分 `.reply` 与 `.tools` 阶段：`.reply` 期间收到 steer 触发 `claimInterrupt` 中断正在生成的回复并在本步重拼请求；`.tools` 期间 steer 排队等待工具批次完成后在下一安全边界（`observe_steering_boundary`）注入；用户显式取消（`cancelForUser`）优先级永远高于 steer。
   - **优雅关闭（`closer.zig:57, 171, 340-356, 461`）**：`SIGTERM`/`SIGHUP` 由信号安全 `closer.handler` CAS 抢占唯一关闭权，在 **2,000 ms 硬退出预算**内按严格顺序执行：`close_latch.enterClose()` → `RequestRecovery.closeActive()`（阻止新请求并保存清洁记录）→ `close_latch.beginMarks()`（锁定 `Session.admit`）→ `closeOpenTurns()` → `stopEveryProcess()`（50-100ms SIGTERM 宽限后强杀）。
3. **死循环检测与分层错误策略**：
   - **步数上限**：`default_max_agent_steps = 0`（默认无上限，可配 `FX_MAX_AGENT_STEPS`，`src/core/config/agent_steps.zig:3-32`）。
   - **4 重死循环/重复失败止损器（`src/core/agent/runtime/tool_admission.zig:38-426`, `orchestrator.zig:17077-17163`）**：
     1. 连续 **3 批**全畸形 JSON 参数 → 强制终止回合；
     2. 连续 **2 批**触发相同终端参数校验修正摘要 → 强制终止回合；
     3. 连续 **3 步**执行完全相同的失败 `shell` 命令且期间无文件改动（`step_changed_files == false`）→ 强制终止回合；
     4. 回合内第 **2 次**出现完全相同 `(tool_name, args)` 失败 → 在工具结果中追加明确升级警告迫使模型换思路（`IdenticalFailureEscalationState`）。
   - **错误三分法**：瞬态错误（断网/超时/429/5xx/≤3 次不可读响应）由 `recovery.zig` 退避重试并在 `401` 且 `delivery_safe` 时单次刷新凭证重放（`orchestrator.zig:12547-12586`）；工具校验/执行/策略拒绝等返回结构化错误给模型自愈；不可重试 API 错、对账违规、崩溃循环、重试耗尽立即终止并呈现终态。

### 2.5 Durable Execution、分布式租约与防副作用重放

1. **二进制检查点与快照格式**：
   - `FXCP`（`src/core/agent/runtime/checkpoint.zig:11-215`）：44 字节头（`"FXCP"` + v2 + flags + len + 32B SHA-256），上限 `4 MiB` / `1024` 历史回合。
   - `FXSN`（`src/core/agent/runtime/journal.zig:335-469`）：v1..v4 快照帧（`"FXSN"` + version + `seq` + `turn` + `last_turn_id` + 可选已让出开放回合 JSON + `FXCP` 字节），支持无损跨进程接力。
2. **分布式租约链与脑裂围栏（`sdk/durable.js:306-815, 2101-2495, 3128-3158`）**：
   - 适用于 Serverless / 长时任务（如 Vercel Workflow）：每个 Worker 写入（`lease`/`record`/`release`）均携带乐观 CAS 前驱指针 `{ ...entry, a: head }`（`:2106`）；失租 Worker 收到 `FencedError` 立即 `turnNow?.cancel({ reason: "handoff" })`，且其延迟到达的 UI 事件被高纪元 `uiRanker`（`:2619`）屏蔽。
   - 预留截止缓冲 `yieldAt = deadline - reserveMs`（`:2309`），触发 `quiesce.step == .yield` 干净交接给延迟投递的兜底队列消息；限制 `maxHarnessStops = 3`、`maxCancelStops = 2`、`maxCutoffs = 3`（`:2337-2355`）避免无限重试风暴。
3. **Resume / Replay / Fork 绝不重放副作用的 4 道铁律**：
   - 已完成工具调用全部保存在 `turn_progress` / `tool_result` 中，恢复时直接水合进 `ExecutionMemory`，永不重跑；
   - 崩溃时在飞工具（有 `tool_intent` 无 `tool_result`）默认喂给模型 `unfinished_call_output` 由模型核验后再决定，仅当宿主显式通过 `rerunCalls`（`libfx_journal.zig:1052-1078`）且工具被声明为幂等安全且未超 `maxCutoffs` 时才允许重跑（`sdk/durable.js:2325-2345`）；
   - 已生成未提交的终态回答走 `.delivering_response` 检查点直接投递，不重调 LLM；
   - **Session Fork（`session_manager/session.zig:2462-2550`）**：`openForkWithChildren` 仅复制日志 `2..S` 行（重建含 `forked_from: {id, seq}` 的第 1 行）、硬链接只读 `0400` Blob（跨文件系统降级复制）、按 `point.ts_ms` 截断复制子会话并原子重命名发布——完整克隆历史上下文且**零副作用重放、零污染父会话**。
