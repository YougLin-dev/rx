# `rx`（Rust Edition 2024）Day-1 架构蓝图与立项决策指南

> **调研基线**：基于 `vercel-labs/fx` Commit `040dd265e0fb150f95a98e406fa64c4c0ce30b83`（`2026-12-11`）源码级逆向结果（详见 [01-core-boundary-and-loop.md](file:///D:/code/rx/docs/research/fx/01-core-boundary-and-loop.md)、[02-context-tools-and-model-ir.md](file:///D:/code/rx/docs/research/fx/02-context-tools-and-model-ir.md)、[03-safety-subagents-and-testing.md](file:///D:/code/rx/docs/research/fx/03-safety-subagents-and-testing.md)）。
> **定位**：面向 `D:\code\rx`（Rust Edition 2024）开工评审的**可直接拍板与落地的架构设计文档**。

---

## 一、批判性复盘：偷师清单 vs. 避坑清单

### 1.1 最值得 `rx` 直接吸收的 5 个精妙设计（偷师清单）

| # | `fx` 精妙设计（源码锚点） | 解决的真实生产痛点 | 对 `rx` 的直接价值 |
|---|---|---|---|
| **1** | **纯 Sans-IO 决策内核抽离**（`recovery.zig`、`quiesce.zig`、`continuation.zig`、`resend_strategy.zig`、`fold.zig`） | 重试退避、安全让出、中断补齐、崩溃日志折叠是并发 Bug 温床；一旦混入时钟与 IO 就无法穷尽测试 | 用独立纯 Rust crate `rx-state` 承接全部状态机（零异步、零 IO、显式传入 `now_ms`），配合 `proptest` 可在毫秒级跑完百万种故障序列 |
| **2** | **围绕 KV-Cache 不可变前缀构建的上下文几何学**（54 行 `<8 KiB` 基础提示词 + 冻结 `<fx-turn-context>` + 尾载 `<fx-context-update>` + `&lt;` 保留标签防伪转义 + 不可变 `<toolbox>` + `effort_anchor`） | 绝大多数自研 Agent 每轮把当前时间/git 状态/新加载 MCP 工具改写进 System Prompt，静默击穿 90% 缓存命中率，延迟与账单暴涨 5-10× | Day 1 用双通道类型 `PromptLanes { instructions, messages }` 锁死前缀单调性，把所有动态信息以转义尾注形式追加，天然保缓存命中且防注入伪造 |
| **3** | **工具意图屏障 + `continuation` 不变量 + 扁平 IR + `ProviderReplay` 槽**（`orchestrator.zig:14798`、`types.zig:2557-2657`、`tool_call_ids.zig`） | 中途 `Ctrl+C`/崩溃留下悬空 `tool_use` 导致下轮 400 死锁；切模型时 Anthropic/OpenAI/Gemini 加密思考签名与工具 ID 互相打架 | Day 1 在持久化协议中引入 `ToolIntent` 屏障；IR 用“规范字段 + 带 `ProviderAuthorityKey` 的不透明回放槽 + `replay_fallback`”，无损保留各家高阶特性且切模型零崩溃 |
| **4** | **零 LLM 确定性压缩幻觉检查器（`compactor/lint.zig`）+ 绑定推理清零律 + 结果外置存储**（`result_store.zig`） | 纯 LLM 摘要常把失败工具编造成“已完成”或编造路径/数字；大工具输出撑爆上下文；Claude 4.6+/GPT 6+ 绑定推理签名在重写前缀后触发 400 | 压缩后跑纯代码核验（溯源/数字/路径/失败工具矛盾/用户规则原话），给异常标 `[check: ...]` 而非盲信；超阈值输出外置落盘给 handle 按需检索 |
| **5** | **证据引文核验 + 二次复审 + `review_feedback` 防回环的 `auto` 安全审查机制**（`auto_classifier.zig`、`review_policy_template.txt`） | 朴素 LLM 审查器误报率极高（把代码注释当注入），且拦截文案本身会污染下一轮审查形成死循环 | 要求审查器为 `prompt_injection` 提供精确引文并由确定性代码核验（必须在不可信源、不在用户原话、不在动作文本），再经一次独立复审才拦截，且给拦截结果打不可逆标记隔离后续审查 |

### 1.2 `fx` 的明显妥协与复杂度热点（避坑清单——绝不要照搬）

| # | `fx` 的短板与源码证据 | 为什么 `rx` 绝不能照搬 | `rx` 的根治方案 |
|---|---|---|---|
| **1** | **巨型上帝文件 & 65 回调胶水重复装配**（`session_adapter.zig` 26.4kL、`main.zig` 21.6kL、`orchestrator.zig` 18.2kL [单函数 6,465 行]、`tool_host.zig` 16.9kL、`acp/prompt.zig` 11.2kL；TUI/ask/ACP 各自手绑 ~65 回调） | 单个 6,500 行循环函数导致任何修改都伴随极高认知负荷，三端胶水重复必然产生行为分叉 | 把主循环拆为清晰的阶段子模块（`turn_prepare`/`model_step`/`tool_pipeline`/`finalize`），外部一律消费统一的 `mpsc::Sender<AgentEvent>` + 少量细粒度 Trait，严禁超过 1,500 行的单文件 |
| **2** | **进程全局状态泄漏核心**（`io_mod.getIo()` 数千处隐式访问、`close_latch` 全局原子与 `threadlocal`、全局 `RequestRecovery` 侵入式链表、全局 `cancel_marker`） | 无法在同一进程安全并发跑多个隔离 Agent（如测试并发、多会话 ACP 服务、嵌入式 SDK 多租户） | `rx-core` **零 `static` / `thread_local` 业务状态**；所有 IO、时钟、关闭信号均通过 `SessionContext` 与 `CancellationToken` 显式注入 |
| **3** | **TUI 展示逻辑反向渗入核心编排器**（`WorkerEvent::open_model_picker`、`SemanticPresentationSink` 嵌进 `assistant_stream.zig`、`orchestrator` 管视觉分组与字面 `\n`） | 核心与特定终端渲染强耦合，破坏 Headless/ACP/WASM 纯净性 | `rx-core` 只发纯语义 `AgentEvent`（原始 text/reasoning delta、结构化 tool lifecycle、结构化 diff 数据），Markdown/高亮/折行/弹窗全归 `rx-tui` |
| **4** | **POSIX 单边主义（Windows 为二等降级平台）**（`host.zig:284` Windows 无进程控制/无终端、`pathing.zig` 从 `"/"` 走目录、`shell_resolver` 仅认 `bash`/`zsh`、4 处 `AF_UNIX`、无 DPAPI、忽略 Windows `MoveFileExW` 共享冲突与强制锁） | `rx` 开发环境即 Windows，且目标原生跨 Win/macOS/Linux；照搬 POSIX 假设等于直接废掉 Windows 支持 | Day 1 抽象 `ShellBackend`（Win Job Objects + ConPTY + `pwsh` / Unix `setsid` + Subreaper + PTY）、`FsHost`（卷前缀 + `FILE_SHARE_DELETE` + 原子重命名退避）、`crossterm`、独立锁文件与 `keyring` |
| **5** | **`ReadTracker` 建而不用 & 未接线的 `flight_recorder` / 未落地的 `sh.fx` 规范**（`read_tracker.zig` 零写前检查；`flight_recorder` 仅停在 lab；生产跑非标 `libfx/*` 方法） | 既浪费复杂度又漏掉“模型盲改未读文件 / 磁盘已被用户修改”这一高频事故源 | 在 `rx-tools` 中真正落实 `ReadTracker` 写前陈旧性校验；Day 1 直接用 `tracing` 贯通可观测性；ACP 扩展命名一开始就按标准 `_rx/<area>/<action>` 规范化 |
| **6** | **用 25 个外挂 Python/AST 脚本弥补单包可见性缺失**（`scripts/check_boundaries.py` 1,540L + `zig_facts.zig` 1,333L） | Zig 单模块树缺少原生包级单向依赖编译阻断，只能靠 CI 外挂 AST 解析维持洁癖 | Rust Cargo Workspace **自带编译器级强制 DAG 依赖隔离**：`rx-state` 根本不依赖 `tokio`/`rx-tools`，`rx-core` 根本不依赖 `rx-tui`，违规连 `cargo check` 都过不了，无需维护 2,800 行外挂脚本！ |

---

## 二、Zig 自研 vs. Rust 生态复用的分工对照表

`fx` 的 `RULES.md` R6.1 强制“零第三方依赖单静态二进制”，迫使团队手写了正则引擎、PNG/JPEG 缩放、zstd 解压、git config/index 解析、模糊匹配、Unicode 宽度表、SSE 解析、JSON 编解码、TLS 根证书校验等数万行底层轮子。**`rx` 站在 Rust 生态肩膀上，应该把 90% 的工程精力集中在 Coding Agent 核心领域逻辑上，底层基础设施果断复用业界验证的成熟 crate**：

| 子系统 | `fx`（Zig 零依赖）做法 | `rx`（Rust）策略 | 选型理由与注意事项 |
|---|---|---|---|
| **异步运行时与树形取消** | Zig `std.Io` + 手写 `Mutex/Cond` + `waitThroughPulse` + 114 处遗留裸线程 | **复用生态**：`tokio`（宿主层）+ `tokio-util`（`CancellationToken`）+ `futures-core`（核心层） | `rx-core` 仅依赖轻量 `futures-core`/`async_trait` 或 Edition 2024 RPITIT，`tokio` 留在宿主层；`CancellationToken::child_token()` 原生解决父子级联取消 |
| **仓库遍历与 `.gitignore` 解析** | 手写 11 文件 `src/core/indexer/`（~4kL：手写 `git_config`/`git_index`/`wildmatch`/`scan`） | **复用生态**：`ignore` + `globset`（ripgrep 同源引擎）+ 按需 `gix-config`/`gix-index` | `ignore` 本身就是纯 Rust 零子进程实现，原生支持 `.gitignore`/全局排除/并行遍历，免去 4,000 行易错手写解析 |
| **字面量/正则代码搜索** | 手写 `src/core/regex/` + `grep_search.zig` + `unicode_simple_fold.zig` | **复用生态**：`grep-searcher` + `grep-matcher` + `aho-corasick` + `regex` | 与 `ripgrep` 共享线性时间无 ReDoS 引擎与 SIMD 字面量扫描，性能与正确性直接拉满 |
| **JSON 序列化与 Schema** | 手写 `json_decode.zig` (1.8kL) + `writeJsonCompact` + 压缩 `PackedProperty` 池 | **复用生态**：`serde` + `serde_json` + `schemars` | 类型驱动零样板；工具参数直接 `#[derive(Deserialize, JsonSchema)]` 自动生成扁平 Schema（注意禁用生成 `oneOf` 或写 lint 校验） |
| **HTTP / TLS / SSE 流式传输** | 手写 `http_pool`/`net_proxy`/`tls_roots`/`cert_der_check`/`sse.zig` | **复用生态**：`reqwest` (`rustls-tls`) + `eventsource-stream` + `bytes` | 规避自研 TLS/HTTP2/代理/重连坑点；但上层 **Provider 协议适配器与错误密钥脱敏必须自研** |
| **终端原语与字符宽度** | 手写 `termios`/`ioctl`/escape 解析 + 9.1kL `unicode_display_data.zig` | **复用生态**：`crossterm` + `unicode-width` + `unicode-segmentation` + `strip-ansi-escapes`（或自研流式 CR/ANSI 解码） | `crossterm` 原生抹平 Windows Console API 与 Unix `termios` 差异；流式 `\r` 进度条折叠可保留轻量自研解码器 |
| **PTY 与进程树控制** | 手写 Linux `ptmx`/Subreaper + macOS `posix_spawn`/FD64 见证管（无 Windows） | **生态 + 轻量平台封装**：`portable-pty`（ConPTY/Unix PTY）+ `windows-sys`（Win32 Job Objects）+ `nix`/`libc`（Unix `setsid`/Subreaper） | 进程树防孤儿与反竞争停杀是 Agent 命门，需在 `rx-exec` 中精写跨平台 thin wrapper |
| **校验和、哈希、密钥擦除与密钥库** | 手写 CRC32C / SHA-256 封装 / `secret.Wiping` / macOS `osascript` Keychain | **复用生态**：`crc32fast` + `sha2` + `subtle` + `zeroize` + `secrecy` + `keyring` | `zeroize`/`secrecy` 编译期防明文泄露与 Debug 打印；`keyring` 一次覆盖 Win DPAPI / macOS Keychain / Linux Secret Service |
| **可观测性与结构化日志** | 手写 `debug_trace.zig` (1.8kL) + 10 组 `.bss` 诊断环 + 未接线 `flight_recorder` | **复用生态 + 轻量自研**：`tracing` + `tracing-subscriber` + 自研内存失败保留环 `DiagnosticRingLayer` | `tracing` 原生支持 span 关联（`turn_id`/`step_id`/`subagent_id`）与动态 filter，自定义 `Layer` 50 行即可复刻 `fx` 的 `/trace` 零重启诊断快照 |
| **测试基础设施与多宿主绑定** | 手写 `FakeGateway` / `testing_allocator` / `napi_core_main` / `wasm_core_main` | **复用生态**：`insta`（快照）+ `proptest`（属性测试）+ `wiremock`（HTTP Mock）+ `tempfile` + `napi-rs` / `wasm-bindgen` | `proptest` 替代手工穷举状态机路径；`napi-rs`/`wasm-bindgen` 零手工 C ABI 胶水 |
| **核心 Agent 领域逻辑** | `orchestrator`、`recovery`、`quiesce`、`continuation`、`compactor`、`file_mutation`、`permissions`、`auto_classifier`、`subagent`、`session_manager` | **必须精写自研（`rx` 核心壁垒）** | **没有任何现成 crate 能替代**：Agent Loop 不变量、双通道 Prompt/Cache 几何、TOCTOU 原子编辑引擎、双轨 Compaction + 幻觉 Linter、8 阶段权限与引文核验审查器、WAL 折叠存储、跨 Provider 统一 IR 与 ID 投影 |

---

## 三、`rx` 开工前必须拍板的 10 个架构决策矩阵

| # | 决策项 | `fx` 方案 | 备选主流方案 | 各自代价 | 对 `rx` (Rust) 的推荐结论 |
|---|---|---|---|---|---|
| **ADR-01** | **会话状态与持久化存储模型** | Append-only 位置化 CRC32C JSONL WAL + 64 KiB 滚动快照 + `0400` SHA-256 Blob（`session_manager`） | A. **SQLite (WAL 模式)**<br>B. 单文件重写 JSON | JSONL WAL：零重型 C 依赖、极易 `grep`/审计、支持 `O(1)` 撕裂截断，但需自写锁与折叠器；<br>SQLite：自带事务/查询/并发锁，但引入 `libsqlite3` 二进制体积且不便纯文本检视与跨 WASM 复用 | **推荐自研轻量 CRC32C JSONL WAL + 定期快照 + 内容寻址 Blob（类似 `fx` v2）**。原因：纯 Rust（`serde_json` + `crc32fast`）实现仅 ~800 行，天然跨 Native/WASM 共享同一套 `FoldState` 逻辑，崩溃恢复语义极度透明，且可无缝对接外置 Result Store 与 Fork 硬链接 |
| **ADR-02** | **Core 异步形态 vs. Sans-IO 形态** | 命令式多线程阻塞循环 + 抽离 4 个纯 Sans-IO 决策小模块 + 单线程 WASM 靠 50ms 脉冲凑合 | A. **全量 Sans-IO 驱动机**（连主循环也写成纯 `poll` 状态机）<br>B. 全量强耦合 `tokio` 核心 | 全量 Sans-IO：主循环状态爆炸、写工具/流/钩子编排极其痛苦；<br>强耦合 `tokio`：无法编入 WASM，难以确定性测试时钟与取消 | **推荐“双层混合”**：底层纯 Sans-IO crate **`rx-state`**（零 IO/零异步/零时钟：`RecoveryMachine`/`QuiesceMachine`/`ContinuationPolicy`/`ResendStrategy`/`SessionFold`/`WindowPlan`）+ 上层运行时无关异步内核 **`rx-core`**（仅依赖 Trait 与 `CancellationToken`，宿主层才注入 `tokio`） |
| **ADR-03** | **文件编辑协议与安全机制** | 严格精确唯一 `old_string → new_string`（无 `replace_all`、无模糊匹配）+ Prepare-to-Commit 双 SHA-256 TOCTOU；**未强制 `ReadTracker`** | A. **Unified Diff / Patch**（如 Codex `apply_patch`）<br>B. 行号/锚点哈希编辑（hashline）<br>C. 多级模糊匹配回退 | 精确匹配：简单可靠、错误定位清晰，但在批量改名场景略啰嗦；<br>Unified Diff：省 token 但模型极易算错 hunk 行号；<br>模糊匹配：掩盖歧义、有静默改错位置风险 | **推荐 `edit_file` 严格精确匹配为主 + 显式可选 `replace_all: bool`（默认 `false`）+ 补齐 `ReadTracker` 写前陈旧性拦截 + 继承 `fx` 的行投票自愈报错与 TOCTOU 原子落盘**。V0 不做模糊匹配，避免隐蔽误改；保留 `write_file` 全文新建/覆写 |
| **ADR-04** | **Shell 跨平台执行策略** | 深度 POSIX（`setsid`/Linux Subreaper/macOS FD64 见证管 + `bash`/`zsh` 启动快照 + PTY）；Windows 降级不可用 | A. 仅用 `std::process::Command` 简单跑子进程<br>B. 强制依赖外部容器/WSL | 简单 `Command`：必然泄露后台孙进程、卡死交互命令、跨平台行为不一致；<br>强制容器/WSL：破坏本地原生开发体验 | **推荐 `rx-exec` 统一 `ShellBackend` Trait**：<br>- **Windows**：默认 `pwsh`→`powershell`（干净 `-NoProfile` 与用户环境可选）+ **Win32 Job Objects (`KILL_ON_JOB_CLOSE`)** 根治孤儿 + **ConPTY** 交互终端；<br>- **Unix**：`setsid` + 进程组 + Linux Subreaper / macOS 树追踪 + 反竞争 `SIGSTOP→SIGKILL` + PTY；<br>- 全平台统一 `yield_time_ms` 后台化、50/50 头尾预览 + 落盘 handle |
| **ADR-05** | **上下文压缩与防失忆策略** | 双轨（供应商原生压缩块带 `replay_fallback` + 本地结构化 `RFDSO` 账本 + 零 LLM `lint.zig` 幻觉核验 + 4 回合尾部保留 + 外置 16 KiB `result_store`） | A. 纯自由文本 LLM 摘要<br>B. 简单滑动窗口丢弃早期消息 | 滑动窗口：长任务必失忆并违背用户早期约束；<br>纯 LLM 摘要：幻觉频发、丢关键报错与路径 | **V0 落地 16 KiB 工具结果外置 + `read_tool_result` + 80% 阈值结构化分段压缩 + 确定性 `lint` 核验（校验引用的路径/失败状态/用户原话）+ 绑定推理清零律**；V1 补齐供应商原生压缩块 + `replay_fallback` 与 BM25 归档检索 |
| **ADR-06** | **交互式 UI 形态（Inline Scrollback vs. Full-Screen TUI）** | 主对话用**原生行内 Scrollback**（禁用 alt-screen 与鼠标捕获，原生滚动/选中/复制零摩擦），仅审批 diff/全历史弹窗切 alt-screen | **全屏 Alt-Screen Ratatui TUI**（自管滚动条、鼠标滚轮与剪贴板） | 原生 Scrollback：终端拷贝/滚屏手感极佳、退出后历史保留在终端，但需精确维护底部输入框重绘与 resize 重排；<br>全屏 Ratatui：布局/分屏自由度高，但劫持原生滚屏与文本选择体验 | **推荐采用 `fx` 同款的“原生行内 Scrollback + 选择性 Alt-Screen 弹窗（审批 Diff / 全量检查器）”**，底层统一走 `crossterm`（支持 Windows Terminal 原生行内滚动）；且**Day 1 先交付 `rx-cli`（流式 stdout + `--json`/`--stream-events`）与 `rx-acp`，再在完全隔离的 `rx-tui` crate 中构建终端界面** |
| **ADR-07** | **错误分类、恢复与重试模型** | `recovery.zig` 纯状态机（12 类失败、退避预算、401 刷新重放、`resend_strategy` 5 态含 `tool_choice=none` 对账）+ 4 重死循环止损 | 散落在请求循环里的 ad-hoc `for attempt in 0..3` | Ad-hoc 重试极易在半截流/已执行工具后盲目重发，导致重复写文件/重复发消息或死循环烧钱 | **Day 1 锁死三层结构化错误 `AgentError` (`Retryable` / `ModelRecoverable` / `Fatal`) + 纯 `rx-state::RecoveryMachine` + `ResendStrategy` + 3 重死循环止损（畸形参数/重复失败/无进展 Shell）** |
| **ADR-08** | **多宿主暴露协议（CLI / TUI / ACP / SDK）** | 内部 `AgentRuntimeDeps` 65 回调 + 外部 ACP JSON-RPC 2.0（实际混用非标 `libfx/*` 与草稿 `sh.fx`） | A. 为 CLI/IDE/SDK 各写一套私有协议<br>B. **单核事件流 + 标准 ACP 1.0 + 规范扩展 `_rx/*`** | 多套协议造成胶水维护地狱；从头发明私有 RPC 无法接入 Zed/VSCode/T3 等 ACP 生态 | **推荐内核只暴露统一 `AgentHandle` (`submit`/`steer`/`cancel`/`yield` + `Receiver<AgentEvent>`)；外部跨进程/跨语言协议 Day 1 统一标准 ACP JSON-RPC 2.0 + 严格遵循逆向域名规范的 `_rx/*` 能力协商扩展**，N-API/WASM 薄壳复用同一协议适配器 |
| **ADR-09** | **权限审批、安全审查与外部沙箱边界** | 8 阶段 Fail-Closed 准入 + 引文核验 `auto` LLM 审查器 + 仅捕获式 Shell 走 `__fx_runner__`（同步→远程 exec→回传） | A. 仅正则/前缀黑名单<br>B. 全量工具走远端容器 Agent | 仅黑名单易被 Shell 绕过且误拦正常开发；强绑定单一容器方案破坏本地工具体验 | **Day 1 锁死 `PermissionGate` 同步/异步抽象（`ask`/`auto`/`full-access` + Stage 0 硬禁敏感路径 + 持久化会话规则 + 并行批先串行审批）与 `ExecutionBackend` Trait（默认本地，V2 可插拔远程 Sync-Exec 沙箱或容器）**；V1 补齐带确定性引文核验的 `auto` 安全审查器 |
| **ADR-10** | **工具扩展与上下文预算架构（Builtins / MCP / Skills / Hooks）** | ~10 直曝内置工具 + 不可变 `<toolbox>`（32 KiB 上限）按需 `open/search/run` MCP 与 Skills + `fx mcp call` 旁路大输出 | 启动时把所有 MCP 工具全量平铺进 `tools[]` | 接入 3-5 个 MCP Server 即塞进 50-100 个 Schema，模型工具选择准确率断崖下跌且缓存失效 | **Day 1 锁死极简固定直曝工具集（≤12 个，扁平无 `oneOf`，单描述 ≤1 KiB）+ 不可变 `<toolbox>` 延迟加载架构**；V1 接入 MCP 客户端与 Skills 发现；V2 增加 `rx mcp call`（Unix Socket / Windows Named Pipe）上下文旁路桥 |

---

## 四、`rx` Day-1 Rust（Edition 2024）架构蓝图

### 4.1 推荐 Cargo Workspace 拆包结构与无环依赖 DAG

利用 Cargo Workspace 的**编译期强制依赖边界**，把 `fx` 需要 25 个外挂 AST 脚本才能守住的架构洁癖变成 Rust 编译器原生保证：

```text
D:\code\rx\
├── Cargo.toml                  # [workspace] resolver = "3", edition = "2024"
└── crates/
    ├── rx-ir/                  # 零 IO / 零 async：统一 Model IR、Message、ProviderReplay、ToolSpec、AgentEvent/Command、AgentError
    ├── rx-state/               # 纯 Sans-IO（零 IO / 零 async / 零时钟）：RecoveryMachine、QuiesceMachine、ContinuationPolicy、ResendStrategy、SessionFold、ContextWindowPlan、CompactionLint
    ├── rx-session/             # 持久化实现：CRC32C JSONL WAL、快照、内容寻址 Blob、原子锁、Fork、ResultStore
    ├── rx-permissions/         # 权限策略引擎：PermissionRuleSet、Stage 0-7 准入流水线、会话精确规则、Auto SafetyReviewer + 引文核验器
    ├── rx-exec/                # 跨平台执行引擎：ShellBackend（Win Job Objects+ConPTY / Unix setsid+Subreaper+PTY）、ProcessTree、OutputSanitizer、SafeGit
    ├── rx-tools/               # 内置工具集：Read/Glob/Grep(ignore+grep-searcher)、Edit(TOCTOU+ReadTracker+自愈提示)、Write、Shell、Toolbox、ReadToolResult、Subagent
    ├── rx-providers/           # 模型协议适配器：Anthropic Messages、OpenAI Responses/Chat、Gemini、Gateway、SSE、Cross-Provider ToolCallId 投影、密钥擦除
    ├── rx-mcp/                 # MCP 协议客户端（stdio / Streamable HTTP）、能力检索 BM25、受控生命周期
    ├── rx-core/                # 运行时无关 Agent 内核：Orchestrator（分阶段模块）、PromptLanes 装配、Compactor、Subagent 树编排（仅依赖 trait，零 UI / 零 tokio 运行时绑定）
    ├── rx-acp/                 # 标准 ACP JSON-RPC 2.0 协议服务器与 `_rx/*` 能力扩展适配
    ├── rx-tui/                 # crossterm 原生行内 Scrollback 终端 UI + 选择性 Alt-Screen 审批/检视弹窗
    └── rx-cli/                 # 唯一装配根（Composition Root）：tokio 运行时、CLI 参数、`rx ask`、`rx acp`、交互 TUI 启动、`rx doctor`
    # [V2 按需新增] rx-napi (napi-rs) / rx-wasm (wasm-bindgen) / rx-sandbox (远程沙箱 ExecutionBackend)
```

```mermaid
flowchart TB
    IR["rx-ir<br/>(统一 IR / Event / Command / Error<br/>零 IO · 零 async)"]
    STATE["rx-state<br/>(纯 Sans-IO 状态机与规则<br/>零 IO · 零 async · 零时钟)"]

    CORE["rx-core<br/>(Runtime-Agnostic Agent 内核<br/>仅定义 Trait 契约 · 零 UI · 零全局状态)"]

    SESS["rx-session<br/>(CRC32C WAL / Blob / ResultStore)"]
    PERM["rx-permissions<br/>(准入流水线 / 引文核验审查器)"]
    PROV["rx-providers<br/>(Anthropic / OpenAI / Gemini / SSE)"]
    EXEC["rx-exec<br/>(Win Job+ConPTY / Unix setsid+PTY)"]
    TOOLS["rx-tools<br/>(Builtins / TOCTOU Edit / Toolbox)"]
    MCP["rx-mcp<br/>(MCP Client / BM25 检索)"]

    ACP["rx-acp<br/>(ACP JSON-RPC 2.0 Server)"]
    TUI["rx-tui<br/>(crossterm 行内 Scrollback UI)"]
    CLI["rx-cli<br/>(唯一装配根 Composition Root + tokio)"]

    STATE --> IR
    CORE --> IR
    CORE --> STATE

    SESS --> IR
    SESS --> STATE
    PERM --> IR
    PERM --> STATE
    PROV --> IR
    EXEC --> IR
    TOOLS --> IR
    TOOLS --> CORE
    TOOLS --> EXEC
    TOOLS --> PERM
    MCP --> IR

    ACP --> CORE
    TUI --> IR
    TUI --> CORE

    CLI --> CORE
    CLI --> SESS
    CLI --> PERM
    CLI --> PROV
    CLI --> EXEC
    CLI --> TOOLS
    CLI --> MCP
    CLI --> ACP
    CLI --> TUI
```

> **硬性架构禁令（由 Cargo 依赖图物理保证）**：
> 1. `rx-state` 永远不依赖 `tokio`、`reqwest`、`std::fs` 网络/文件系统库或任何外部副作用 crate；
> 2. `rx-core` 永远不依赖 `rx-tui`、`rx-cli`、`rx-acp`、`rx-providers`、`rx-exec` 或 `crossterm`；
> 3. `rx-tui` 永远不直接操作会话存储或修改产品业务状态，只通过 `AgentHandle` 发指令并渲染 `AgentEvent`。

---

### 4.2 核心 Rust Trait / Enum / Struct 接口契约草案（Edition 2024）

以下契约充分利用 Rust 的**代数数据类型（ADT）、Typestate 消费型令牌、密封证明令牌与结构化错误分级**，将 `fx` 靠大量运行时断言和 TLA+ 才能守住的不变量前移到编译期：

```rust
// ============================================================================
// 1. crates/rx-ir — 统一模型 IR、双通道 Prompt、事件流与三层结构化错误
// ============================================================================
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

/// 严格双通道请求体：编译期禁止在 messages 通道混入未承载的 system 指令，保 KV-Cache 前缀单调。
#[derive(Debug, Clone)]
pub struct PromptLanes {
    /// 静态/稳定前缀分段（按 cache_breakpoint 显式切分）
    pub instructions: Vec<SystemSegment>,
    /// 对话消息历史 + 当前回合步骤（不含系统前缀）
    pub messages: Vec<ConversationTurn>,
}

#[derive(Debug, Clone)]
pub struct SystemSegment {
    pub text: String,
    /// 显式提示 Provider 在此段尾打缓存断点（如 Anthropic ephemeral / OpenAI explicit）
    pub cache_breakpoint: bool,
}

/// 用 ADT 强制绑定 tool_use 与 tool_result 成对存在，编译期消除悬空 tool_use！
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConversationTurn {
    User {
        text: String,
        images: Vec<ImageRef>,
        /// 尾载动态上下文注记（<rx-context-update> / <scoped-rules>），严禁改写 system 前缀
        carried_notes: Vec<CarriedNote>,
    },
    AssistantFinal {
        text: String,
        provider_replay: Option<ProviderReplay>,
    },
    /// 一次模型工具调用与必须一一对应的结果集合（非空且 ID 闭环）
    ToolExchange {
        assistant_text: Option<String>,
        provider_replay: Option<ProviderReplay>,
        calls: Vec<ToolCall>,
        /// 仅能通过 ToolBatchResolver 补齐全部 call_id 后构造（含中断/崩溃合成结果）
        results: Vec<ToolResult>,
        /// 尾载动态上下文注记，默认附着在最后一条工具结果末尾
        carried_notes: Vec<CarriedNote>,
    },
    /// 压缩交接锚点（支持供应商原生压缩块 + 跨模型确定性降级文本）
    CompactionHandoff {
        provider_block: Option<ProviderReplay>,
        replay_fallback: String,
    },
}

/// 标识某段 Provider 私有块（Anthropic thinking signature / OpenAI encrypted_content / Gemini thought_signature）
/// 的生成权威，仅当目标 (provider, endpoint_binding, model) 完全一致时原样回放。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAuthorityKey {
    pub provider_id: String,
    pub model: String,
    /// 自定义端点的协议/URL 摘要，防跨端点回放
    pub binding_sha256: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderReplay {
    pub authority: ProviderAuthorityKey,
    /// 不透明有序 JSON 片段（受 4 MiB 上限约束）
    pub opaque_parts_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub raw_arguments_json: String,
    pub provenance: ToolProvenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolProvenance {
    Local,
    ProviderExecuted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    pub call_id: String,
    pub tool_name: String,
    pub status: ToolOutcomeStatus,
    pub content: String,
    /// 超阈值外置结果句柄（供 read_tool_result 检索）
    pub output_handle: Option<String>,
    /// 审查拦截防回环标记：为 true 时后续安全审查器严禁将其视作不可信工具输出
    pub is_review_feedback: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolOutcomeStatus {
    Success,
    Failed,
    Denied,
    ReviewHeld,
    Interrupted,
    UnfinishedOnCrash,
}

/// 上行统一语义事件流（rx-core -> rx-cli / rx-tui / rx-acp / rx-napi，严禁含任何 UI 控件指令）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AgentEvent {
    TurnStarted { session_id: String, turn_id: u64, model: String },
    StepStarted { turn_id: u64, step: u32 },
    ReasoningStarted { turn_id: u64 },
    ReasoningDelta { turn_id: u64, delta: String },
    TextDelta { turn_id: u64, delta: String },
    ToolAdmitting { turn_id: u64, call_id: String, tool_name: String },
    ToolStarted { turn_id: u64, call_id: String, tool_name: String, display_target: String },
    ToolOutputDelta { turn_id: u64, call_id: String, chunk: String },
    ToolFinished { turn_id: u64, call_id: String, status: ToolOutcomeStatus, summary: Option<String> },
    RecoveryStatus { turn_id: u64, attempt: u32, retry_in_ms: Option<u64>, reason: String },
    CompactionStarted { turn_id: u64, reason: CompactionTrigger },
    CompactionFinished { turn_id: u64, before_tokens: u64, after_tokens: u64, lint_warnings: u32 },
    UsageReported { turn_id: u64, usage: Usage },
    TurnEnded { turn_id: u64, stop_reason: StopReason, usage: Usage },
}

/// 三级结构化错误契约：强制调用方区分“可退避重发 / 返给模型自愈 / 立即终止”
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// 瞬态网络/限流/5xx/流中断：交由 rx-state::RecoveryMachine 决定退避与重发策略
    #[error("retryable provider failure ({kind:?}): {message}")]
    Retryable {
        kind: RetryableKind,
        http_status: Option<u16>,
        retry_after: Option<Duration>,
        message: String,
    },
    /// 可返回给 LLM 自愈的业务错误（参数非法、文件编辑未命中、权限被拒、沙箱命令退出非零等）
    #[error("model-recoverable error ({code}): {guidance}")]
    ModelRecoverable {
        code: &'static str,
        guidance: String,
        is_review_feedback: bool,
    },
    /// 致命不可恢复错误（会话锁被抢占、对账违规、崩溃循环、预算耗尽、非法凭据、磁盘损坏）
    #[error("fatal agent error ({kind:?}): {message}")]
    Fatal {
        kind: FatalKind,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryableKind {
    Offline, NetworkReset, StreamStalled, RateLimited, Overloaded, ServerError, UnreadableReply, AuthRefreshable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatalKind {
    Cancelled, SessionLockLost, CrashLoop, RetryBudgetExhausted, DoomLoopHalted,
    ReconciliationViolation, ContextCapacityExceeded, AuthRejected, StorageCorrupt,
}
```

```rust
// ============================================================================
// 2. crates/rx-state — 纯 Sans-IO 状态机与密封证明令牌（零 IO / 零 async）
// ============================================================================
pub enum QuiesceBoundaryKind { Request, Compaction, Other }
pub enum QuiesceDecision { Proceed, Yield }

pub struct QuiesceMachine {
    stop_at_ms: Option<i64>,
    first_request_sent: bool,
}

impl QuiesceMachine {
    pub fn on_boundary(&mut self, now_ms: i64, stop_requested: bool, kind: QuiesceBoundaryKind) -> QuiesceDecision {
        if !matches!(kind, QuiesceBoundaryKind::Request) {
            return QuiesceDecision::Proceed;
        }
        // 不变量：每个 Prompt 首次请求必推进，杜绝零进展死让出
        if !self.first_request_sent {
            self.first_request_sent = true;
            return QuiesceDecision::Proceed;
        }
        if stop_requested || self.stop_at_ms.is_some_and(|t| now_ms >= t) {
            QuiesceDecision::Yield
        } else {
            QuiesceDecision::Proceed
        }
    }
}

/// 密封准入令牌：仅 SessionFold::admit_batch 能构造，编译期禁止绕过校验直接写 WAL！
pub struct AdmittedBatch {
    events: Vec<SessionLogEvent>,
    requires_fsync: bool,
    _seal: (), // 私有字段阻止外部模块伪造
}
```

```rust
// ============================================================================
// 3. crates/rx-core — 运行时无关核心 Trait 契约 & Typestate 防护
// ============================================================================
use futures_core::Stream;
use std::pin::Pin;
use tokio_util::sync::CancellationToken; // 仅使用 tokio-util 的纯 sync 取消树，不绑定 tokio runtime

pub type BoxFuture<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
pub type BoxStream<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + 'a>>;

/// 模型提供方抽象（屏蔽 Anthropic / OpenAI / Gemini / Gateway / 本地模型差异）
pub trait ModelProvider: Send + Sync {
    fn capabilities(&self, model: &str) -> ProviderCapabilities;

    /// 出站投影：校验 ProviderAuthorityKey（不匹配剥离私有块/切换 replay_fallback）+ 跨供应商 ToolCallId 别名映射
    fn build_request(&self, req: &ModelRequest) -> Result<PreparedWireRequest, AgentError>;

    /// 消费预序列化请求体发起流式调用，实时回调 DeliveryCertainty 以便断连精确选策
    fn stream<'a>(
        &'a self,
        prepared: &'a PreparedWireRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<BoxStream<'a, Result<StreamDelta, AgentError>>, AgentError>>;
}

/// 工具契约：显式声明并发安全级别与读写边界，消除核心层硬编码工具名
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConcurrencyClass {
    /// 纯只读无副作用（auto/yolo 下可前缀批并发）
    ReadOnlyParallel,
    /// 按目标键隔离并行（如不同 name 的 Subagent）
    KeyedParallel,
    /// 严格串行栅栏（文件写、Shell、MCP）
    ExclusiveSerial,
}

pub trait Tool: Send + Sync {
    fn spec(&self) -> &ToolSpec;
    fn concurrency_class(&self, args: &serde_json::Value) -> ConcurrencyClass;
    /// 静态参数预检（允许 tool_repair 在进入权限系统前做有界校验与修复）
    fn validate(&self, args: &serde_json::Value) -> Result<ValidatedArgs, AgentError>;
    fn execute<'a>(
        &'a self,
        ctx: &'a ToolExecContext,
        args: ValidatedArgs,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<ToolExecOutput, AgentError>>;
}

/// Typestate 文件修改护栏：编译期强制 Prepare(校验 inode + preimage SHA-256) -> Commit(二次校验 + 原子替换)
pub struct PreparedMutation {
    target: CanonicalFileIdentity, // (volume/device, file_id/inode, path)
    preimage_sha256: Option<[u8; 32]>,
    proposed_bytes: Vec<u8>,
    diff_preview: String,
}

/// 跨平台文件系统与 Shell 执行反转接口（支持本地、虚拟测试沙箱、远程同步沙箱无缝切换）
pub trait FsHost: Send + Sync {
    fn read_bounded(&self, path: &std::path::Path, max_bytes: usize) -> Result<ReadSnapshot, FsError>;
    fn prepare_mutation(&self, req: &MutationRequest) -> Result<PreparedMutation, AgentError>;
    /// 按值消费 PreparedMutation，防止单次审批凭证被重放提交两次！
    fn commit_mutation(&self, prepared: PreparedMutation, cancel: &CancellationToken) -> Result<CommittedMutation, AgentError>;
}

pub trait ShellBackend: Send + Sync {
    fn placement(&self) -> ExecutionPlacement; // Local | RemoteSandbox | IsolatedSandbox | HostVirtual
    fn run_captured<'a>(
        &'a self,
        req: CommandRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<CommandHandle, AgentError>>;
    fn interact<'a>(&'a self, session_id: &str, input: Option<String>, wait: Duration) -> BoxFuture<'a, Result<CommandSnapshot, AgentError>>;
    fn stop<'a>(&'a self, session_id: &str, force: bool) -> BoxFuture<'a, Result<(), AgentError>>;
}

pub trait Clock: Send + Sync {
    fn now_wall_ms(&self) -> i64;
    fn now_monotonic_ms(&self) -> u64;
    fn sleep(&self, d: Duration, cancel: CancellationToken) -> BoxFuture<'static, bool>;
}

/// 聚合宿主服务：零全局单例，一切副作用由外部装配根显式注入
pub trait RuntimeHost: Send + Sync {
    fn fs(&self) -> &dyn FsHost;
    fn shell(&self) -> &dyn ShellBackend;
    fn clock(&self) -> &dyn Clock;
    fn events(&self) -> &dyn EventSink;
}

/// 权限闸门与人工/父级审批器（Fail-Closed）
pub trait PermissionGate: Send + Sync {
    fn admit<'a>(
        &'a self,
        action: &'a ActionDescriptor,
        context: &'a TrustedReviewContext,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, PermissionVerdict>;
}

pub trait SafetyReviewer: Send + Sync {
    fn review<'a>(
        &'a self,
        packet: &'a ReviewPacket,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, ReviewOutcome>;
}

/// 上下文与压缩策略抽象
pub trait ContextPolicy: Send + Sync {
    fn assemble_lanes(&self, state: &SessionView, dynamic_delta: Option<CarriedNote>) -> PromptLanes;
    fn should_compact(&self, estimated_input_tokens: u64, caps: &ProviderCapabilities) -> Option<CompactionTrigger>;
}

/// 持久会话存储抽象（本地 WAL / 宿主 Journal / 内存测试存储统一门面）
pub trait SessionStore: Send + Sync {
    fn confirm_writer_lease(&self) -> Result<(), AgentError>;
    /// 唯一写入口：仅接受经 rx-state 校验后的 AdmittedBatch
    fn append(&self, batch: AdmittedBatch) -> BoxFuture<'_, Result<LogPosition, AgentError>>;
    fn flush_barrier(&self) -> BoxFuture<'_, Result<(), AgentError>>;
    fn store_large_result(&self, tool: &str, call_id: &str, bytes: &[u8]) -> BoxFuture<'_, Result<StoredResultRef, AgentError>>;
}

/// 单回合一次性终结 Typestate 守卫：按值消费 self，编译期杜绝双提交/漏终结！
pub struct OpenTurnGuard {
    turn_id: u64,
    settled: bool,
}

impl OpenTurnGuard {
    pub async fn commit(mut self, store: &dyn SessionStore, reply: FinalReply) -> Result<(), AgentError> {
        self.settled = true;
        // 1. 落盘 delivering_response 检查点 -> 2. 写入 turn_committed (fsync)
        todo!()
    }
    pub async fn interrupt(mut self, store: &dyn SessionStore, reason: InterruptReason) -> Result<(), AgentError> {
        self.settled = true;
        todo!()
    }
    pub async fn yield_turn(mut self, store: &dyn SessionStore) -> Result<(), AgentError> {
        self.settled = true;
        todo!()
    }
}

impl Drop for OpenTurnGuard {
    fn drop(&mut self) {
        debug_assert!(self.settled, "OpenTurnGuard dropped without settling turn {}", self.turn_id);
    }
}
```

---

### 4.3 V0 → V1 → V2 演进路线图

| 阶段 | 核心交付目标 | 必须在该阶段锁死的边界（错则后期推倒重来） | 刻意推迟项 |
|---|---|---|---|
| **V0：铁打地基（Headless MVP）** | • Workspace 拆包落定（`rx-ir`/`rx-state`/`rx-core`/`rx-session`/`rx-providers`/`rx-exec`/`rx-tools`/`rx-permissions`/`rx-cli`）<br>• 2 家核心 Provider（Anthropic Messages + OpenAI Responses）含完整 SSE、Thinking/Encrypted Replay 与 `tool_call_ids` 投影<br>• 极简 7 工具（`read_file`/`glob_files`/`grep_files`/`edit_file`/`write_file`/`shell`/`read_tool_result`）<br>• 跨平台 `rx-exec`（Win Job Objects + `pwsh` / Unix `setsid` + 反竞争杀树）<br>• `rx ask` + `--json` / `--stream-events` + 本地 CRC32C WAL + 中断/崩溃恢复 + 16 KiB 外置结果存储<br>• 确定性 `FakeProvider` 回路测试 + `proptest` 状态机测试 | **Day 1 不可妥协的 6 根支柱**：<br>1. `rx-state` 零 IO 纯度 & `rx-core` 零 UI/零全局单例；<br>2. `PromptLanes` 不可变缓存前缀 + 尾载增量 + `&lt;` 防注入转义；<br>3. `ToolExchange` 配对不变量 + `tool_intent` 屏障 + `OpenTurnGuard` 一次性终结；<br>4. 跨平台 `FsHost`（卷前缀/inode/TOCTOU/`ReadTracker`/`FILE_SHARE_DELETE`）与 `ShellBackend`；<br>5. 3 层 `AgentError` + `PermissionGate` 串行准入边界；<br>6. `tracing` 关联 `turn_id`/`step_id` | 暂不做 TUI、暂不做 MCP、暂不做 Subagent、暂不做远程沙箱、暂不做自动 LLM 安全审查器 |
| **V1：生产主力（Interactive & Context）** | • `rx-tui`（`crossterm` 原生行内 Scrollback + 选择性 Alt-Screen 审批 Diff 弹窗）与 `rx-acp`（标准 ACP JSON-RPC 2.0 + `_rx/*` 扩展）<br>• 双轨 Compaction（结构化账本 + 确定性 `CompactionLint` + 供应商原生压缩块 + 绑定推理清零律）<br>• `AGENTS.md`（兼可选兼容配置）层次加载与嵌套提醒<br>• `auto` 模式安全审查器（含确定性引文核验 + 二次复审 + `review_feedback` 防回环）<br>• `rx-mcp` 客户端 + 不可变 `<toolbox>` 延迟发现 + Skills 加载<br>• `/trace` 零重启诊断导出 + `rx doctor` + 信号安全崩溃日志 + `keyring` 密钥库 | • ACP 协议扩展从第一天严格遵循 `_rx/` 命名与能力协商<br>• `<toolbox>` 永不改写系统 `tools[]` 数组<br>• 交互 PTY（Windows ConPTY / Unix PTY）与写租约 | 暂不做分布式 Serverless Durable Lease、暂不做 N-API/WASM 绑定、暂不做远程同步沙箱 |
| **V2：多 Agent、沙箱与嵌入式生态** | • Subagent 异步邮箱（深度硬封顶 + 权限单调衰减 + 审批冒泡 + `CancellationToken` 树级联回收与 `ParentOutlivesChildren`）<br>• 可插拔远程 `ExecutionBackend`（Sync → Remote Exec → Bring-Back 含三方冲突与永不删本地保证）<br>• `rx mcp call` 旁路大输出桥（Unix Socket / Windows Named Pipe）<br>• `rx-napi`（`napi-rs`）与 `rx-wasm`（`wasm-bindgen`）嵌入式 SDK + Lease-Chained Durable Runner<br>• 后台 Claude Cache Warmer + 关键状态机模型检验 / 模糊测试（`cargo-fuzz`） | • Subagent 绝对不持有超过父级的权限/工具集<br>• 远程沙箱强制不可降级底线与 `AdmissionFingerprint` 绑定 | — |

---

## 五、生产级边界条件与不变量检查表（Edge Cases Checklist）

以下清单可直接作为 `rx` 集成测试与代码评审的**门禁验收基准**（标记 `[来自 fx 实证]` 为 `fx` 源码已防御的坑，标记 `[rx 必须补齐]` 为 `fx` 尚存缺口而 `rx` 需补强的坑）：

### A. 状态机、历史完整性与崩溃恢复
- [ ] **[来自 fx 实证]** 任意时刻 `kill -9`（工具执行前、工具执行中、模型流一半、提交前），重启恢复后历史中**绝不出现悬空 `tool_use`**；未完成工具统一合成 `UnfinishedOnCrash` 提示而非盲目重跑副作用。
- [ ] **[来自 fx 实证]** 终端回复已生成但在提交前崩溃时，通过 `.delivering_response` 检查点直接投递已保存回复，不重复调用 LLM。
- [ ] **[来自 fx 实证]** SSE 流断连且工具执行状态不确定时，强制以 `tool_choice = none` 发起对账请求；若模型违规仍发起工具调用，立即终止回合。
- [ ] **[来自 fx 实证]** `finish_reason == length` 截断回复时，绝不将半截 JSON 参数的工具调用送入执行器或持久化为有效调用。
- [ ] **[来自 fx 实证]** 重启恢复发现连续崩溃循环（`stopsTurn(crashes)`），在零模型调用下直接止损。
- [ ] **[来自 fx 实证]** `OpenTurnGuard` 保证每回合至多一次终结记录（commit / interrupt / yield），绝不出现双提交。
- [ ] **[来自 fx 实证]** `QuiesceMachine` 保证每个 Prompt 的首次模型请求必发出（永不零进展让出），压缩与重试等待期间绝不让出。
- [ ] **[来自 fx 实证]** WAL 尾部撕裂行自动截断愈合，非尾部校验失败或更高版本格式只读降级，绝不破坏用户历史文件。

### B. 上下文、Prompt Cache 与 Compaction
- [ ] **[来自 fx 实证]** 运行中日期跨天、切换 git 分支、修改权限模式、加载新 Skill/MCP 时，系统前缀字节保持 100% 不变（测试断言 `expectPromptExtends`），变更全部通过尾载注记下发。
- [ ] **[来自 fx 实证]** 工具输出或恶意文件中包含伪造的 `<rx-context-update>` / `<scoped-rules>` 标签时，必经 `&lt;` 转义，`edit_file` 匹配时提供受控反转义回退。
- [ ] **[来自 fx 实证]** 图片 Base64 字节绝不计入文本 `bytes/4` Token 估算；413/上下文溢出前先按最旧优先缩图/减图，再走一次性压缩重试。
- [ ] **[来自 fx 实证]** 本地压缩若重写历史前缀且当前模型属绑定推理签名族（如 Claude ≥ 4.6 / GPT ≥ 6.0），强制 `kept_turns = 0` 绝不悬空旧签名；供应商原生压缩块必带确定性 `replay_fallback`。
- [ ] **[来自 fx 实证]** 压缩结果必须通过确定性 `CompactionLint` 核验（无凭空路径/数字、无把失败工具写成成功、用户 `R` 规则保留原话）。
- [ ] **[来自 fx 实证]** 中途切换模型/供应商时：剥离不匹配 `ProviderAuthorityKey` 的私有推理块；出站非便携 Tool Call ID 自动确定性别名化；切入 Gemini 自动补 `skip_thought_signature_validator`；推理强度沿 `effort_ladder` 向下吸附不覆写用户偏好。

### C. 工具人体工学、安全与跨平台（Windows + Unix）
- [ ] **[rx 必须补齐]** **`ReadTracker` 写前校验**：对已存在文件执行 `edit_file`/`write_file` 前，若本会话从未读取过或磁盘 `(mtime, size, sha256)` 相对上次读取已变化，必须明确拒绝并提示重新读取，防止覆盖用户并发改动。
- [ ] **[来自 fx 实证]** **Prepare-to-Commit TOCTOU 闭环**：打开文件拒绝 symlink 与 FIFO；提交前核验父目录链与磁盘原像 SHA-256；经同目录临时文件 `fsync` + 原子重命名替换。
- [ ] **[rx 必须补齐]** **Windows 原子替换与路径防御**：所有己方读句柄带 `FILE_SHARE_READ|WRITE|DELETE`；`MoveFileExW` 遇 `ERROR_SHARING_VIOLATION` 做有界退避重试；正确解析盘符 `C:\` / `\\?\` / UNC 路径、NTFS 大小写规范化与保留设备名（`CON`/`NUL`/`AUX`），且绝不假设 `0o400` 文件可被直接重命名。
- [ ] **[rx 必须补齐]** **Windows 进程树与终端原生支持**：Windows 用 Job Objects（`KILL_ON_JOB_CLOSE`）+ ConPTY + `pwsh` 词法解析器；Unix 保持 `setsid` + Subreaper/树追踪 + `SIGSTOP` 父先于子、`SIGKILL` 子先于父的反竞争停杀 + PID 启动时间防复用校验。
- [ ] **[来自 fx 实证]** **读权限侧信道防护**：当路径对 `read_file` 需要审批/被拒时，`edit_file` 失败报错严禁夹带文件源码片段。
- [ ] **[来自 fx 实证]** **Shell 截断与清洗**：超限输出保留 50% 头 + 50% 尾并全量落盘返回 handle；流式剥离 ANSI 转义、折叠裸 `\r` 进度条、转义 C0/C1/非法 UTF-8；防止任何终端转义序列穿透渲染到用户屏幕。
- [ ] **[来自 fx 实证]** **密钥零泄露**：所有错误体在截断前同时掩码原始密钥与 JSON `\uXXXX` 转义密钥；内存凭证使用 `zeroize`/`secrecy`，绝不进入日志、追踪、诊断快照、子进程 argv 或保存会话。
- [ ] **[来自 fx 实证]** **权限、沙箱与 Subagent 防提权**：即使 `full-access` 也硬禁改写信任清单等敏感控制文件；并行工具批先串行过审再并发执行；子 Agent 权限单调衰减、只继承 `.deny` 不继承 `.allow`、叶节点硬删 `subagent` 工具、关闭时先取消全树并逆序回收所有子任务后再关父会话存储（`ParentOutlivesChildren`）。
- [ ] **[rx 必须补齐]** **确定性零 Sleep 测试纪律**：测试禁止裸 `tokio::time::sleep` 等待状态收敛，一律注入可控 `Clock` 与显式信号量/Barrier；高风险状态机全覆盖 `proptest` 与 `insta` 线协议快照。
