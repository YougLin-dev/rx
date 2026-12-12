# `rx`（Rust Edition 2024）最终架构裁决与全量技术选型蓝图

> **状态**：**Final Architecture Decision（可直接开工 V0）**
> **基准提交**：`D:\code\rx` HEAD `dfc0a3c8ee851f65a2ce2d3d87c15c594ac17385`
> **取代/升级对象**：[04-rx-rust-architecture-blueprint.md](file:///D:/code/rx/docs/research/fx/04-rx-rust-architecture-blueprint.md)（原草案经 6 路独立审查一致判定 `REVISE_MAJOR`）
> **评审来源**：2× Gemini 4 Neon（`xhigh`）、2× Step 5（`xhigh`）、2× DeepSeek V4.1 Flash Fast（1× `xhigh` + 1× `low`）共 **6 份字面一致提示词的完全独立只读审查报告** 交叉验证合成
> **实证基线**：本机 `rustc 1.99.1`（`x86_64-pc-windows-msvc` + `wasm32-unknown-unknown`）与 2026 年底 crates.io 真实最新稳定版本及特性实测核验

---

## 一、6 路独立交叉审查综合结论（Cross-Validation Synthesis）

### 1.1 评审总览与一致性共识

| 审查子代理 | 模型配置 | 裁决 Verdict | 阻塞级发现规模 | 核心独特贡献 |
|---|---|---|---|---|
| **Neon #1** | `gemini-4-neon` (`xhigh`) | `REVISE_MAJOR` | 6 Critical / 8 High | 发现 `crc32fast` 实为 IEEE 而非 CRC32C；提出 `MaybeSend`/`MaybeSync` 兼容 WASM；提出 `ProviderAuthorityKey` 强绑定与 `ReadProof` 能力证明 |
| **Neon #2** | `gemini-4-neon` (`xhigh`) | `REVISE_MAJOR` | 7 Critical / 6 High / 5 Medium | 提出带单调 `CancelReason` 的零 `tokio` 取消树；提出原子多处替换 `edit_file(path, edits[])`；揭露 `OpenTurnGuard` 取消安全与 `debug_assert!` 双重 panic 陷阱 |
| **Step 5 #1** | `stepfun/step-5[1m]` (`xhigh`) | `REVISE_MAJOR` | 10 Critical / 12 High | 深挖本地 OS 沙箱边界（Windows Low Integrity 不拦读，必须 AppContainer + Job）；指出 `fx` Stage 6 Fail-Open 缺陷；提出 `DeliveryCertainty`/`AttemptEvidence` |
| **Step 5 #2** | `stepfun/step-5[1m]` (`xhigh`) | `REVISE_MAJOR` | 8 Critical / 14 High | 提出两阶段 `SessionFold::plan_batch`→`store.append`→`commit_applied` 彻底消除内存/磁盘脑裂；提出 `xtask check-arch` 门禁与 V0 零空壳 crate 务实拆分 |
| **DeepSeek V4.1 #1** | `deepseek-v4.1-flash-fast[1m]` (`xhigh`) | `REVISE_MAJOR` | 6 Critical / 18 High | 提出 `BoxFuture<'static, T>` + Owned/`Arc` 参数根治 `select!`/spawn 生命周期冲突；提出 `loom` 验证自定义取消树；剖析 Worktree 脏树与非 Git 仓库退路 |
| **DeepSeek V4.1 #2** | `deepseek-v4.1-flash-fast[1m]` (`low`) | `REVISE_MAJOR` | 15 Critical / 16 High | 提出封闭 3 阶段 **`Tool::plan → PermissionGate::admit(&ToolPlan) → ApprovalTicket → Tool::apply`** 协议；提出 typestate `Conversation`/`PendingTools`；提出按模型族自适应 `edit_file`/`apply_patch`；提出可重试 `OpenTurnGuard -> Result<_, (_, Self)>` 与 `HttpTransport` 抽象 |

---

### 1.2 6/6 全票一致确认的原蓝图致命缺陷与根治方案

以下 **10 项结构性缺陷** 获 **6/6 独立审查全票指认**，本蓝图已全部彻底修正：

| # | 原蓝图硬伤（锚点） | 为什么必然导致返工或生产事故 | 最终拍板根治方案 |
|---|---|---|---|
| **1** | **Workspace DAG 与 Trait 归属矛盾**（`04:79-142, 359-479`） | Trait 定义在 `rx-core`，但 DAG 声称适配器不依赖 `rx-core`；Rust 孤儿规则/编译图直接矛盾，且根 `Cargo.toml` 仍是单包 | 拆出零 IO/零 `tokio` 契约叶子 **`rx-api`**；`rx-core` 与全部适配器平行依赖 `rx-api`；根 `Cargo.toml` 升级为虚拟 `[workspace]`（`resolver = "3"`） |
| **2** | **仅靠 Cargo DAG 无法保证纯核无 IO/无全局态**（`04:29, 74`） | `std::fs`/`std::net`/`SystemTime`/`static`/`thread_local!` 全在 `std` 中，不加约束就能编译通过 | `rx-ir` 与 `rx-state` 强制 **`#![no_std]` + `extern crate alloc`**；除 `rx-platform` 外全部 crate **`#![forbid(unsafe_code)]`**；增加 `clippy.toml` `disallowed-methods`、`xtask check-arch` 与 CI `wasm32-unknown-unknown` 编译门禁 |
| **3** | **ADR-01 自研 CRC32C JSONL WAL 裁决失误**（`04:46, 55-57`） | 原文错选 IEEE `crc32fast`；严重低估复杂度（`fx` 实为 >5,100L+26kL+TLA+）；`fx` WASM 也并未复用 JSONL WAL；Windows 强制锁/`0400` 只读改名/无 FTS 索引痛点极重 | **全面改用 SQLite WAL（`rusqlite 0.43` `bundled` + FTS5 trigram）作为唯一 durable SoT + BLAKE3 内容寻址外置 Blob（`0600` 非 `0400`）**；`rx export --format jsonl` 作为审计导出格式；WASM/Native 共享 `rx-state::SessionFold` 与 `rx-api::SessionStore` |
| **4** | **`ConversationTurn` ADT 无法表达真实线协议且配对未在类型层闭合**（`04:179-260`） | `pub enum` 字段公开无编译期配对保障；丢失有序块（Thinking/Text/LocalTool/ServerTool）；不支持多模态 `ToolResult`（图片/Blob）与流中断半截回复 | 升级为有序 `AssistantStep { parts: Vec<AssistantPart>, replay, usage, completion }` + `WireTurn` + 多模态 `ContentPart` + **Typestate `Conversation` / `PendingTools`** + 出站 `ProjectionValidator` |
| **5** | **`OpenTurnGuard` 取消不安全且存在内存/磁盘脑裂**（`04:481-507`） | `settled = true` 在 `.await` 前静默吞取消/IO 错；在 `.await` 后会触发 `debug_assert!` 双重 panic 且在 release 消失；按值消费无法重试 | 采用**两阶段 `SessionFold::plan_batch` → `store.append` → `fold.commit_applied`** + **失败返还 `Self` 的 `OpenTurnGuard`** + 数据库 `(session_id, turn_id)` 唯一终态幂等约束 + 非 panic `Drop` 写错误日志并置会话毒化标记 |
| **6** | **缺失 `plan → approve → apply` 闭环与本地 OS 内核沙箱**（`04:65, 394-456`） | 审批时看不到真实 diff/规范化命令，且无单次消费票据防 TOCTOU；权限闸门挡不住 `build.rs`/`postinstall`/`.git/hooks`/env 注入；`fx` Stage 6 属 Fail-Open | 强制 3 阶段 **`Tool::plan → PermissionGate::admit(&ToolPlan) → ApprovalTicket → Tool::apply`**；Day-1 引入 `SandboxPolicy` + OS 内核沙箱（Linux Landlock+seccomp / macOS Seatbelt / Windows AppContainer+Job）；LLM `auto` 审查器**只能升级或拒绝（Escalate/Deny-Only）**，永不降级确定性规则 |
| **7** | **ADR-06 手写 `crossterm` 行内渲染器性价比极差**（`04:62, 90`） | 需自行维护 15k–25k 行细胞网格、CJK/Emoji ZWJ、Windows Terminal resize 重排与多行编辑，而全屏 TUI 又会破坏原生 scrollback/复制 | **改用 `ratatui 0.30`（`Viewport::Inline` + `scrolling-regions` + 动态行高 `insert_before`）+ 选择性 Alt-Screen 弹窗（Diff/审批/检索）** + 自研 ~350 行 Grapheme 级 `ComposerWidget` + `crossterm 0.29`（Windows 强制过滤 `KeyEventKind::Press`） |
| **8** | **Windows 进程与 PTY 错选 `portable-pty`**（`04:45, 60, 548`） | `portable-pty` 无法在 `CreateProcess` 阶段原子入 Job（存在孙进程逃逸窗口），且存在 ConPTY 关闭/排空死锁 | **丢弃 `portable-pty`**；在 `rx-platform` 用 `windows-sys` 直封 `CreateJobObjectW`（`KILL_ON_JOB_CLOSE`）+ **`PROC_THREAD_ATTRIBUTE_JOB_LIST`** + `CREATE_SUSPENDED`；非交互命令走匿名管道（不走 ConPTY 防硬换行与 VT 噪音），仅 `tty=true` 启用 ConPTY；`pwsh`→`powershell` `-EncodedCommand` UTF-8；流式 **`vte 0.15`** 清洗 |
| **9** | **4.2 契约存在直接编译错误与状态机活性 Bug**（`04:323-507`） | 30+ 类型未定义、`AdmittedBatch` 字段跨 crate 不可读、多处借用生命周期缺失、`FsHost` 同步阻塞异步运行时、`QuiesceMachine` 跨 Prompt 不复位、`Cancelled` 归入 `FatalKind` | 完整闭合 `rx-ir`/`rx-state`/`rx-api` 类型宇宙；全边界 Trait 采用 `BoxFuture<'static>` + `MaybeSend`；`FsHost` 异步化并携带父目录链/暂存文件；修复 `QuiesceMachine` 跨 Prompt 与发包前失败回滚；分离 `TurnOutcome` 与 `AgentFault` |
| **10** | **Prompt Cache、Token 估算、企业 TLS、无头密钥与 MCP 信任模型缺失** | `cache_breakpoint: bool` 无法表达四家 Cache 几何；`bytes/4` 误估中文与图片；`aws-lc-rs` 阻塞 Windows 无 CMake 构建；无头 `keyring` 易退化为明文；MCP 描述进系统提示即 Prompt Injection | `PromptPlan`（不可变 `PrefixChain` + `CachePlan` + 冻结 `ToolCatalogSnapshot`）；`tiktoken-rs` + EWMA + `count_tokens`；`reqwest 0.13`（`rustls-no-provider` + `ring` = OS 原生 `rustls-platform-verifier` + Windows 零 CMake）；`CredentialStore` 链禁默认明文；`rmcp 3.12` + `agent-client-protocol 3.6` + MCP 描述绝不进入系统前缀 |

---

### 1.3 8 大核心架构分歧点最终裁决（Best-of-the-Best Arbitration）

| # | 分歧议题 | 6 路评审立场分布 | 最终唯一裁决（取长补短的最优解） | 裁决依据 |
|---|---|---|---|---|
| **D1** | **文件编辑协议** | Step5×2 & Neon#1：同时暴露 `edit_file` + `apply_patch`；Neon#2：仅多 hunk `edit_file(edits[])`；DS41#1：仅单次 `edit_file`；DS41#2：按模型族二选一 | **统一底层 `MutationEngine` + 按模型族自适应暴露（同一模型永不同时暴露两种）**：<br>• Claude/Gemini/DeepSeek/Qwen → 原子多编辑 **`edit_file(path, edits: NonEmptyVec<EditOp>, replace_all)`**（精确匹配 + 唯一受控 LF↔CRLF 回退，保留 BOM/EOL）<br>• OpenAI GPT-5/Codex → 上下文锚定 **`apply_patch`**（无行号、多文件/多 hunk）<br>• 统一生成 `ToolPlan::Mutation`，淘汰 Hashline 与模糊匹配 | 顺应各家前沿模型 RL 训练分布、原子多处修改消减往返轮次、杜绝同会话双编辑工具引起的 Schema 膨胀与工具选择混乱 |
| **D2** | **取消原语** | Step5×2 & DS41#2：`tokio-util` (`sync`)；Neon×2 & DS41#1：自研零 `tokio` `CancelToken` | **在 `rx-api` 自研 ~140 行零 `tokio` `CancelToken`**（`AtomicU8` + `Weak` 子树防泄漏 + 单调 **`CancelReason`** + `loom` 并发模型验证） | 彻底切断 `rx-ir`/`rx-state`/`rx-api`/`rx-core` 与 `tokio` 家族的一切传递依赖，同时原生承载 `UserAbort`/`Timeout`/`BudgetExhausted`/`Shutdown` 等取消语义 |
| **D3** | **异步 Trait 风格与 WASM 兼容** | Neon#2：`#[async_trait]`；Step5×2 & DS41#2：`BoxFuture<'a>`；DS41#1：`BoxFuture<'static>`；Neon#1：条件 `MaybeSend` | **手写 `BoxFuture<'static, T>` / `BoxStream<'static, T>` + Owned/`Arc` 入参 + 条件 `MaybeSend`/`MaybeSync`**（Native `+ Send`，`wasm32` 无 `Send`）；内部静态 Trait 用 Edition 2024 原生 RPITIT；**禁用 `async-trait`** | 消除 `select!`/`JoinSet`/N-API/WASM 借用生命周期冲突，消除 proc-macro 隐式约束，一套代码无缝过 `wasm32-unknown-unknown` 编译 |
| **D4** | **Workspace Crate 颗粒度与 `unsafe` 隔离** | Step5#2：V0 10 crate；Neon#1：11；Neon#2：13；DS41#1：14；DS41#2：15+1 | **总计 15 生产 crate + `rx-testkit` + `xtask`（分期落地，V0 零空壳：V0 11 生产 crate，V1 新增 `rx-mcp`/`rx-hooks`/`rx-acp`/`rx-tui`）**；将全部 OS 级 `unsafe` 系统调用唯一收口进 **`rx-platform`**（含 `fs`/`exec`/`sandbox`/`secrets`/`clock`），其余 14 个生产 crate 全部 `#![forbid(unsafe_code)]` | 兼顾零编译浪费、严格单向 DAG、`rx-tools` 零耦合 `rx-core`，并把 `unsafe` 审计面压缩到单一平台封装箱 |
| **D5** | **本地 OS 沙箱落地节奏** | Step5#1/Neon×2：V0 即上基线；Step5#2/DS41×2：Day-1 契约、V0 严格 `Ask`、V1 落核 | **Day-1 契约 + 分期 Fail-Closed 强门禁**：<br>• **V0**：`SandboxPolicy`/`ExecutionPlacement`/`WorktreeTrust`/env allowlist/Stage 0 硬禁/Win Job/Unix supervisor 全到位；交互默认 `Ask`、无头默认 `Deny`；请求 `Enforced` 沙箱而当前 OS 未启用时直接返回 `SandboxUnavailable`（绝不静默放行）<br>• **V1**：Linux `landlock 0.4`+`seccompiler 0.5`、macOS Seatbelt SBPL 默认启用；Windows 落地 **AppContainer + Job** 作为 `Enforced` 沙箱（开启 Windows `auto`/不可信仓库的前置门禁）<br>• **V2**：远程容器/WSL2/微虚机 `ExecutionBackend` | 既保证 V0 不被 Windows AppContainer 细节卡死，又确保任意阶段 100% Fail-Closed，绝不出现“假沙箱”安全错觉 |
| **D6** | **Subagent 写隔离** | 5/6 强推 Git Worktree；DS41#1 警示非 Git/未跟踪文件/构建缓存与脏树问题 | **三模式显式隔离 `SubagentIsolation`**：<br>1. `ReadOnly`（默认）：共享工作区 + 只读工具集 + OS 只读沙箱，任意并行<br>2. `WorktreeIsolated`（Git 仓库并行可写默认）：独立 `git worktree` + seed 父级未提交 diff 与有界非忽略未跟踪文件 + 禁 `push/branch -f` + 完成后提交补丁由父审合并<br>3. `SerialWorkspaceLease`（非 Git/子模块复杂/seed 失败显式退路）：互斥租约串行写<br>配套全局原子 `BudgetLedger` + `wait` `select!` 审批冒泡防死锁 | 吸收 Worktree 的高并行吞吐，同时封死脏工作区丢失与非 Git 目录崩溃边缘场景 |
| **D7** | **V0 模型协议覆盖** | Step5×2：Anthropic + OpenAI Responses；Neon#1/DS41×2：加 OpenAI Chat Completions | **V0 同步落地 3 套线协议**：Anthropic Messages + OpenAI Responses（`store: false`）+ **OpenAI Chat Completions**（首日直通 DeepSeek [出站自动剥离 `reasoning_content`]、Qwen、OpenRouter、Ollama、vLLM、企业网关）；**V1 接入 Google Gemini GenerateContent** | 仅增加 ~350 行纯无状态编解码器，立刻覆盖全球 95% 主流闭源与开源模型生态 |
| **D8** | **内部哈希算法与 Compaction 策略** | SHA-256 vs BLAKE3；V0 确定性 vs LLM 摘要 vs 原生压缩 + Cache Warmer | • 哈希：**全链路内部哈希统一 `blake3 1.8`**（`no_std`、SIMD、大文件快 5–10×，用于 CAS Blob/ReadTracker/PrefixChain/EffectHash/Fingerprint）；`sha2` 仅在 `rx-mcp` OAuth PKCE `S256` 处按 RFC 7636 使用<br>• 压缩：V0 **确定性抽取式**（零幻觉、零成本、绝不拆散 call/result 对）；V1 **结构化 `RFDSO` 账本 + LLM 摘要 + 确定性 `CompactionLint`** + 可选厂商原生块（强制 `replay_fallback`，绑定推理族强制 `kept_turns=0`）；**明确砍掉后台 Cache Warmer** | 消除无关依赖与后台保活账单事故，保证上下文压缩绝对可审计、可回放、零悬空签名 |

---

## 二、12 大领域最终全量技术选型与 ADR 决策矩阵

> 所有版本均已对照 2026 年底 crates.io 实证核验，**零“待定/视情况”模糊项**。

| 领域 | 最终唯一选择（精确 Crate / 机制 / Feature） | 明确淘汰方案及理由 | 关键实施避坑清单 |
|---|---|---|---|
| **1. Workspace、工具链、错误体系与 CI 门禁** | • 虚拟 `[workspace]`，`resolver = "3"`，`edition = "2024"`，`rust-version = "1.85"`，`rust-toolchain.toml` 锁 stable，提交 `Cargo.lock`<br>• 库错误 **`thiserror 2`**；仅 `rx-cli` 允许 **`anyhow 1`**<br>• `[workspace.lints]`：`unsafe_code = "forbid"`（仅 `rx-platform` 单 crate `#![allow(unsafe_code)]`）、库禁用 `unwrap_used`/`expect_used`/`panic`；`clippy.toml` 配置 `disallowed-methods` 禁 `rx-core` 触碰 `std::fs`/`std::process`/`std::env::var`/`SystemTime::now`<br>• 自研 **`xtask`**（`cargo_metadata` DAG 检查 + `wasm32` 纯度门禁）+ `cargo nextest` + `cargo deny` + `cargo machete` + `cargo insta` + `cargo-fuzz` + `cargo-dist`/`cargo-auditable` | 淘汰单包（无编译边界）、`anyhow` 进库、`eyre`、`async-trait` 全局宏、25 个外挂脚本（由 Cargo DAG + 1 个 `xtask` 取代）、`cargo-mutants` 进 PR 门禁（改夜间可选） | 1. 显式 `resolver = "3"`<br>2. `rx-ir`/`rx-state` 启用 `#![no_std]` + `extern crate alloc`<br>3. Windows/macOS/Linux 三平台 CI 必跑真实进程树与文件系统测试<br>4. GitHub Actions 全部按完整 Commit SHA 锁定 |
| **2. 异步运行时、Sans-IO、并发与取消原语** | • **`tokio 1`**（`rt-multi-thread`/`macros`/`sync`/`time`/`signal`/`net`）**仅存在于 `rx-cli` 与 `rx-platform`**；`rx-ir`/`rx-state`/`rx-api`/`rx-core` 零 `tokio` 依赖<br>• `futures-core 0.3` + `futures-util 0.3`（`default-features = false, features = ["alloc"]`）<br>• `rx-api` 自研 **~140 行零 `tokio` `CancelToken`**（`Weak` 子树 + 单调 `CancelReason` + `loom` 校验）<br>• 边界 `dyn` Trait 手写 `BoxFuture<'static>` / `BoxStream<'static>` + `MaybeSend`/`MaybeSync`；内部泛型 Trait 用 Edition 2024 原生 RPITIT<br>• 单会话单 Actor（有界 `mpsc` 命令 + 双通道 `EventSink`）；只读工具批用 `FuturesUnordered`；短临界区 `parking_lot 0.12`；热读配置 `arc-swap 1` | 淘汰全量 Sans-IO 主循环（状态爆炸）、`tokio` 或 `tokio-util` 泄漏进 `rx-core`、`async-std`/`smol`、`async-trait` 宏、无界 channel、全局 `static`/`thread_local!` 业务状态 | 1. 绝不持 `parking_lot` 锁跨 `.await`<br>2. `select!` 仅用于宿主/取消安全分支<br>3. 子任务关闭严格按“全树 `cancel()` → 逆序 join 回收 → 最后关父会话存储”（`ParentOutlivesChildren`） |
| **3. 统一 Model IR、HTTP/TLS/代理、SSE 与 Schema** | • IR：`rx-ir`（`no_std`），`serde 1` + `serde_json 1` + `bytes 1`；线协议有序结构全部使用 `struct`/`BTreeMap`（禁用 `HashMap` 保字节稳定）<br>• HTTP/TLS：**`reqwest 0.13.5`**（`default-features = false, features = ["rustls-no-provider", "http2", "gzip", "brotli", "stream", "system-proxy"]`）+ **`rustls 0.23`**（`features = ["ring", "logging", "std", "tls12"]`）启动时 `ring::default_provider().install_default()` → **开箱获得 `rustls-platform-verifier`（Win CryptoAPI / macOS Keychain / Linux CA）且 Windows 零 CMake/NASM 依赖**<br>• 独立 **`HttpTransport` Trait**（Native `ReqwestTransport` / WASM `fetch` / 测试 `FakeTransport`）<br>• 自研 **Sans-IO `SseDecoder`**（`BytesMut`，支持 `\n`/`\r\n`/`\r`/BOM/多行 `data:`/单行与事件上限 + `proptest` 任意分块等价）<br>• 协议：V0 Anthropic Messages + OpenAI Responses（`store: false`，禁用 `previous_response_id`）+ OpenAI Chat Completions；V1 Gemini GenerateContent<br>• Schema：**`schemars 1.2`** 生成规范 Schema → 确定性 **`SchemaLowering`**（OpenAI Strict 递归 `additionalProperties: false` + 全量 `required` 可空联合；Gemini 内联 `$defs` OpenAPI 子集；Anthropic 直通）；外部 MCP 用 **`jsonschema 0.65`** 运行时校验；内置工具 `serde` + `serde_path_to_error` | 淘汰 `reqwest` 默认 `aws-lc-rs`（Windows CMake/NASM 构建灾难）、`native-tls` 唯一后端、`eventsource-stream`（分块/CR/BOM 边界不可控）、`previous_response_id`（破坏 Fork/切模型/压缩）、直接发送 `schemars` 原始输出 | 1. 错误体解析与截断**前**必须走多编码 `SecretRedactor`<br>2. DeepSeek `reasoning_content` 出站必须剥离<br>3. Anthropic thinking 块原样回放且前置；Gemini 保留原 `thought_signature`，仅跨模型兜底注入 `skip_thought_signature_validator`<br>4. `ModelProvider::stream` 返回 `AttemptEvidence`/`DeliveryCertainty` 支撑传输断连安全对账 |
| **4. 会话持久化、崩溃恢复、Fork 与大结果外置** | • **单写者 Actor 线程 + SQLite WAL**：**`rusqlite 0.43`**（`features = ["bundled"]`，内置 FTS5/JSON1）+ **`rusqlite_migration 2.9`**；`PRAGMA journal_mode=WAL; synchronous=FULL; foreign_keys=ON; busy_timeout=5000; wal_autocheckpoint=1000`（macOS 加 `fullfsync=ON`），写事务一律 `BEGIN IMMEDIATE`<br>• 表设计：`sessions`（含 `writer_epoch`/`writer_heartbeat`/`parent_id`/`fork_seq`）、`session_events`（追加事实源，`PRIMARY KEY(session_id, seq)` + `batch_id UNIQUE` + `crc32c` 校验）、`turns`（`UNIQUE(session_id, turn_id)` 终态幂等）、`usage`（micros 整数计费）、`blobs_ref`、`read_tracker`、`audit_log`、`messages_fts`（**FTS5 `tokenize='trigram'`** 外部内容表 + 触发器，完美支持中英文检索）<br>• 外置 Blob：>16 KiB 载荷写入 `~/.rx/blobs/<blake3[0..2]>/<blake3>`，临时文件 `create_new` → `fsync` → 原子改名 → `fsync(dir)`，权限 **`0600`**（**禁设 `0400`** 防 Windows 删改失败）<br>• 导出：`rx export <session> --format jsonl`；WASM 通过 `SessionStore` Trait 接 OPFS/IndexedDB 共享 `rx-state::SessionFold` | 淘汰自研 CRC32C JSONL WAL（高风险造轮子/Windows 锁坑/无索引）、`crc32fast`（IEEE 错算法）、`redb`/`sled`/`libsql`、每会话一库、Blob 塞入 DB、`0400` 只读 Blob | 1. 流式文本 delta **绝不逐 token 落库**，按 step/turn 检查点批量提交<br>2. `append` 在单事务内原子校验 `writer_epoch` + `expected_seq` CAS + `batch_id` 幂等<br>3. 崩溃恢复：未完 `ToolIntent` 合成 `UnfinishedOnCrash` 绝不重跑副作用；`.delivering_response` 检查点直接重投已保存终答；连续崩溃触发 `stops_turn` 止损 |
| **5. 上下文工程、Prompt Cache、Token 估算、仓库检索与 Compaction** | • **`PromptPlan`**：不可变 `PrefixChain`（`Arc<str>` + `blake3` 前缀哈希每轮断言严格单调扩展）+ 冻结 `Arc<ToolCatalogSnapshot>` + 显式 `CachePlan`（Anthropic ≤4 断点 [system 尾 + tools 尾 + 滚动历史尾] + 5m/1h TTL + 最小前缀校验；OpenAI `prompt_cache_key`；Gemini V1 隐式 / V2 `cachedContents`；DeepSeek 自动前缀）+ 尾载 `<rx-context-update>` + 保留标签 `&lt;` 防伪转义<br>• **Token 估算**：`TokenCounter`（**`tiktoken-rs 0.12`** `o200k_base` + 中英文/代码脚本感知 EWMA 在线校准 + 压缩前按需调 Anthropic `count_tokens` / Gemini `countTokens` + 10% 安全边际；图片严格按厂商 tile 公式计数，**绝不按 Base64 字节估算**）<br>• **仓库上下文**（`rx-workspace`）：**`ignore 0.4`** + **`globset 0.4`** + **`grep-searcher 0.3`** + `regex 1` + `content_inspector`（Windows 强制 `MmapChoice::never()`）；`AGENTS.md` 祖先分层加载（单文件 ≤64 KiB、总计 ≤128 KiB，拒绝 symlink，标为非系统高权级上下文）<br>• **Compaction**：V0 **确定性抽取式**；V1 **结构化 `RFDSO` 账本 + LLM 摘要 + 确定性 `CompactionLint`** + 可选厂商原生块（强制 `replay_fallback`）；绑定推理族重写前缀时强制 `kept_turns = 0`；绝不劈开 `AssistantStep`/`ToolResults` 对 | 淘汰 `bytes/4`、滑动窗口、无 Linter 自由文本摘要、动态修改 `tools[]`、后台 Claude Cache Warmer、启动时调 `git` 子进程全量扫描 | 1. 跨天/切分支/切权限/加载新 Skill 绝不改系统前缀字节（集成测试断言 `prefix_extends`）<br>2. 413/溢出优先按最旧顺序缩图/减图，再触发单次压缩重试<br>3. 工具输出/恶意文件含伪造 `<rx-context-update>` 必经 `&lt;` 转义 |
| **6. 内置工具集、文件编辑协议、`ReadTracker` 与原子落盘** | • V0 8 工具：`read_file`、`glob_files`、`grep_files`、`edit_file` / `apply_patch`（按模型族二选一）、`write_file`、`shell`、`read_tool_result`；V1 `toolbox`；V2 `subagent`、`ask_user_question`<br>• **编辑协议**：共用 `MutationEngine`；Claude/Gemini/DeepSeek 暴露原子多处 **`edit_file(path, edits: NonEmptyVec<EditOp>, replace_all)`**；OpenAI GPT-5/Codex 暴露上下文锚定 **`apply_patch`**（无行号）；精确匹配失败且文件 ≥99% CRLF 时仅允许一次确定性 LF→CRLF 回退，保留原 EOL 与 BOM；二进制/非 UTF-8 拒绝编辑<br>• **`ReadTracker`**：持久化记录 `(canonical_path, FileIdentity[volume+file_id/dev+ino], blake3_full, covered_ranges, covers_full_file, eol, bom)`；修改/覆写已有文件必须读过且磁盘哈希未漂移；自身写入刷新印记<br>• **原子落盘**（`rx-platform::fs`）：同目录 `.rx-tmp-<rand>`（`create_new`）→ 分块写（检查取消）→ `fsync` → 提交前重验**父目录链 + 原像 BLAKE3 + `ApprovalTicket.effect_hash`** → Unix `openat`/`renameat` + `fsync(dir)`；Windows `FILE_SHARE_READ\|WRITE\|DELETE` 读句柄 + `ReplaceFileW`/`MoveFileExW` + `ERROR_SHARING_VIOLATION` 有界退避重试；防 UNC/`\\?\`/大小写/保留设备名（`CON`/`NUL`/`AUX`）与 junction/symlink 逃逸 | 淘汰 Hashline、行号 unified diff、缩进/空白模糊匹配、同模型同时暴露两套编辑工具、`write_file` 全量覆写为主、同步阻塞 `FsHost` | 1. 读权限侧信道防护：若目标路径无免审读权限，`edit_file` 报错严禁夹带文件源码片段<br>2. `MutationPlan` 持暂存文件句柄，未提交被 Drop 自动清理临时文件与新建空父目录<br>3. 内联工具输出上限 64 KiB，>16 KiB 自动外置 CAS Blob 返回摘要 + handle |
| **7. 跨平台 Shell、PTY、进程树治理与输出清洗** | • **Windows**（`rx-platform::exec` 直调 `windows-sys`）：<br>  - 默认 `pwsh.exe` → `powershell.exe`（`-NoLogo -NoProfile -NonInteractive -EncodedCommand <UTF-16LE Base64>` + UTF-8 输出编码），Git Bash 仅显式 opt-in 且强制 `MSYS_NO_PATHCONV=1`/`MSYS2_ARG_CONV_EXCL=*`<br>  - 每命令独立 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，**禁 `BREAKAWAY_OK`**）+ **`PROC_THREAD_ATTRIBUTE_JOB_LIST`** + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + `CREATE_SUSPENDED` → `ResumeThread`（零逃逸窗口）<br>  - 非交互命令走**匿名管道**（不走 ConPTY 防硬换行与 VT 噪音）；仅 `tty=true` 直调 ConPTY（`CreatePseudoConsole` + `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` + `CP_UTF8` + Overlapped I/O 排空后再关闭）<br>• **Unix**：隐藏自举 supervisor + `setsid` + Linux `PR_SET_PDEATHSIG`/`PR_SET_CHILD_SUBREAPER` + macOS lifeline 管道 + `nix::pty::openpty` + **父先 `SIGSTOP`、子先 `SIGKILL`** 反竞争杀树 + 进程启动时间防 PID 复用<br>• **清洗与环境**：流式 **`vte 0.15`** 剥离 ANSI/OSC/DCS/C0/C1 + 折叠裸 `\r` + 50% 头/50% 尾截断 + 外置全量 handle；子进程 `EnvProfile::Clean` 白名单，**绝不透传任何 API Key / 云凭证** | 淘汰 `portable-pty`（Job 附着竞态 + ConPTY 关闭死锁）、裸 `std::process::Command`、默认 Git Bash、PowerShell 静态词法解析当安全边界、`strip-ansi-escapes` 按块清洗 | 1. 直连只读快路径仅限固定无壳 argv（`git --no-optional-locks --no-pager -c core.fsmonitor=false -c core.hooksPath=NUL -c diff.external= status/diff/log` 等），其余全部经 Shell 审批/沙箱<br>2. Windows 取消先 `CTRL_BREAK_EVENT` 宽限，超时 `TerminateJobObject` |
| **8. 权限系统、安全防线、OS 沙箱、远程沙箱与密钥** | • `PermissionMode { Deny, Ask, Auto, AllowAll }`（交互默认 `Ask`，无头默认 `Deny`）；**Stage 0 不可绕过硬拒绝**（`~/.rx/trust.json`、凭证存储、`.git/hooks`、`.git/config`、`.ssh`、shell rc、自启动目录，即使 `AllowAll` 也禁止）<br>• **`ToolPlan → PermissionGate::admit → ApprovalTicket → Tool::apply`**：票据单次消费，绑定 `(session, turn, call, effect_hash, writer_epoch, placement, approval_id, expires_at_ms)`；并行工具批先串行过审再并发执行<br>• **LLM `auto` 审查器（V1）**：严格 **Escalate/Deny-Only**（永不把确定性 `Ask`/`Deny` 降级为 `Allow`），离线/失败一律 Fail-Closed<br>• **OS 内核沙箱**：Day-1 `SandboxPolicy`/`ExecutionPlacement` + `WorktreeTrust`；V1 **Linux `landlock 0.4` + `seccompiler 0.5` + `NO_NEW_PRIVS`**、**macOS Seatbelt SBPL**、**Windows AppContainer + Job**（未启用时请求 `Enforced` 直接 Fail-Closed 返回 `SandboxUnavailable`）；V2 远程 `ExecutionBackend`（`AdmissionFingerprint` 绑定 + 三方冲突 + 远端删除永不删本地）<br>• **密钥**：`secrecy 0.10` + `zeroize 1`；`CredentialStore` 链：**`keyring 4.2`** → 环境变量 → 仅显式 `rx auth --file` 的 `0600` 文件（**绝不静默降级明文**）；多编码 `SecretRedactor`（明文/JSON `\uXXXX`/URL/Base64）全链路拦截 | 淘汰把 Shell 黑名单/LLM 审查器当唯一边界、Stage 6 Fail-Open 放行、Windows Low Integrity 当读隔离（它不拦读！）、静默回退明文凭证、`danger_accept_invalid_certs`、仓库配置放宽权限 | 1. 项目 `.rx/config.toml` **只能收紧权限，不能放宽**<br>2. 仓库 Hooks/MCP/Skills 默认 **inert**，需 `rx trust` 记录 BLAKE3 哈希后生效<br>3. `AGENTS.md`、工具输出、MCP 描述一律作为不可信数据帧，绝不混入 System 信任域 |
| **9. 扩展体系（MCP、Skills、Hooks、预算）** | • **MCP（`rx-mcp`, V1）**：官方 **`rmcp 3.12`** 协议类型/客户端 + 自管 stdio/Streamable HTTP transport 与沙箱化进程 supervisor + **`oauth2 5.0`**（PKCE S256 + 动态注册，token 存 keyring）；**工具 Schema BLAKE3 哈希钉扎防 Rug Pull**；server 在沙箱 + 洁净 env 内运行<br>• **固定 `<toolbox>` 几何**：会话启动冻结 `ToolCatalogSnapshot`，模型可见 `tools[]` **全程零增删**；系统区仅含固定 `toolbox` 元工具 + 用户已批 server 名称列表；MCP 原始 description/schema 仅通过 `toolbox search/open` 在 `UntrustedExternal` 工具结果中按需返回；BM25（`k1=1.2, b=0.75`）检索 ≤16 KiB；外部工具默认 `ExclusiveSerial`<br>• **Skills**：支持 `.rx/skills`、`.claude/skills`、`.agents/skills` 与全局 `SKILL.md`；系统区仅放已信任名称+≤200 字简介，正文按需读，脚本只能走 `shell` 审批<br>• **Hooks（`rx-hooks`, V1）**：`.rx/hooks.toml` 哈希签批（`rx trust`）；事件 `PreToolUse`/`PostToolUse`/`UserPromptSubmit`/`Stop`/`PreCompact`；动作仅限 `Pass/Deny/Ask/ContextNote`（**绝不静默改写参数或提权**）；10s 超时、≤64 KiB 输出、沙箱运行 | 淘汰启动时把全量 MCP 工具塞入 `tools[]`（KV-Cache 自杀 + 准确率崩塌）、把未验证 MCP 描述放进 system prompt、自动执行未信任仓库 Hooks/Skill 脚本 | 1. MCP stdio 发现非 JSON-RPC 杂行记警告跳过，严禁 stdout/stderr 混流<br>2. `toolbox run` 不强求先 `open`，避免 Compaction 后失忆<br>3. `rx mcp call` 本地 Named Pipe/Unix Socket 旁路留作 V2（原始大载荷不进上下文，仍过权限闸门） |
| **10. Subagent 与多 Agent 编排** | • 异步邮箱扁平原语：`spawn`/`send`/`wait`/`status`/`cancel`/`close`/`approve`/`deny`<br>• **三模式写隔离 `SubagentIsolation`**：`ReadOnly`（并行共享 + OS 只读沙箱）、`WorktreeIsolated`（独立 `git worktree` + seed 父级未提交改动 + 禁 `push/branch -f` + 补丁审合）、`SerialWorkspaceLease`（非 Git/seed 失败退路）<br>• **防死锁审批冒泡**：`subagent wait` 内 `select!` 并发监听子消息、子审批请求（最高优先级）、超时与取消；父 `Deny` 终局，父 `Allow` 经父完整策略重审<br>• **全局预算与权限衰减**：原子 `BudgetLedger`（tokens/cost_micros/wall_ms/tool_calls）；子权限 `min(parent, requested)`，**只继承 `.deny` 不继承 `.allow`**；交互深度 ≤2、无头 ≤1，叶节点硬剥离 `subagent` 工具；子报告包不可信帧 + ≤64 KiB | 淘汰同工作区并发写、同步阻塞 `spawn`、子代理继承 `.allow`、无预算封顶、`wait` 只等消息不管子审批（必死锁） | 1. Worktree 必须 seed 父级未提交 diff 与有界未跟踪文件，不能裸 `HEAD` 检出<br>2. 父关闭时先全树 `cancel()`，逆序回收所有子任务，最后关闭父 SQLite 连接（`ParentOutlivesChildren`）<br>3. 子代理经 `rx-api::SubagentSpawner` 注入，`rx-tools` 零依赖 `rx-core` |
| **11. 多宿主交互层（CLI、TUI、ACP、未来 SDK）** | • 统一 **`AgentHandle`**（`rx-api`：`submit(AgentCommand)` + `events() -> BoxStream<EventEnvelope>`）<br>• **CLI（`rx-cli`）**：**`clap 4.5`** derive + `anstream`/`anstyle`；`rx ask`（plain / `--json` / `--stream-events` 版本化 NDJSON）、`rx chat`、`rx acp`、`rx sessions`、`rx export`、`rx auth`、`rx trust`、`rx doctor`；日志只走 stderr<br>• **TUI（`rx-tui`, V1）**：**`ratatui 0.30.2`**（`Viewport::Inline` + `scrolling-regions` + 动态行高计算 `Terminal::insert_before` 推入原生 scrollback + `CSI ?2026` 同步输出）+ **选择性 Alt-Screen 弹窗**（Diff 审批 / 会话搜索）+ **`crossterm 0.29`**（Windows 强制仅响应 `KeyEventKind::Press`）+ 自研 ~350 行 Grapheme 级 **`ComposerWidget`**（`unicode-segmentation` + `unicode-width`，规避 `tui-textarea` 滞后 `ratatui 0.30` 模块化问题）+ **`pulldown-cmark 0.13`** + **`syntect 5.3`**（`default-features = false, features = ["default-fancy"]`，纯 Rust 零 Oniguruma C 依赖）+ **`similar 3.2`**<br>• **ACP（`rx-acp`, V1）**：官方 **`agent-client-protocol 3.6`** JSON-RPC 2.0 over stdio + 协商扩展 `_rx/<area>/<action>`；事件 `seq` 保序<br>• **SDK（V2）**：`rx-napi`（`napi-rs`）+ `rx-wasm`（`wasm-bindgen`），复用 `rx-core` + `rx-providers` 编解码器 | 淘汰手写 `crossterm` 行内渲染器、默认全屏 TUI（破坏原生复制/滚动）、`tui-textarea`（滞后 `ratatui 0.30`）、`syntect` 默认 `onig` C 依赖、在 `AgentEvent` 夹带 UI 渲染字符串、`tmux` 测试 TUI | 1. 模型与工具输出在渲染前必经 `vte 0.15` 剥离全部控制序列，仅 UI 自身可生成样式/OSC 8<br>2. 非 TTY 环境自动降级纯流式文本<br>3. TUI 测试使用 `ratatui::TestBackend` + `insta` 确定性快照，零终端依赖 |
| **12. 可观测性、成本核算与确定性测试体系** | • **`tracing 0.1`** + `tracing-subscriber 0.3`（`env-filter`/`fmt`/`json`）+ `tracing-appender` 滚动文件；全链路结构化 span 关联 `session_id`/`turn_id`/`step_id`/`call_id`/`agent_id`；`tracing-opentelemetry` 可选 feature<br>• 诊断：双内存环形缓冲（正常环 + 独立 32 槽失败环）、`/trace` 脱敏导出、`rx doctor`（离线检查 DB/凭证/沙箱/代理/终端/权限）、无锁 panic hook 写 `last-crash.json`<br>• 成本：`ModelCatalog` 整数 **micros** 定价表（零浮点）+ `Usage` 维度（`input`/`output`/`cache_read`/`cache_write`/`reasoning`）+ Cache 命中率指标<br>• 测试：**`rx-testkit`**（`FakeTransport`/`FakeProvider`/`ManualClock`/`FaultyFs`/`FakeShell`/`MemorySessionStore`/`RecordingSink`）+ **`cargo nextest`** + **`proptest 1`** + **`insta 1`** + **`cargo-fuzz`**（SSE/JSON/Patch/MCP/ANSI/路径）+ **`loom`**（`CancelToken`）+ `assert_cmd` | 淘汰 `println!`/`log`、测试中裸 `tokio::time::sleep`、浮点金额核算、全量 73 组 TLA+（仅在 V2 可选对 `SessionFold`/`WriterLease` 用轻量 `stateright`） | 1. CI `clippy::disallowed_methods` 硬禁测试代码裸 `sleep`，一律注入 `ManualClock` 或显式信号量/Barrier<br>2. 诊断与 Trace 出口强制经 `SecretRedactor` 且剔除 `web_fetch` 原文与图片载荷 |

---

## 三、最终最优 Cargo Workspace 拓扑、无环 DAG 与编译期纯度门禁

### 3.1 分期 Crate 拓扑（15 生产 crate + `rx-testkit` + `xtask`）

> **零空壳原则**：V0 仅创建并激活 **11 个生产 crate**（含 `rx-cli`）+ `rx-testkit` + `xtask`；V1 再增量接入 `rx-mcp`、`rx-hooks`、`rx-acp`、`rx-tui`，对 V0 任何已有 crate **零破坏性改动**。

```text
D:\code\rx\
├── Cargo.toml                 # 虚拟 [workspace], resolver = "3", edition = "2024", rust-version = "1.85"
├── rust-toolchain.toml        # channel = "stable", targets = ["wasm32-unknown-unknown"]
├── clippy.toml                # disallowed-methods / disallowed-types 纯度规则
├── xtask/                     # cargo xtask check-arch / wasm-check / public-api
└── crates/
    ├── rx-ir/          [V0, #![no_std] + alloc, #![forbid(unsafe_code)]]
    │                   纯数据 IR：ID / ContentPart / AssistantStep / WireTurn / Conversation Typestate /
    │                   PromptPlan / CachePlan / SandboxPolicy / EventEnvelope / AgentCommand / TurnOutcome
    ├── rx-state/       [V0, #![no_std] + alloc, #![forbid(unsafe_code)]]
    │                   纯 Sans-IO 决策核：两阶段 SessionFold / RecoveryMachine / QuiesceMachine /
    │                   ContinuationPolicy / ResendStrategy / ContextBudgetPlanner / CompactionLint / ProjectionValidator
    ├── rx-api/         [V0, 零 IO / 零 tokio, #![forbid(unsafe_code)]]
    │                   纯契约叶子：MaybeSend / BoxFuture<'static> / 零 tokio CancelToken(+CancelReason) /
    │                   HttpTransport / ModelProvider / Tool(plan+apply) / ToolPlan / ApprovalTicket /
    │                   FsHost / ShellBackend / SessionStore / WriterLease / PermissionGate /
    │                   EventSink / Clock / SubagentSpawner / HookRunner / CredentialStore / HostRuntime / AgentHandle
    ├── rx-core/        [V0, 零 IO / 零 tokio / 零 UI, #![forbid(unsafe_code)]]
    │                   运行时无关编排核（按职责拆文件，单文件 ≤1,500 行）：
    │                   turn.rs / tool_batch.rs / compaction.rs / recovery.rs / subagent.rs / OpenTurnGuard
    ├── rx-session/     [V0, #![forbid(unsafe_code)]]
    │                   单写者 SQLite WAL（rusqlite 0.43 bundled + FTS5 trigram）+ BLAKE3 CAS Blob + WriterLease + JSONL 导出
    ├── rx-providers/   [V0, #![forbid(unsafe_code)]]
    │                   ReqwestTransport（0.13 + ring + platform-verifier）+ Sans-IO SseDecoder +
    │                   SchemaLowering + TokenCounter + ModelCatalog + Anthropic / OpenAI Responses / OpenAI Chat / (V1) Gemini
    ├── rx-platform/    [V0, 唯一允许局部 unsafe 的平台审计箱]
    │                   fs/（原子替换/父目录链/Windows ReplaceFileW）· exec/（Win Job+ConPTY+pwsh / Unix supervisor+PTY+vte）·
    │                   sandbox/（Landlock+seccomp / Seatbelt / Win AppContainer）· secrets/（keyring+Redactor）· clock/（TokioClock）
    ├── rx-workspace/   [V0, #![forbid(unsafe_code)]]
    │                   ignore / globset / grep-searcher · AGENTS.md 分层加载 · Skills 发现 · ReadTracker · MutationEngine
    ├── rx-permissions/ [V0, #![forbid(unsafe_code)]]
    │                   Stage 0-7 策略引擎 · ApprovalTicket 签发 · 会话精确规则 · WorktreeTrust · (V1) Escalate/Deny-Only auto 审查器
    ├── rx-tools/       [V0, #![forbid(unsafe_code)]]
    │                   内置工具（read/glob/grep/edit/apply_patch/write/shell/read_tool_result · V1 toolbox · V2 subagent）
    │                   仅依赖 rx-api / rx-state / rx-workspace，绝不依赖 rx-core
    ├── rx-mcp/         [V1, #![forbid(unsafe_code)]]  rmcp 3.12 + stdio/Streamable HTTP + oauth2 5 + Schema 哈希钉扎
    ├── rx-hooks/       [V1, #![forbid(unsafe_code)]]  .rx/hooks.toml 哈希信任 + 沙箱执行（Pass/Deny/Ask/ContextNote）
    ├── rx-acp/         [V1, #![forbid(unsafe_code)]]  agent-client-protocol 3.6 JSON-RPC 2.0 + _rx/* 扩展（仅依赖 rx-api/rx-ir）
    ├── rx-tui/         [V1, #![forbid(unsafe_code)]]  ratatui 0.30 Inline+insert_before + Alt-Screen 弹窗 + ComposerWidget（仅依赖 rx-api/rx-ir）
    ├── rx-cli/         [V0, #![forbid(unsafe_code)]]  唯一 Composition Root（tokio 1 + clap 4.5 + rx ask/chat/acp/doctor/export/trust/auth）
    └── rx-testkit/     [V0, dev-only, #![forbid(unsafe_code)]]
                        FakeTransport / FakeProvider / ManualClock / FaultyFs / FakeShell / MemorySessionStore / RecordingSink
```

### 3.2 严格无环依赖 DAG

```mermaid
flowchart TB
    IR["rx-ir\nno_std 纯数据"]
    STATE["rx-state\nno_std 纯 Sans-IO"]
    API["rx-api\n零 IO / 零 tokio 契约叶子"]

    CORE["rx-core\n运行时无关编排核"]
    SESS["rx-session\nSQLite WAL + FTS5 + CAS"]
    PROV["rx-providers\nHTTP/SSE/Schema/4协议"]
    PLAT["rx-platform\n唯一 unsafe 审计箱: FS/Exec/Sandbox/Secrets"]
    WS["rx-workspace\nignore/grep/AGENTS/ReadTracker/MutationEngine"]
    PERM["rx-permissions\nStage 0-7 / Ticket / Trust"]
    TOOLS["rx-tools\n内置工具 / Toolbox"]

    MCP["rx-mcp (V1)\nrmcp + OAuth2"]
    HOOKS["rx-hooks (V1)\nTrusted Hooks"]
    ACP["rx-acp (V1)\nACP 3.6 Server"]
    TUI["rx-tui (V1)\nratatui 0.30 Inline"]

    CLI["rx-cli\n唯一 Composition Root"]
    TEST["rx-testkit\ndev-only Fakes"]

    STATE --> IR
    API --> IR

    CORE --> API
    CORE --> STATE

    SESS --> API
    SESS --> STATE
    PROV --> API
    PROV --> STATE
    PLAT --> API
    WS --> API
    WS --> STATE
    PERM --> API
    PERM --> STATE
    TOOLS --> API
    TOOLS --> STATE
    TOOLS --> WS

    MCP --> API
    HOOKS --> API
    ACP --> API
    TUI --> API

    CLI --> CORE
    CLI --> SESS
    CLI --> PROV
    CLI --> PLAT
    CLI --> WS
    CLI --> PERM
    CLI --> TOOLS
    CLI --> MCP
    CLI --> HOOKS
    CLI --> ACP
    CLI --> TUI

    TEST -.-> API
    TEST -.-> STATE
```

### 3.3 根虚拟 `Cargo.toml` 与编译期纯度门禁骨架

```toml
[workspace]
resolver = "3"
members = [
    "xtask",
    "crates/rx-ir",
    "crates/rx-state",
    "crates/rx-api",
    "crates/rx-core",
    "crates/rx-session",
    "crates/rx-providers",
    "crates/rx-platform",
    "crates/rx-workspace",
    "crates/rx-permissions",
    "crates/rx-tools",
    "crates/rx-cli",
    "crates/rx-testkit",
    # V1 解锁：
    # "crates/rx-mcp", "crates/rx-hooks", "crates/rx-acp", "crates/rx-tui",
]
default-members = ["crates/rx-cli"]

[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.85"
license = "Apache-2.0 OR MIT"
repository = "https://github.com/YougLin-dev/rx"

[workspace.lints.rust]
unsafe_code = "forbid"
missing_debug_implementations = "warn"
unreachable_pub = "warn"
unused_qualifications = "warn"

[workspace.lints.clippy]
all = { level = "deny", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"

[workspace.dependencies]
# Core & Serialization
serde = { version = "1", default-features = false, features = ["derive", "alloc"] }
serde_json = { version = "1", default-features = false, features = ["alloc"] }
serde_path_to_error = "0.1"
bytes = "1"
blake3 = { version = "1.8", default-features = false }
crc32c = "0.6"
thiserror = "2"
anyhow = "1"
futures-core = { version = "0.3", default-features = false }
futures-util = { version = "0.3", default-features = false, features = ["alloc"] }
parking_lot = "0.12"
arc-swap = "1"
secrecy = { version = "0.10", features = ["serde"] }
zeroize = { version = "1", features = ["derive"] }

# Runtime / HTTP / TLS (仅适配器与 CLI 使用)
tokio = { version = "1", features = ["rt-multi-thread", "macros", "sync", "time", "signal", "net"] }
reqwest = { version = "0.13", default-features = false, features = ["rustls-no-provider", "http2", "gzip", "brotli", "stream", "system-proxy"] }
rustls = { version = "0.23", default-features = false, features = ["ring", "logging", "std", "tls12"] }
schemars = "1.2"
jsonschema = "0.65"
tiktoken-rs = "0.12"

# Storage / Workspace / Exec / Sandbox / Secrets
rusqlite = { version = "0.43", features = ["bundled"] }
rusqlite_migration = "2.9"
ignore = "0.4"
globset = "0.4"
grep-searcher = "0.3"
grep-regex = "0.1"
regex = "1"
content_inspector = "0.2"
vte = "0.15"
keyring = "4.2"
landlock = "0.4"
seccompiler = "0.5"
nix = { version = "0.30", features = ["process", "signal", "term", "fs"] }
windows-sys = { version = "0.61", features = ["Win32_Foundation", "Win32_Security", "Win32_Storage_FileSystem", "Win32_System_Console", "Win32_System_IO", "Win32_System_JobObjects", "Win32_System_Threading"] }

# CLI / TUI / Protocols (V0 CLI, V1 TUI/MCP/ACP)
clap = { version = "4.5", features = ["derive"] }
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "fmt", "json"] }
tracing-appender = "0.2"
ratatui = { version = "0.30", features = ["scrolling-regions"] }
crossterm = "0.29"
pulldown-cmark = "0.13"
syntect = { version = "5.3", default-features = false, features = ["default-fancy"] }
similar = "3.2"
unicode-width = "0.2"
unicode-segmentation = "1"
rmcp = "3.12"
oauth2 = "5.0"
agent-client-protocol = "3.6"

# Testing
proptest = "1"
insta = { version = "1", features = ["json", "redactions"] }
tempfile = "3"
assert_cmd = "2"
loom = "0.7"
```

**`xtask check-arch` 强制门禁规则（每次 PR 必跑）**：
1. 用 `cargo_metadata` 验证：`rx-ir`、`rx-state`、`rx-api`、`rx-core` 的传递依赖闭包中**严禁出现** `tokio`、`tokio-util`、`reqwest`、`rusqlite`、`crossterm`、`ratatui`、`windows-sys`、`nix`。
2. 验证：`rx-session`/`rx-providers`/`rx-platform`/`rx-workspace`/`rx-permissions`/`rx-tools`/`rx-mcp`/`rx-hooks`/`rx-acp`/`rx-tui` 均**不依赖 `rx-core`**。
3. 验证：全仓库只有 `crates/rx-platform/` 内允许出现 `unsafe` 关键字，且每处 `unsafe` 块前必须存在 `// SAFETY:` 注释。
4. 执行 `cargo check --target wasm32-unknown-unknown -p rx-ir -p rx-state -p rx-api -p rx-core` 验证纯核跨平台无 OS 耦合。
5. 扫描测试代码禁止 `tokio::time::sleep` / `std::thread::sleep`（白名单仅限极少数真实 OS 进程信号集成测试）。

---

## 四、最终闭合的核心 Rust Edition 2024 类型与 Trait 契约骨架

> 本骨架消除了原蓝图 4.2 的全部 30+ 未定义类型、孤儿规则冲突、生命周期借用漏洞与取消安全漏洞，可直接作为 V0 开工代码基准。

### 4.1 `crates/rx-ir` — `#![no_std]` 纯数据 IR 与 Typestate 会话不变量

```rust
#![no_std]
extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    sync::Arc,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

// ---------- 1. 规范化强类型标识 ----------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionId(pub Arc<str>);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TurnId(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StepId(pub u32);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Seq(pub u64);
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CallId(pub Arc<str>);
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ToolName(pub Arc<str>);
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AgentId(pub Arc<str>);
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProviderId(pub Arc<str>);
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ModelId(pub Arc<str>);
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BatchId(pub [u8; 16]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Blake3Hash(pub [u8; 32]);
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ApprovalRequestId(pub Arc<str>);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EffectHash(pub Blake3Hash);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EndpointFingerprint(pub Blake3Hash);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonEmptyVec<T>(Vec<T>);

impl<T> NonEmptyVec<T> {
    pub fn new(first: T, rest: impl IntoIterator<Item = T>) -> Self {
        let mut v = Vec::new();
        v.push(first);
        v.extend(rest);
        Self(v)
    }
    pub fn try_from_vec(v: Vec<T>) -> Option<Self> {
        if v.is_empty() { None } else { Some(Self(v)) }
    }
    pub fn as_slice(&self) -> &[T] { &self.0 }
}

// ---------- 2. 统一多模态内容与有序线协议消息 ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlobRef {
    pub hash: Blake3Hash,
    pub size_bytes: u64,
    pub mime: Arc<str>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImageRef {
    pub blob: BlobRef,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ContentPart {
    Text(String),
    Image(ImageRef),
    Json(serde_json::Value),
    Blob(BlobRef),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RawToolArgs {
    json: Arc<str>, // 构造器强制校验 ≤ 4 MiB
}

impl RawToolArgs {
    pub const MAX_BYTES: usize = 4 * 1024 * 1024;
    pub fn try_new(json: impl Into<Arc<str>>) -> Result<Self, HistoryError> {
        let json = json.into();
        if json.len() > Self::MAX_BYTES {
            return Err(HistoryError::ToolArgsTooLarge { len: json.len() });
        }
        Ok(Self { json })
    }
    pub fn as_str(&self) -> &str { &self.json }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArgIntegrity { Complete, StreamTruncated, Repaired }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: CallId,
    pub provider_call_id: Option<Arc<str>>,
    pub name: ToolName,
    pub args: RawToolArgs,
    pub integrity: ArgIntegrity,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReasoningPart {
    pub summary_text: Option<String>,
    pub signature: Option<Arc<str>>,
    pub redacted: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderToolCall {
    pub server_call_id: Arc<str>,
    pub kind: Arc<str>,
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderToolResult {
    pub server_call_id: Arc<str>,
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AssistantPart {
    Text(String),
    Reasoning(ReasoningPart),
    LocalToolCall(ToolCall),
    ProviderToolCall(ProviderToolCall),
    ProviderToolResult(ProviderToolResult),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompletionState { Complete, TruncatedLength, InterruptedPartial }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAuthorityKey {
    pub provider: ProviderId,
    pub model: ModelId,
    /// 强制包含 canonical_base_url | api_version | protocol | account_scope，绝不可选
    pub endpoint: EndpointFingerprint,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderReplay {
    pub authority: ProviderAuthorityKey,
    pub opaque_parts: Arc<[serde_json::Value]>, // 构造校验总大小 ≤ 1 MiB
    pub hash: Blake3Hash,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    pub cost_micros: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AssistantStep {
    pub parts: Vec<AssistantPart>,
    pub replay: Option<ProviderReplay>,
    pub usage: Option<Usage>,
    pub completion: CompletionState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolStatus {
    Success,
    Failed { exit_code: Option<i32> },
    Denied,
    ReviewHeld,
    Cancelled,
    Interrupted,
    UnfinishedOnCrash,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolResult {
    pub call_id: CallId,
    pub status: ToolStatus,
    pub content: Vec<ContentPart>,
    pub overflow_blob: Option<BlobRef>,
    pub review_feedback: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompactionBlock {
    pub summary_markdown: String,
    pub replay_fallback: String,
    pub native_payload: Option<ProviderReplay>,
    pub compacted_through_seq: Seq,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WireTurn {
    User { parts: Vec<ContentPart> },
    Assistant(AssistantStep),
    ToolResults(NonEmptyVec<ToolResult>),
    Compaction(CompactionBlock),
}

// ---------- 3. Typestate 强制 1:1 本地工具配对 ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HistoryError {
    ToolArgsTooLarge { len: usize },
    ToolPairingMismatch,
    EmptyToolResults,
    TruncatedToolCallCannotExecute(CallId),
}

#[derive(Clone, Debug, Default)]
pub struct Conversation {
    turns: Vec<WireTurn>,
}

#[derive(Clone, Debug)]
pub enum PushOutcome {
    Complete(Conversation),
    AwaitTools(PendingTools),
}

#[derive(Clone, Debug)]
pub struct PendingTools {
    conversation: Conversation,
    expected_calls: BTreeSet<CallId>,
}

impl Conversation {
    pub fn turns(&self) -> &[WireTurn] { &self.turns }

    pub fn push_user(mut self, parts: Vec<ContentPart>) -> Self {
        self.turns.push(WireTurn::User { parts });
        self
    }

    pub fn push_assistant(mut self, step: AssistantStep) -> Result<PushOutcome, HistoryError> {
        let mut expected = BTreeSet::new();
        for part in &step.parts {
            if let AssistantPart::LocalToolCall(call) = part {
                if call.integrity == ArgIntegrity::StreamTruncated {
                    return Err(HistoryError::TruncatedToolCallCannotExecute(call.id.clone()));
                }
                expected.insert(call.id.clone());
            }
        }
        self.turns.push(WireTurn::Assistant(step));
        if expected.is_empty() {
            Ok(PushOutcome::Complete(self))
        } else {
            Ok(PushOutcome::AwaitTools(PendingTools {
                conversation: self,
                expected_calls: expected,
            }))
        }
    }
}

impl PendingTools {
    pub fn expected_calls(&self) -> &BTreeSet<CallId> { &self.expected_calls }

    pub fn resolve(mut self, results: NonEmptyVec<ToolResult>) -> Result<Conversation, HistoryError> {
        let got: BTreeSet<CallId> = results.as_slice().iter().map(|r| r.call_id.clone()).collect();
        if got != self.expected_calls || got.len() != results.as_slice().len() {
            return Err(HistoryError::ToolPairingMismatch);
        }
        self.conversation.turns.push(WireTurn::ToolResults(results));
        Ok(self.conversation)
    }

    pub fn synthesize_unfinished(self, status: ToolStatus, reason: &str) -> Conversation {
        let mut iter = self.expected_calls.into_iter().map(|call_id| ToolResult {
            call_id,
            status,
            content: alloc::vec![ContentPart::Text(String::from(reason))],
            overflow_blob: None,
            review_feedback: None,
        });
        let first = iter.next();
        let mut conv = self.conversation;
        if let Some(first) = first {
            conv.turns.push(WireTurn::ToolResults(NonEmptyVec::new(first, iter)));
        }
        conv
    }
}

// ---------- 4. 不可变前缀、跨厂商 Cache 几何与沙箱策略 ----------

#[derive(Clone, Debug)]
pub struct PrefixSegment {
    pub id: Arc<str>,
    pub text: Arc<str>,
    pub hash: Blake3Hash,
    pub cacheable: bool,
}

#[derive(Clone, Debug)]
pub struct PrefixChain {
    segments: Vec<PrefixSegment>,
    cumulative_hash: Blake3Hash,
}

impl PrefixChain {
    pub fn segments(&self) -> &[PrefixSegment] { &self.segments }
    pub fn cumulative_hash(&self) -> Blake3Hash { self.cumulative_hash }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheTtl { FiveMinutes, OneHour }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheAnchor { SystemEnd, ToolsEnd, HistoryTurn(usize) }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CachePlan {
    None,
    AutoPrefix { routing_key: Arc<str> },
    ExplicitBreakpoints { points: Vec<(CacheAnchor, CacheTtl)> },
    RemoteHandle { handle_name: Arc<str>, ttl_secs: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionPlacement { LocalHost, LocalSandbox, RemoteSandbox }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxRequirement { Disabled, BestEffort, Enforced }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkPolicy { DenyAll, LoopbackOnly, AllowList, Unrestricted }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub requirement: SandboxRequirement,
    pub writable_roots: Vec<String>,
    pub readable_roots: Vec<String>,
    pub network: NetworkPolicy,
}

// ---------- 5. 结构化事件信封、控制命令与终态 ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ToolTarget {
    Path(String),
    Command { program: String, cwd: String },
    Pattern { pattern: String, root: String },
    External { server: String, tool: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub seq: Seq,
    pub ts_ms: i64,
    pub session_id: SessionId,
    pub parent_session_id: Option<SessionId>,
    pub turn_id: Option<TurnId>,
    pub step_id: Option<StepId>,
    pub event: AgentEvent,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AgentEvent {
    TurnStarted { model: ModelId },
    StepStarted,
    TextDelta { delta: String },
    ReasoningDelta { delta: String },
    ToolPlanned { call_id: CallId, tool: ToolName, target: ToolTarget, effect_hash: EffectHash },
    PermissionRequested { request_id: ApprovalRequestId, call_id: CallId, effect_hash: EffectHash, summary: String },
    PermissionDecided { request_id: ApprovalRequestId, approved: bool },
    ToolStarted { call_id: CallId, target: ToolTarget },
    ToolOutputChunk { call_id: CallId, text: String, truncated: bool },
    ToolFinished { call_id: CallId, status: ToolStatus, duration_ms: u64 },
    RetryScheduled { attempt: u32, delay_ms: u64, reason: String },
    CompactionStarted { trigger: String },
    CompactionFinished { before_tokens: u64, after_tokens: u64, lint_warnings: u32 },
    UsageReported { usage: Usage },
    SubagentSpawned { child_id: AgentId, isolation: String },
    SubagentFinished { child_id: AgentId, summary: String },
    Notice { message: String },
    ErrorOccurred { fault: AgentFault },
    TurnEnded { outcome: TurnOutcome, usage: Usage },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CancelReason { UserAbort, Timeout, BudgetExhausted, ParentCancelled, Preempted, Shutdown }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AgentCommand {
    Submit { parts: Vec<ContentPart> },
    Steer { text: String },
    Cancel { reason: CancelReason, keep_partial: bool },
    RespondApproval { request_id: ApprovalRequestId, approve: bool, remember_session: bool },
    RequestYield,
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TurnOutcome {
    Completed,
    Cancelled(CancelReason),
    Yielded,
    MaxSteps,
    BudgetExhausted,
    Failed(AgentFault),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentFault {
    Provider { status: Option<u16>, code: String, retryable: bool },
    ContextOverflow { estimated_tokens: u64, limit: u64 },
    PolicyDenied { reason: String },
    SandboxUnavailable { reason: String },
    StoreConflict { expected_seq: Seq },
    StoreIo { message: String },
    ToolExecution { message: String },
    InternalInvariant { message: String },
}

/// 保证确定性序列化的元数据映射
pub type OrderedMeta = BTreeMap<String, String>;
```

### 4.2 `crates/rx-state` — `#![no_std]` 两阶段纯状态核与修复后的 `QuiesceMachine`

```rust
#![no_std]
extern crate alloc;

use alloc::vec::Vec;
use rx_ir::{BatchId, Seq, SessionId};

/// 仅能由同模块内 `SessionFold::plan_batch` 构造，绝不实现 `Deserialize`
#[derive(Clone, Debug)]
pub struct AdmittedBatch<E> {
    session_id: SessionId,
    base_seq: Seq,
    writer_epoch: u64,
    batch_id: BatchId,
    events: Vec<E>,
    requires_fsync: bool,
    _seal: (),
}

impl<E> AdmittedBatch<E> {
    pub fn session_id(&self) -> &SessionId { &self.session_id }
    pub fn base_seq(&self) -> Seq { self.base_seq }
    pub fn writer_epoch(&self) -> u64 { self.writer_epoch }
    pub fn batch_id(&self) -> &BatchId { &self.batch_id }
    pub fn events(&self) -> &[E] { &self.events }
    pub fn requires_fsync(&self) -> bool { self.requires_fsync }
}

/// 两阶段无脑裂提交：`plan_batch(&self)` 验证并生成候选批（不改内存态）→
/// `store.append(&lease, batch).await` 落盘拿 `AppendReceipt` →
/// `commit_applied(&mut self, receipt, batch)` 推进内存态。
pub trait PureFoldState<E> {
    type Error;
    fn next_seq(&self) -> Seq;
    fn plan_batch(
        &self,
        session_id: SessionId,
        writer_epoch: u64,
        batch_id: BatchId,
        events: Vec<E>,
        requires_fsync: bool,
    ) -> Result<AdmittedBatch<E>, Self::Error>;
    fn commit_applied(&mut self, new_head_seq: Seq, batch: AdmittedBatch<E>) -> Result<(), Self::Error>;
}

/// 修复跨 Prompt 不复位 + 发包前传输失败回滚的纯单调时钟 Quiesce 状态机
#[derive(Clone, Debug, Default)]
pub struct QuiesceMachine {
    active_prompt: Option<u64>,
    first_dispatched: bool,
    stop_requested: bool,
    deadline_mono_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuiesceDecision { Proceed, Yield }

impl QuiesceMachine {
    pub fn begin_prompt(&mut self, prompt_id: u64, deadline_mono_ms: Option<u64>) {
        self.active_prompt = Some(prompt_id);
        self.first_dispatched = false;
        self.stop_requested = false;
        self.deadline_mono_ms = deadline_mono_ms;
    }

    pub fn before_request(&self, now_mono_ms: u64) -> QuiesceDecision {
        if !self.first_dispatched {
            return QuiesceDecision::Proceed; // 活性不变量：每 Prompt 首请求永不零进展让出
        }
        if self.stop_requested || self.deadline_mono_ms.is_some_and(|d| now_mono_ms >= d) {
            QuiesceDecision::Yield
        } else {
            QuiesceDecision::Proceed
        }
    }

    pub fn mark_request_dispatched(&mut self) { self.first_dispatched = true; }
    pub fn rollback_pre_dispatch_failure(&mut self) { self.first_dispatched = false; }
    pub fn request_stop(&mut self) { self.stop_requested = true; }
}
```

### 4.3 `crates/rx-api` — 零 `tokio` 契约叶子（`MaybeSend` + `CancelToken` + 3 阶段工具闭环）

```rust
use core::future::Future;
use core::pin::Pin;
use core::time::Duration;
use futures_core::Stream;
use rx_ir::*;
use std::sync::Arc;

// ---------- 1. WASM 友好的条件 Send/Sync 与 'static 异步边界 ----------

#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSync: Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Sync + ?Sized> MaybeSync for T {}

#[cfg(target_arch = "wasm32")]
pub trait MaybeSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSync for T {}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + MaybeSend + 'a>>;
pub type BoxStream<'a, T> = Pin<Box<dyn Stream<Item = T> + MaybeSend + 'a>>;

// ---------- 2. 零 tokio、带单调 CancelReason 的协作取消树 ----------

/// 内部基于 AtomicU8 + Weak 子节点列表 + Waker 通知，通过 loom 并发验证。
#[derive(Clone, Debug)]
pub struct CancelToken { /* Arc<CancelNode> */ }

impl CancelToken {
    pub fn new() -> Self { unimplemented!() }
    pub fn child_token(&self) -> Self { unimplemented!() }
    /// 单调写入：首次原因锁定，级联取消全部存活子节点
    pub fn cancel(&self, reason: CancelReason) { let _ = reason; }
    pub fn reason(&self) -> Option<CancelReason> { None }
    pub fn is_cancelled(&self) -> bool { self.reason().is_some() }
    pub fn cancelled(&self) -> BoxFuture<'static, CancelReason> { unimplemented!() }
}

// ---------- 3. 传输、模型与送达确定性契约 ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryCertainty {
    DefinitelyNotSent,
    HeadersSentBodyUnknown,
    StreamStarted { received_events: u32 },
    TerminalStopReceived,
}

#[derive(Clone, Debug)]
pub struct AttemptEvidence {
    pub certainty: DeliveryCertainty,
    pub http_status: Option<u16>,
    pub request_id: Option<Arc<str>>,
}

pub trait HttpTransport: MaybeSend + MaybeSync {
    fn execute(
        &self,
        req: HttpRequest,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<HttpResponse, AgentFault>>;
}

pub trait ModelProvider: MaybeSend + MaybeSync {
    fn provider_id(&self) -> &ProviderId;
    fn build_request(&self, req: &ModelRequest) -> Result<Arc<PreparedRequest>, AgentFault>;
    /// 全所有权 'static 流，可在任意任务/宿主/WASM 驱动，且不借用 self
    fn stream(
        &self,
        req: Arc<PreparedRequest>,
        attempt: AttemptContext,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<BoxStream<'static, Result<ProviderStreamItem, (AgentFault, AttemptEvidence)>>, (AgentFault, AttemptEvidence)>>;
}

// ---------- 4. 3 阶段工具契约：plan → admit → apply + 单次 ApprovalTicket ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolSource { Builtin, Mcp, Host }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConcurrencyClass { ReadOnlyParallel, KeyedParallel, ExclusiveSerial }

/// 封闭枚举：MCP/外部工具强制归入 External，核心永不信任其自报只读并行
#[derive(Clone, Debug)]
pub enum ToolPlan {
    Read { target: ToolTarget, effect_hash: EffectHash },
    Mutation(MutationPlan),
    Shell(ShellPlan),
    External { server: Arc<str>, tool: ToolName, args: RawToolArgs, effect_hash: EffectHash },
}

impl ToolPlan {
    pub fn effect_hash(&self) -> EffectHash {
        match self {
            Self::Read { effect_hash, .. } | Self::External { effect_hash, .. } => *effect_hash,
            Self::Mutation(m) => m.effect_hash,
            Self::Shell(s) => s.effect_hash,
        }
    }
}

/// 单次消费能力票据（私有构造，仅由 `PermissionGate` 签发）
#[derive(Debug)]
pub struct ApprovalTicket {
    pub session_id: SessionId,
    pub turn_id: TurnId,
    pub call_id: CallId,
    pub effect_hash: EffectHash,
    pub writer_epoch: u64,
    pub placement: ExecutionPlacement,
    pub approval_id: ApprovalRequestId,
    pub expires_at_mono_ms: u64,
}

pub trait Tool: MaybeSend + MaybeSync {
    fn spec(&self) -> &ToolSpec;
    /// 阶段 1（只读规划）：解析/校验参数、生成真实 Diff 预览或规范化 Shell 计划
    fn plan(&self, ctx: Arc<ToolCtx>, raw: RawToolArgs) -> BoxFuture<'static, Result<ToolPlan, AgentFault>>;
    /// 阶段 3（受票执行）：按值消费单次 ApprovalTicket，必须核验 effect_hash 与 placement
    fn apply(&self, ctx: Arc<ToolCtx>, plan: ToolPlan, ticket: ApprovalTicket) -> BoxFuture<'static, Result<ToolResult, AgentFault>>;
}

#[derive(Debug)]
pub enum PermissionVerdict {
    Allow(ApprovalTicket),
    Deny { reason: String },
    Hold { request_id: ApprovalRequestId, summary: String },
    Unavailable { reason: String }, // 离线/沙箱不可用：严格 Fail-Closed
}

pub trait PermissionGate: MaybeSend + MaybeSync {
    fn admit(
        &self,
        plan: Arc<ToolPlan>,
        ctx: PermissionContext,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>>;
}

// ---------- 5. 异步 FsHost / ShellBackend / SessionStore / Clock / EventSink ----------

#[derive(Clone, Debug)]
pub struct MutationPlan {
    pub target_path: String,
    pub parent_chain: Vec<DirIdentity>,
    pub preimage_hash: Option<Blake3Hash>,
    pub diff_preview: String,
    pub effect_hash: EffectHash,
    pub writer_epoch: u64,
}

pub trait FsHost: MaybeSend + MaybeSync {
    fn read_bounded(&self, path: String, max_bytes: u64) -> BoxFuture<'static, Result<ReadSnapshot, AgentFault>>;
    fn prepare_mutation(&self, req: MutationRequest) -> BoxFuture<'static, Result<PreparedMutation, AgentFault>>;
    /// 提交前重验父目录链 + 原像 BLAKE3 + ticket.effect_hash；原子替换；Drop 未提交暂存自动清理
    fn commit_mutation(
        &self,
        prepared: PreparedMutation,
        ticket: ApprovalTicket,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<CommittedMutation, AgentFault>>;
}

pub trait ShellBackend: MaybeSend + MaybeSync {
    fn placement(&self) -> ExecutionPlacement;
    fn run_captured(
        &self,
        req: CommandRequest, // 显式携带 SandboxPolicy + EnvProfile
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<CommandHandle, AgentFault>>;
    fn interact(
        &self,
        handle: CommandHandle,
        input: Option<Vec<u8>>,
        wait: Duration,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<CommandSnapshot, AgentFault>>;
    fn stop(&self, handle: CommandHandle, force: bool) -> BoxFuture<'static, Result<(), AgentFault>>;
}

#[derive(Clone, Debug)]
pub struct WriterLease {
    pub session_id: SessionId,
    pub epoch: u64,
    pub expires_at_ms: i64,
}

#[derive(Clone, Copy, Debug)]
pub struct AppendReceipt {
    pub new_head_seq: Seq,
    pub deduplicated: bool,
}

pub trait SessionStore: MaybeSend + MaybeSync {
    fn acquire_writer(&self, session_id: SessionId) -> BoxFuture<'static, Result<WriterLease, AgentFault>>;
    fn append(&self, lease: WriterLease, batch: rx_state::AdmittedBatch<SessionLogEvent>) -> BoxFuture<'static, Result<AppendReceipt, AgentFault>>;
    fn load(&self, session_id: SessionId, after: Seq) -> BoxFuture<'static, Result<Vec<SessionLogEvent>, AgentFault>>;
    fn fork(&self, source: SessionId, at_seq: Seq) -> BoxFuture<'static, Result<SessionId, AgentFault>>;
    fn put_blob(&self, bytes: Vec<u8>, mime: Arc<str>) -> BoxFuture<'static, Result<BlobRef, AgentFault>>;
    fn get_blob(&self, hash: Blake3Hash, offset: u64, limit: u64) -> BoxFuture<'static, Result<Vec<u8>, AgentFault>>;
}

pub trait Clock: MaybeSend + MaybeSync {
    fn now_wall_ms(&self) -> i64;
    fn now_monotonic_ms(&self) -> u64;
    fn sleep(&self, dur: Duration, cancel: CancelToken) -> BoxFuture<'static, Result<(), CancelReason>>;
}

pub trait EventSink: MaybeSend + MaybeSync {
    /// 高频流式 Delta（满队列允许合并/丢弃，永不阻塞核心）
    fn emit_delta(&self, env: EventEnvelope);
    /// 生命周期、权限审批与终态事件（背压保证投递）
    fn emit_critical(&self, env: EventEnvelope) -> BoxFuture<'static, Result<(), AgentFault>>;
}

pub trait SubagentSpawner: MaybeSend + MaybeSync {
    fn spawn(&self, spec: SubagentSpec) -> BoxFuture<'static, Result<AgentId, AgentFault>>;
}

pub trait HostRuntime: MaybeSend + MaybeSync {
    fn fs(&self) -> Arc<dyn FsHost>;
    fn shell(&self) -> Arc<dyn ShellBackend>;
    fn clock(&self) -> Arc<dyn Clock>;
    fn events(&self) -> Arc<dyn EventSink>;
    fn http(&self) -> Arc<dyn HttpTransport>;
    fn spawn(&self, fut: BoxFuture<'static, ()>);
}

// 占位契约数据结构（完整字段在 V0 rx-api 子模块展开）
pub struct HttpRequest;
pub struct HttpResponse;
pub struct ModelRequest;
pub struct PreparedRequest;
pub struct AttemptContext;
pub struct ProviderStreamItem;
pub struct ToolSpec;
pub struct ToolCtx;
pub struct ShellPlan { pub effect_hash: EffectHash }
pub struct PermissionContext;
pub struct DirIdentity;
pub struct ReadSnapshot;
pub struct MutationRequest;
pub struct PreparedMutation;
pub struct CommittedMutation;
pub struct CommandRequest;
pub struct CommandHandle;
pub struct CommandSnapshot;
pub struct SessionLogEvent;
pub struct SubagentSpec;
```

### 4.4 `crates/rx-core` — 可重试、取消安全、非 Panic 的 `OpenTurnGuard`

```rust
use rx_api::{AppendReceipt, SessionStore, WriterLease};
use rx_ir::{AgentFault, SessionId, TurnId, TurnOutcome};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardState { Open, Settled }

/// 取消安全且可重试的回合终结守卫：
/// 1. 仅在 store.append 返回持久化 AppendReceipt 后置 Settled；
/// 2. 瞬态存储失败把 Self 原样返还给调用方重试，DB 按 (session_id, turn_id) 幂等去重；
/// 3. Drop 绝不 panic，仅记录高严重度错误并标记会话需要从存储重水化。
pub struct OpenTurnGuard {
    session_id: SessionId,
    turn_id: TurnId,
    lease: WriterLease,
    state: GuardState,
}

impl OpenTurnGuard {
    pub fn open(lease: WriterLease, turn_id: TurnId) -> Self {
        Self { session_id: lease.session_id.clone(), turn_id, lease, state: GuardState::Open }
    }

    pub async fn settle(
        mut self,
        store: &dyn SessionStore,
        outcome: TurnOutcome,
        batch: rx_state::AdmittedBatch<rx_api::SessionLogEvent>,
    ) -> Result<AppendReceipt, (AgentFault, Self)> {
        let _ = outcome;
        match store.append(self.lease.clone(), batch).await {
            Ok(receipt) => {
                self.state = GuardState::Settled;
                Ok(receipt)
            }
            Err(fault) => Err((fault, self)),
        }
    }
}

impl Drop for OpenTurnGuard {
    fn drop(&mut self) {
        if self.state != GuardState::Settled {
            // 仅记录结构化告警并由 SessionActor 置毒化标记触发下次恢复修复，绝不 panic
            let _ = (&self.session_id, self.turn_id);
        }
    }
}
```

---

## 五、V0 → V1 → V2 演进路线图、12 条 Day-1 不变量与 CI 退出门禁

### 5.1 三阶段路线图

| 阶段 | 周期参考 | 核心交付范围 | 明确不做（防范围蔓延） | 退出门禁（Exit Gate） |
|---|---|---|---|---|
| **V0：Headless 铁核闭环** | 8–10 周 | • 11 生产 crate 虚拟 Workspace + `rx-testkit` + `xtask`<br>• `rx-ir`/`rx-state` `#![no_std]` + `rx-api` 零 `tokio` 契约 + `rx-core` 编排核<br>• `rx-session`（SQLite WAL + FTS5 + BLAKE3 CAS + `WriterLease` + 崩溃恢复 + `rx export`）<br>• `rx-providers`（`reqwest 0.13`+`ring` + Sans-IO SSE + `SchemaLowering` + Anthropic/OpenAI Responses/OpenAI Chat）<br>• `rx-platform`（Win Job+ConPTY+`pwsh` / Unix supervisor+PTY / 异步原子 `FsHost` / `vte` 清洗）<br>• `rx-workspace`（`ignore`/`grep`/`AGENTS.md`/`ReadTracker`/`MutationEngine`）<br>• `rx-tools`（8 内置工具 + 按模型族自适应 `edit_file`/`apply_patch`）<br>• `rx-permissions`（`Ask`/`Deny` + Stage 0 硬禁 + `ApprovalTicket`）<br>• `rx-cli`（`rx ask` + `--json`/`--stream-events` NDJSON + `rx doctor`）<br>• 确定性抽取式 Compaction | TUI、ACP、MCP、Skills 激活、Hooks、Subagent、LLM `auto` 审查器、OS 强沙箱实现、Gemini、WASM/N-API、远程沙箱 | 1. `cargo xtask check-arch` 全绿<br>2. `wasm32-unknown-unknown` 编译 `rx-ir/state/api/core` 全绿<br>3. `proptest` 覆盖 `SessionFold`/`RecoveryMachine`/`QuiesceMachine`/SSE 分块/编辑匹配<br>4. 任意崩溃点恢复测试零悬空 `tool_use`、零双提交<br>5. Win/macOS/Linux 三平台真跑 Job/ConPTY/symlink 逃逸集成测试 |
| **V1：生产级交互与安全闭环** | 6–8 周 | • `rx-tui`（`ratatui 0.30` Inline + `insert_before` + Alt-Screen 审批弹窗 + `ComposerWidget` + Markdown/高亮/Diff）<br>• `rx-acp`（`agent-client-protocol 3.6` + `_rx/*`）<br>• `rx-mcp`（`rmcp 3.12` stdio/Streamable HTTP + `oauth2 5` PKCE + Schema 哈希钉扎 + 固定 `toolbox`）<br>• `rx-hooks`（`rx trust` 哈希签批 + 沙箱执行）<br>• **OS 内核沙箱**：Linux `landlock`+`seccomp`、macOS Seatbelt、Windows **AppContainer + Job**<br>• Gemini GenerateContent 协议适配<br>• `RFDSO` 账本 + LLM 摘要 + 确定性 `CompactionLint` + 可选原生块（带 `replay_fallback`）<br>• Escalate/Deny-Only `auto` 审查器<br>• `keyring 4.2` + `rx sessions` FTS5 检索 + `/trace` 脱敏环 | 远程沙箱 bring-back、多 Agent Subagent、`rx mcp call` 旁路、N-API/WASM SDK、Gemini 显式远程缓存 | 1. `tools[]` 全程字节不变与 `prefix_extends` 断言通过<br>2. 恶意 MCP 描述/Hooks/仓库配置红队注入测试 100% 拦截<br>3. Linux/macOS/Windows 沙箱逃逸与 Fail-Closed 测试全绿<br>4. `ratatui::TestBackend` + `insta` 覆盖宽字符/resize/转义注入 |
| **V2：多 Agent、远程沙箱与嵌入式 SDK** | 8–12 周 | • Subagent 异步邮箱 + `SubagentIsolation`（`ReadOnly`/`WorktreeIsolated`/`SerialWorkspaceLease`）+ 全局 `BudgetLedger` + `select!` 审批冒泡 + `ParentOutlivesChildren` 级联清理<br>• 远程 `ExecutionBackend`（Sync → 远端执行 → 三方冲突回写，远端删除永不删本地，`AdmissionFingerprint` 绑定）<br>• `rx mcp call` 本地 Named Pipe/Unix Socket 旁路<br>• `rx-napi`（`napi-rs`）与 `rx-wasm`（`wasm-bindgen` + 宿主 Store/Transport）<br>• Gemini `cachedContents` 显式缓存；可选 `stateright` 验证 `SessionFold`/`WriterLease` | 分布式跨机集群编排、Cache Warmer（永久砍掉） | 1. 并发可写 Subagent Worktree seed/merge 与非 Git 串行退路测试通过<br>2. 子审批冒泡并发压力测试零死锁<br>3. `rx-wasm` 在浏览器/Worker 实跑端到端假流回合 |

### 5.2 12 条 Day-1 绝不可退让的不变量

1. **纯核铁律**：`rx-ir`/`rx-state` 保持 `#![no_std]` + `alloc`；`rx-core`/`rx-api` 零 `tokio`、零 UI、零文件系统/进程/网络 IO、零全局业务状态。
2. **单一 `unsafe` 隔离箱**：全仓库仅 `rx-platform` 允许经 `// SAFETY:` 注释的最小 OS 封装 `unsafe`，其余 14 个生产 crate 一律 `#![forbid(unsafe_code)]`。
3. **意图先行与单次终结**：`ToolIntent` 先持久化再执行；每回合最多一次数据库唯一终态记录；崩溃恢复只补齐 `UnfinishedOnCrash`，永不盲目重跑副作用。
4. **3 阶段受票闭环**：所有工具执行必经 `plan → admit(&ToolPlan) → ApprovalTicket → apply`；无票不执行，票据绑定 `effect_hash + writer_epoch + placement`。
5. **写前读验证与原子落盘**：已有文件的 `edit`/`write`/`apply_patch` 必须通过 `ReadTracker` 校验未漂移，提交前重验父目录链与原像 BLAKE3，拒绝 symlink/junction 逃逸。
6. **KV-Cache 前缀几何铁律**：系统前缀与 `tools[]` 会话内严格单调/冻结；动态变更只走尾载注记；保留标签必经 `&lt;` 防伪转义；MCP 描述绝不进入系统前缀。
7. **Fail-Closed 安全底线**：Stage 0 硬拒绝在 `AllowAll` 下依然生效；LLM `auto` 审查器只能升级/拒绝，永不降级确定性规则；请求沙箱不可用时直接拒绝，绝不静默裸跑。
8. **单写者与防脑裂**：`SessionFold` 两阶段提交 + `WriterLease` epoch fencing + `expected_seq` CAS + `batch_id` 幂等，杜绝多进程与崩溃瞬态脑裂。
9. **密钥零泄露**：`CredentialStore` 禁默认明文回退；子进程洁净 env 白名单；日志/Trace/错误体截断前经多编码 `SecretRedactor` 脱敏；内存凭证 `secrecy` + `zeroize`。
10. **Windows 一等公民进程树**：Windows 每命令原子入 Job（`PROC_THREAD_ATTRIBUTE_JOB_LIST` + `KILL_ON_JOB_CLOSE`），非交互走匿名管道，仅 `tty=true` 走 ConPTY；Unix 用 supervisor + `setsid` + `SIGSTOP`/`SIGKILL` 反竞争杀树。
11. **有界输入与防终端注入**：HTTP 体、SSE 行、工具输出（>16 KiB 外置 CAS Blob）、`ProviderReplay`（≤1 MiB）、MCP/Hook 载荷全部有界；全部外源文本经 `vte` 清洗后才允许进入展示层。
12. **确定性零 Sleep 测试纪律**：时间全部经 `Clock` 注入，状态机与协议编解码全覆盖 `proptest` + `insta`，CI 硬禁裸 `sleep`。
