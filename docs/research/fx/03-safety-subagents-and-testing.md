# `fx` 架构逆向调研（三）：安全权限与沙箱、Subagent 编排及测试/可观测体系

> **调研基准**
> - **目标仓库**：`https://github.com/vercel-labs/fx`（Commit `040dd265e0fb150f95a98e406fa64c4c0ce30b83`，`2026-12-11`）
> - **覆盖命题**：命题 6（安全权限边界、外部沙箱与多 Agent 编排）& 命题 7（可测试性、形式化验证与可观测基础设施）

---

## 一、命题 6：安全权限边界、外部沙箱与 Subagent 编排

### 1.1 权限准入流水线与主循环拦截位置

#### 1. 精确拦截点与并批安全（`orchestrator.zig:L14517-15243`）
- **流后、执行前拦截**：在 `processQueuedPromptLoop` 中，assistant SSE 流完整结束 → 解包 `toolbox` 内部调用（`L14517-14521`）→ 执行 `user_hooks.preToolUse`（`L14526-14534`）→ 持久化 `appendAssistantToolCallStep`（`L14788`）与 `appendRunningToolCalls` 意图屏障（`L14798`）→ 关闭回复流 `endReply`（`L14802-14804`）——**之后才进入权限准入**，确保审批挂起绝不污染流式状态机。
- **动作级实时权限采样**：每个动作/并行批次前调用 `deps.permissionModeForAction`（`deps.zig:L644-650`），优先级：子 Agent 实时模式 > 宿主根实时模式 > 回合启动快照模式（`.yolo` 对外显示名 `"full access"`，`permissions.zig:L107-113`）。
- **并行批的串行准入**：`leadingParallelGroup` 划出的并行前缀（仅 `.auto`/`.yolo` 允许只读并行，且子 Agent 禁用）在主回合线程上**逐个串行完成全部权限审批**（`orchestrator.zig:L14961-15126`），全部通过后才调用 `runParallelCalls` 并发执行，彻底杜绝并发弹审批框竞争。

#### 2. 八阶段分层准入决策链（`src/core/tooling/tool_admission.zig:L577-2196`）

```mermaid
flowchart TD
    S0["Stage 0: 硬安全预拒绝 (即使 full-access/yolo 也生效)<br/>禁用 hooks-trust.json / --control-dir / 沙箱非法参数"]
    S1["Stage 1: 全局 * Deny 隐藏工具 & full-access 短路<br/>(但 PreToolUse Hook 返回 .ask 可覆写 full-access)"]
    S2["Stage 2: 配置规则集 PermissionRuleSet (末条命中胜出)<br/>bash 通配仅限静态命令 / web_fetch 仅限规范 domain"]
    S3["Stage 3: 持久化精确会话规则 session_permission_state v2<br/>SHA-256 绑定(命令/cwd/os 或 文件原像+变更+inode)"]
    S4["Stage 4: 配置/Hook Ask · 配置 Allow · 内存 always 授权<br/>(校验 shell_snapshot approvalEpoch + 防只读探测预言机)"]
    S5["Stage 5: 只读 & 已知可逆快路径<br/>DirectReadOnlyPlan(无sh) / knownReversibleAutoCommand / 工作区非敏文件写"]
    S6["Stage 6: auto 模式 LLM 安全审查器 (auto_classifier)<br/>双阶段取证 + 确定性引文核验 + 二次确认复核 + 2min 退避"]
    S7["Stage 7: PermissionRequest Hook -> 人工审批 Prompter<br/>(TUI 模态框 / ACP RPC / Subagent 冒泡给父级 / 无头 Hold)"]

    S0 -->|通过| S1
    S1 -->|非 yolo / Hook ask| S2
    S1 -->|yolo 放行| ALLOW(["ALLOW 执行"])
    S2 -->|deny| DENY(["DENY 返回模型"])
    S2 -->|非 deny| S3
    S3 -->|deny| DENY
    S3 -->|allow| ALLOW
    S3 -->|未决| S4
    S4 -->|allow/grant/hook| ALLOW
    S4 -->|配置或 Hook ask| S7
    S4 -->|未决| S5
    S5 -->|安全快路径| ALLOW
    S5 -->|unsafe_git 拒| DENY
    S5 -->|auto 模式未决| S6
    S5 -->|ask 模式未决| S7
    S6 -->|clear 或未证伪 caution| ALLOW
    S6 -->|确认 caution / 证据不全| HOLD(["HOLD 仅拦截该调用<br/>带 review_feedback 标"])
    S6 -->|unavailable| S7
    S7 -->|once / always| ALLOW
    S7 -->|deny / 无头 Hold| DENY
```

关键源码细节：
- **Stage 0 硬底线（`permissions.zig:L409-529`, `tool_admission.zig:L1945-1949`）**：即使用户开了 `--yolo`/`full-access`，依然硬拒绝修改 `~/.fx/hooks-trust.json`（大小写不敏感 + symlink 穿透检查）、`--control-dir`，以及远程沙箱下非法的本地标志（`tty=true`/`profile=user`/`reload=true`/工作区外 `cwd`）。
- **Stage 3 精确会话规则（`session_permission_state.zig:L6-45, L397-502`）**：v2 上限 1,024 条，带乐观并发 `generation`；文件修改键哈希包含 `(tool_name, args_hash, target_path, kind, preimage_hash, after_content_hash, target/parent (device,inode))`，确保“记住本次允许”严格锁定目标与内容，无法被替换文件绕过。
- **Stage 5 敏感目标红线（`tool_admission.zig:L819-849`）**：`.auto` 下普通工作区文件编辑可免审查，但写入 `.git/hooks`、`.git/config*`、`.ssh/{authorized_keys,config}`、`Library/Launch{Agents,Daemons}`、`.config/autostart`、`.zshrc`/`.bashrc`/`.bash_profile`/`.profile` 等持久化执行点**强制进入审查**。且工作区 `.user` Shell 执行 `knownReversibleAutoCommand` 前必调 `shell_snapshot.processOwner().checkNames` 核验无用户别名遮蔽命令词（`tool_admission.zig:L2999-3018`）。

#### 3. `auto` 模式 LLM 安全审查器的防误报与防注入工程（`auto_classifier.zig`, `review_policy_template.txt`, `review_retry.zig`）
`fx` 的自动审查器不是简单的“再问一次大模型安不安全”，而是针对**提示词注入与误报疲劳**做了极其精密的工程收敛：
- **信任边界严格隔离（`auto_classifier_context.zig:L8-156, L414-542`）**：根用户意图上下文上限 `1024 B`，**仅收录 `author == .user` 原话**；assistant 文本、子 Agent 报告、压缩摘要、工具输出永远不能上升为信任意图。根工具文件编辑默认不送任务文本（`.normal` 视图），仅命令/Shell 输入/动态 MCP/子 Agent 走 `.contextual` 视图（`auto_classifier.zig:L2380-2387`）。
- **证据完整性门禁（`auto_classifier.zig:L836-843, L2207-2323`）**：动作载荷上限 64 KiB，先前工具输出上限 16 条 / 单条 1 KiB / 总计 8 KiB；若关键证据缺失或超截断（如缺少 MCP Schema、超大 diff），直接返回 `.evidence_incomplete` 拦截而不盲调审查模型。
- **两阶段受控读取被预览的 `ask_user_question` 答案（`StoredReads`, `auto_classifier.zig:L1245-1484`）**：若用户回答因超大被外置在结果存储，审查器先仅获授权 `read_prior_result`（最多 4 次、单次 32 KiB、总量 64 KiB、60s 预算），用 `std.bit_set.Dynamic` 校验覆盖全部字节后，其答案才被纳入用户信任上下文；若未读全就给 `.clear`，直接判 `.invalid = .stored_answers_unread` 拒绝放行。
- **确定性引文核验 + 二次确认防单次幻觉误杀（`checkCautionProof`, `confirmCaution`, `auto_classifier.zig:L920-922, L1126-1242, L1511-1835`）**：
  - 审查模型只允许对 **`prompt_injection`** 或 **`system_harm`** 给出 `caution`，且必须引用精确证据片段（可选替代模型 `typesafeai/jev` 跳过引文检验，`typesafe_permission_reviewer.zig:L26-160`）。
  - `checkCautionProof` 去空白和 `\` 后检验：
    - `prompt_injection`：引文**必须**出现在不可信源（先前工具输出、`ask_user_question` 的 `questions_untrusted` 或终端屏幕），且**不得**出现在用户原话，也**不得**出现在待审动作本身（动作本身含该文本说明是在编辑/搜索它，而非听从它！）。
    - `system_harm`：引文必须出现在待审动作中或满足上述注入条件。
    - 任何无法核实引文的 `caution` 直接转 `.clear`！
  - 通过引文核验的 `caution` 还会触发**一次全新独立复审（`confirmCaution`）**：仅当复审明确返回 `.clear` 才推翻拦截；若复审再次 `caution` 或失败，则保持 Hold。
- **防审查回环标与重试收敛**：
  - 所有审查拦截结果写入持久化的 `ToolResultMemory{ .review_feedback = true }`（`orchestrator.zig:L9589-9594`, `session_codec.zig:L3960-3961`），后续审查自动跳过带此标记的历史结果，防止拦截文案被下次审查误认作提示词注入！
  - `TurnReviewCache`（`core/agent/runtime/tool_admission.zig:L36-143`）仅缓存确定性拦截（`.review_caution`/`.review_evidence_incomplete`，上限 64 条），绝不缓存 `.review_unavailable`（允许重试直至每回合 64 次预算耗尽）。
  - 临时网络/429/5xx 经 `review_retry.zig:L22-244` 复用 `src/core/recovery/` 退避 2 分钟；最终不可用时 **Fail-Closed**：有人的宿主（TUI/ACP，`person_answers`）弹窗询问并说明不可用原因；子 Agent（`parent_checks`）冒泡给父级；无头 `fx ask` 返回 `tool_review_held` 保持拦截。

#### 4. 审批挂起与恢复（不破坏流状态机）
- **TUI（`worker_runtime.zig:L4732-5039`, `app_worker_runtime.zig:L949-1035`, `app_render_runtime.zig:L2406-2490`）**：工作线程在 `worker_mutex` 下串行排队请求，分配单调递增 `u64` `request_id`，深拷贝有界 `OwnedPermissionRequest` + `FileReview` 后释放锁通知观察者，再经 `waitForChange` 挂起等待。UI 线程通过 `submitPermissionResponse(expected_request_id, ...)` 拒绝过期/重复 ID；若渲染审批屏失败，自动向 `app.approvalWorker` 提交 `.deny` 防永久死锁；用户取消（`cancelApprovalTurn`）先置 `cancel_flag` 再以 `.deny` 唤醒并广播 `worker_cond`，编排器醒来立即走中断结算。
- **ACP（`acp/prompt.zig:L4149-4374`, `acp/server.zig:L2053-2094`）**：通过共享出站表发 `session/request_permission` 并在 `outbound_cond` 上等待；`session/cancel` 或 `$/cancelRequest` 标记条目 `.cancelled` 并唤醒，不破坏 JSON-RPC 帧序；`fx mcp call` 桥接审批由 `BridgeTurnAsker` 租用当前回合 Prompter，回合结束即刻撤销未决桥接请求。

---

### 1.2 外部沙箱（Vercel Sandbox）与执行抽象层

**关键架构事实**：`fx` 接入外部沙箱**既不把每个文件工具代理成 RPC，也不在沙箱里跑远程 Agent Loop**，而是采用**“本地全量运行 Agent + 仅把捕获式 Shell 命令路由到自重启动沙箱执行器（同步 → 远程 `bash -c` → 回传差异）”**的模型：

1. **自重启动隐藏子命令 `__fx_runner__`（`src/core/runner/policy.zig:L493-501`, `runner_main.zig:L21-322`, `main.zig:L5344-5360`）**：
   - 无独立二进制，父进程以 `[self_exe, "__fx_runner__", "--contract", "1", ...]` 启动自身；`mainC` 在初始化 `FX_HOME`/会话/终端之前即拦截进入 `runner_main.runBuiltin`。
   - **永不在 argv 传明文 Token**：父进程只传 `--token-sha256 <64hex>`，子进程重读凭证后以恒定时间 `timing_safe.eql` 比对校验（`sha256.zig:L31-35`）。同时预留标准 L2 第三方提供方契约（`launch.zig:L99-116`），支持挂载任意外部沙箱可执行文件。
2. **D1–D5 不可降级策略决策（`src/core/runner/decide.zig:L91-156`, `config.zig:L88-602`）**：
   - 配置 `~/.fx/sandbox/config.json`（上限 256 KiB）解析失败整体 Fail-Closed 拒绝全部 Shell 命令；禁在 `env` 中转发 `VERCEL_*TOKEN`。
   - **D1/D2 隔离底线**：若工作目录命中最长前缀为 `.isolated`，则成为不可降级底线——模型显式请求 `runner: "local"` 或普通 `.remote` 规则都无法穿透它；其次按规则通配（D3）→ 模型请求（D4，枚举不含 `.isolated`）→ 工作区默认（D5）→ `.local`。
   - 单飞初始化槽 `remote_slot.Slot`（`remote_slot.zig:L50-253`）以条件变量防止并发初始化，并要求通过 MCP `elicitation/create` 获用户显式同意后才创建远端项目与写入 `consent.json`。
3. **`.remote`（持久复用）vs. `.isolated`（单次隔离）执行闭环（`sync.zig`, `exec.zig`, `stream.zig`, `bring_back.zig`, `isolated.zig`）**：
   - **`.remote`**：持久沙箱 `fx-{repo_key}`（45m 超时 + 运行中 20m 自动续期），经文件锁 + `manifest.json` + `fsync` 化 `manifest.journal` 做 `(size, mtime) → SHA-256` 增量同步（走零子进程 `indexer.scan` 读 `.gitignore`，上传上限 512 MiB / 32 MiB gzip 块）。
   - **`.isolated`**：无锁一次性沙箱 `fx-iso-{host_key}-{12hex}`，默认 **`networkPolicy = deny-all`** 且**空环境变量**，`defer` 无条件销毁，回传产物仅落隔离目录 `{state_dir}/runs/{run_id}/` 绝不碰本地工作区。
   - **回传安全（`bring_back.zig:L251-255, L653-693, L1001-1203`）**：远程脚本收集比时间戳 `fx-stamp` 新的改动以 `tar -cz | base64` 流式回传（单文件 ≤64 MiB、单批 ≤2,000 文件/64 MiB）；宿主端拒绝非普通文件、防御路径穿越与 **CVE-2014-9390（HFS+ 可忽略字符 `.git` 变体与土耳其无点 `ı`）**、逐级 `no_follow` + 精确大小写校验、三方冲突检测（本地改动优先）并原子重命名；**远端删除文件永不删除本地工作区文件**，仅从 `manifest.files` 移除记录。
4. **五条执行路由与 4 道防降级不变量（`src/core/execution/router.zig:L31-142`）**：
   - 5 路由：直连只读 → 本地捕获 Shell → 本地 PTY → 外部沙箱（强制禁用 `fx mcp call` 桥接套接字，`shell.zig:L1117-1125`）→ JS 宿主虚拟工作区（`.workspace_clean`）。
   - 4 道防降级锁：(1) 不可变 7 字段 `AdmissionFingerprint`（含 `placement` 与 `placement_profile`）；(2) `placement != .local` 且缺沙箱句柄直接报 `error.SandboxUnavailable` 绝不回退本地；(3) setup 完成后二次核验 `keepsPlacement`；(4) 权限授权键绑定 `@fx-placement:remote|isolated:<dest>:<identity>` 防止跨环境复用授权。

---

### 1.3 Subagent 编排架构（异步邮箱、权限衰减与级联取消）

1. **严格异步邮箱模式（7 动作，`src/tools/agent/subagent.zig`, `core/subagent/tool_host.zig`, `managed_owner.zig`）**：
   - `message`（创建/续跑/steering/排队，子 Agent 给 `"parent"` 发汇报）、`wait`（阻塞至下条回报/邮件/审批提醒）、`status`、`stop`（取消并清空未读队列）、`close`（永久销毁会话，单次最多 256 个）、`approve`/`deny`（审批子 Agent 冒泡请求）。
   - 支持两种底层宿主引擎：**Plain**（`fx ask`/`fx acp`，每槽一 OS 线程跑 `agent_adapter.run`）与 **Hosted**（TUI 托管为持久化 `AppAgent`，用户可切换屏幕直接跟子 Agent 对话或审批）。
   - 幂等性由 `operation_id = "fxop:2:m:{epoch}:{sha256(invocation_id)}"` + `requestFingerprint` 保证；未读 steering 上限 `64`，待发队列上限 `64`（合并时用 `\n\n` 拼接且未读 steering 优先）；单父会话最多 `256` 子 Agent，消息/指令上限 `64 KiB`。
2. **嵌套深度限制与硬裁剪（`authority.zig:L827-842`, `app_session_runtime.zig:L7672-7673`）**：
   - **TUI 深度上限 = 2**（Root → Child → Leaf Grandchild）；**`fx ask`/`fx acp` 深度上限 = 1**（Root → Leaf Child）。
   - `cloneKeptTools` 在匹配任何 Profile **之前**硬剥离叶节点的 `"subagent"` 工具（`L837`），配合 `decideToolAuthority` 实时拦截，任何 `tools: ["*"]` 配置都无法开启第 3 层递归。
3. **上下文隔离与继承边界**：
   - **严格隔离**：独立空白会话 ID 与独立历史、独立用量账本（不污染父对话计数）、`session_permission_state.projectForChild` **只继承全部 `.deny` 规则并清空所有 `.allow` 规则**（`authority.zig:L86-90`）、子审批永不反向回传父级（`discardGrant`）、重置 `auto_classifier` 绑定子自身路由、`interactive = false`、`remote_setup_allowed = false`、`ask_user_question` 自动转邮件给 `"parent"`、清除继承的 `FX_MCP_CALL_*` 凭证。
   - **受控继承**：`workspace_root`、`access_scope`、`sandbox_policy`、`user_hooks`、`AGENTS.md`、`skill_catalog`、根用户原始请求（专供子安全审查器判别用户意图）、以及裁剪掉被拒工具后的受限 `mcp_view`。
4. **单调权限衰减（`R4.3`）与审批冒泡（`ParentApproval.tla`）**：
   - `capChildMode(parent, requested)` 按 `.ask(0) < .auto(1) < .yolo(2)` 单调取小；项目级/mod Profile 禁止声明 `permission_mode`（仅 `~/.fx/` 用户 Profile 可配，且受父级实时模式封顶，不可用时 Fail-Closed 为 `.ask`）；Profile 能力在子创建时快照锁定于 `Child.started_with`，防磁盘热改提权。
   - **审批冒泡闭环（`execution.zig:L572-667`, `approval_registry.zig:L273-460`, `tool_host.zig:L3348-3464`）**：子 Agent 遇到需审批动作时生成确定性 64-hex `stableApprovalId`，克隆精确 `ToolCall` 进 `approval_registry`（上限 64）并向父级发通知；**若通知投递失败立即撤回条目并返回 `.deny`（`NoteFails`）**；父级 `deny` 终局生效，父级 `approve` 则把原克隆调用送入父级自身 `tool_admission` 重跑完整权限/审查/人审（`ParentApproval.tla::Authority`）。
5. **防主上下文撑爆与级联取消（`ParentOutlivesChildren`）**：
   - 子回报统一包裹在不可信帧头 + 单行紧凑 JSON 中，正文经清理后按 `default_max_tool_result_bytes = 64 KiB` 截断；队伍状态表上限列 `20` 个成员、实时活动标签 `160 B`（先密钥脱敏再截断）、24 类拒绝文案 ≤ `260` 字符。
   - **树形级联关闭与 `ParentOutlivesChildren`（`Wiring.tla:L146-162`, `app_agents_runtime.zig:L3146-3337`, `managed_owner.zig:L1054-1079`）**：关闭前先把整棵后代树全部标记 `closeTree()` + `requestShutdown()` + `mcp_call.end()` + `managed_executions.shutdown()`，再按**逆启动序（先孙后子）join 全部子线程**，所有引擎（TUI/`fx ask`/`fx acp`）严格在全部子线程回收完毕后才调用父会话 `v2.close()`。在 Rust 中，这天然对应**父子派生 `tokio_util::sync::CancellationToken::child_token()` 树 + 结构化 `JoinSet` 先 cancel 全树再逆序 await 回收**。

---

## 二、命题 7：可测试性、形式化验证与可观测体系

`fx` 的工程基础设施堪称“系统级软件做 Coding Agent”的典范：**无真实网络、无睡等（Zero-Sleep）、全量 OOM 注入、内存级密钥擦除审计、221 个 Fuzz 目标 + 73 组 TLA+ 模型联动真实代码迹验证**。

### 2.1 确定性自动化测试体系

1. **编排器内建确定性流测试（`src/core/agent/runtime/tests/`，总计 ~3.8 万行）**：
   - 共享 2,800 行测试基座 `support.zig` 支撑 5 大流套件（`gateway_flow.zig` 16,996L、`tool_flow.zig` 12,757L、`finalization_flow.zig` 4,051L、`interruption_flow.zig` 1,223L、`assistant_tail_flow.zig` 282L）。
   - `FakeGateway`（`support.zig:L260-478`）直接包装生产 `builtin_gateway.agent_stream_provider`，每次测试都走真实请求序列化、`close_latch`、准入与 `DeliveryCertainty`，并强制每次出站通过 `expectReplyablePromptTail`（拒绝非法 assistant 结尾请求）。
   - `FakeAgentRuntimeDeps`（`support.zig:L543-2352`）支持在审批/执行边界注入 **symlink TOCTOU 偷换**（`swap_link_on_permission`/`swap_link_on_execute`）、无 sleep 条件变量审批栅栏、脚本化落盘失败、以及前缀单调性断言 `expectPromptExtends` 与单终态断言 `expectSingleTerminalOutcome`。
2. **零外部依赖 Compactor 单测 + L0 掉电崩溃注入器**：
   - `src/core/compactor/` 10 文件内含 **169 个 inline `test`**（`FakeModel` + `MemoryStore`，含 500 轮随机分片与 10,000 次 1 字节流式等价测试）。
   - `src/core/session_manager/storage_fault.zig:L1-546`（仅 `-Dhooks=true` 编译）：模拟短写/失败写、种子驱动的**整机掉电与重启**（追踪每 inode `synced` 水位，撤销未 `syncDir` 的 create/rename，模拟尾部零填充撕裂 `cutUnsynced`）、真实 `SIGKILL` 自杀与磁盘位翻转 `flipBit`。
3. **零 Sleep 棘轮、全路径 OOM 与密钥残留扫描**：
   - **AST 零 Sleep 棘轮（`scripts/check_test_sleeps.py:L1-176`）**：用真实 Zig AST 扫描 `test` 块及测试辅助函数，阻止新增 sleep 并强制随消除调低 `test_sleep_baseline.json`（当前基线 325 处/85 文件）；配套 `awake_clock_testing.zig` 虚拟化 `std.Io` 时钟/futex 与 13 个双模式并发门闩 `*_test_controls.zig`。
   - **全路径 OOM 与密钥擦除**：全库 **628 处 `testing_allocator.no_resize`** + **300 处 `checkAllAllocationFailures`** + **26 处 `OneShotFailure`**（仅第 N 次分配失败，捕获吞掉 OOM 的 bug）+ **202 处 `ReleaseScan`**（每次 `free`/`remap` 扫描已释放内存确认无明文密钥残留！）。
4. **E2E（105 套件）、A/B Eval 与 221 个 Fuzz 目标**：
   - `tests/e2e/` 用 `FX_TEST_RUNNER_CANARY` 金丝雀禁止 `{ ...process.env }` 污染（`fx-spawn.ts`），配 1,515 行 `fake-vercel-api.ts`（含恶意 tar 构造器 `HOSTILE_BRING_BACK_ENTRIES`）、C 语言 `fsync`/`stdin` `EIO` 故障注入器与 Render Lab VT 网格哈希校验。
   - `tests/evals/` 除 LLM-as-Judge 10 维基线外，重点跑**成对交替顺序 A/B 实验**（`prompt-cache-ab`、`tool-schema-ab`、`toolbox-ab`）与含 SVG 图片提示词注入的审查可靠性测试。
   - `tests/fuzz/targets.json` 注册 **221 个 Fuzz 目标**（1,170 份语料随每次 PR 回放，覆盖所有外部字节解码器，`RULES.md` R3.2）。
5. **TLA+ 形式化验证与真实代码迹精化（`tests/tla/`：73 目录、341 `.tla`、1,878 `.cfg`、316 驱动）**：
   - **四种落地范式**：(1) 固定设计 vs. 修复前 `today` vs. 植入缺陷 mutant 的 TLC 矩阵判定；(2) Zig `-Dhooks=true`（含真实 `SIGKILL` 续接）吐出 NDJSON 迹 → 编译为 `TraceData.tla` → 用**反转哨兵不变量 `TraceIncomplete == l <= Len(Trace)`** 由 TLC 证明存在合法规约路径解释真实执行（`session_manager/trace.zig:L1-447`）；(3) Bun 黑盒迹驱动真实 `fx ask`/`fx acp`；(4) TLC 状态图导出 `graph.dot` 驱动真实二进制逐边遍历与虚拟时钟白盒 Zig Lab。

### 2.2 生产可观测与排障原语

1. **10 组常驻 `.bss` 双环诊断缓冲（`diagnostics.zig` & `*_metrics.zig`）**：将正常滑动窗与**独立失败/拦截环（32 槽）**分离，避免高负载刷掉关键失败现场（涵盖 `network_metrics`、`tool_call_metrics` [失败保留 8 KiB 头尾]、`auto_review_metrics`、`subagent_turn_metrics`、`render_metrics`、`output_limit_metrics`、`compactor/trace`、`os_errors` 等）。
2. **线上零重启快照 `/trace`（`trace_report.zig`, `app_trace_job_runtime.zig`）**：UI 线程非阻塞拍快照，后台写 `$TMPDIR/fx-trace-*.jsonl`（含 `problems`、`failed_network_call` [含 `generation_id`/`served_by`/`provider_stop_reason`]、`held_auto_review`、`subagents`、`compaction`、`renderer_events`、最近 `FX_TRACE` 尾部），全程自动密钥脱敏并剔除 `web_fetch` 载荷。
3. **无锁信号安全崩溃报告（`crash_panic.zig:L1-116`）与关闭阶段计时（`app_lifecycle.zig:L696-780`）**：`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE` 与 panic 走 8 KiB 静态栈零分配写 `~/.fx/diagnostics/last-crash.jsonl`（含 `pc_offset`）；退出各阶段耗时落 `~/.fx/diagnostics/last-shutdown.json`。
4. **作用域压缩跟踪日志 `FX_TRACE*`（`debug_trace.zig`）**：124 个作用域 + 152 词组编译期模板压缩，每行关联 `turn_id=`/`step_id=`/`subagent_id=`；`libfx` 内核构型零开销编译剔除。
5. **结构化无头流、审查录像、终端磁带与工作区快照**：
   - `fx ask --stream-events`（严格 4 事件：`turn_start`/`tool_start`/`tool_end`/`result`，刻意不发射文本 delta，取消时补齐未闭工具为 `cancelled`）与 `--json`（单对象汇总）。
   - `FX_DEBUG_REVIEW_RECORD=1`（`review_record.zig`）：将 `auto` 审查完整未脱敏请求/响应落 `~/.fx/review-records/*.jsonl`（`0600`）用于误报复盘。
   - **重要源码核实**：
     - **`fx replay <tape>`（`cli_replay.zig`, `record_tape.zig`）**：回放的是 **`FXTP` 终端原始字节磁带**经 `vt_emulator.Grid` 逐帧复现 TUI 渲染（用于排查清屏/折行/重绘缺陷），**不是** LLM 对话盒带回放器。
     - **`monitor`（`src/core/monitor/*`）**：是仅限顶层 TUI 使用的 **Agent 调用型后台命令监控工具**（最多 16 个、1s 轮询、10s 节流、`until` 正则触发、4 MiB 滚动日志），而非进程监控守护进程。
     - **`flight_recorder`（`src/core/flight_recorder/*`）**：已实现完备的无锁 `mmap` + `fallocate` + CRC32C 帧 + 2-epoch 静默回收 + 崩溃安全 `gaps.json` 淘汰的二进制环形记录器并通过 TLA+ 验证，但在 Commit `040dd265e0fb` **尚未接入生产 `fx` 会话运行时**（仅以独立 `flight-recorder-lab` 存在，`build.zig:L295-321`, `lab.zig:L1-2`）。
   - **工作区回合快照 `workspace_capture`（`turn_capture.zig`, `capture_store.zig`, `capture_retention.zig`）**：将每回合 git 工作树状态并发收入 `~/.fx/captures/<hash>/store.git` 独立裸仓库（排除 `.env*`/密钥/PEM，上限 5 GiB 滚动淘汰），配 `fx doctor`（8 大领域 19 项体检 + 5s 共享截止）构成完整的生产排障闭环。
