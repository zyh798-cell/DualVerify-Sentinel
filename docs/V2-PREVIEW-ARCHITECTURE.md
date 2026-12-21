# V2 Preview 架构图

本文是 [V2 Preview](V2-PREVIEW.md) 的图形化展开：用三张图说明 Gen-1 运行时由什么组成、
V2 Preview 四条主线挂在哪、证据如何从事件走到退出码、以及 Demo 如何逐个场景复现这些行为。
本文不重复四模块的定义，只做关系图与边界标注；定义与字段级说明以 V2-PREVIEW.md 为准。

## 1. 这张图讲什么

- **范围**：Gen-1 运行时（CLI、授权门禁、planner、runner、adapters、journal、report）
  与 V2 Preview 四条主线（V2P / V2V / V2R / CEC）的挂载关系、证据链关系、Demo 执行流程。
- **快照口径**：本文所描述的验证快照为 `adf5221` / `2026-12-20`，是**历史验证快照**，
  **不是当前 `main` 提交**。快照时间点之后 `main` 是否前进，本文不作断言。
- **数字口径**：本文**不引用** `101` / `103` 等自检数字作为能力声明。这些数字的来源、
  性质与「不构成安全保证」的说明，统一见 [docs/V2-PREVIEW.md](V2-PREVIEW.md) 的验证附录。
- **读者**：外部访客（30 秒看懂定位）、贡献者（知道模块落点）、演示观众（与讲稿配合）。

**图例（线型含义）**

- **实线箭头**：当前**已实现**的关系，代码路径存在，来源见第 7 节。
- **虚线箭头**：**standalone / 手动调用 / 未接入运行链**的关系（本文中用于 CEC 读取 evidence 目录）。
- 三张图**不使用**任何自定义配色、样式指令或图形化美化，状态区分只靠文字标注与线型。
- **未来规划项不画入上述实线链路**，统一在第 6 节以「未来规划（未实现）」列出。

## 2. 图 1：总体架构

Gen-1 运行时是一条从 CLI 到 report 的实线主干；V2 Preview 四条主线挂在主干的不同位置，
其中 CEC 以虚线接入，表示它是 standalone 审计器而非运行链的一环。

```mermaid
flowchart LR
  subgraph gen1["Gen-1 运行时（已实现）"]
    cli["CLI：dvs 或 python -m vuln_hunter"]
    scope["scope JSON 与授权门禁（隔离子进程校验）"]
    planner["planner：TaskGraph 静态规划（非模型驱动）"]
    runner["runner：每步 12 步检查链"]
    adapters["adapters：nuclei 与 bandit 为核心；gitleaks 与 semgrep 为可选"]
    journal["journal：append-only SHA-256 哈希链"]
    report["report：带诚实限制的结构化报告"]
  end
  subgraph v2["V2 Preview 四主线（已实现）"]
    v2p["V2P Action Trace：action_trace.py，发 action_started 与 action_finished"]
    v2v["V2V Pre-tool-call Verification：pre_tool_verify.py"]
    v2r["V2R Risk-adaptive Authorization：risk_adaptive.py，默认关闭"]
    cec["CEC Cross-turn Evidence Consistency：evidence_consistency.py，standalone"]
  end
  cli --> scope
  scope --> planner
  planner --> runner
  runner --> adapters
  runner --> journal
  adapters --> journal
  journal --> report
  v2v --> runner
  v2p --> journal
  v2r --> runner
  journal -.-> cec
```

读图要点：

- `v2p` 与 `v2v`、`v2r` 都落在主干上（实线），因为它们在执行链内被调用。
- `cec` 只有**一条**虚线入边，表示它读取已完成 turn 的 evidence 目录，
  不写 journal、不接 `__main__.py` / `report.py` / runner。

## 3. 图 2：证据与验证关系

这张图把「一次执行留下什么、CEC 如何据此判定、退出码怎么来」串成一条链；
右侧是 V2R 在显式启用时的独立分支。

```mermaid
flowchart TB
  action_started["action_started（V2P，12 字段）"]
  action_finished["action_finished（V2P，7 字段）"]
  journal["journal（append-only 哈希链）"]
  evidence_link["evidence_link.py（8 键 finding-index schema）"]
  ledger["ledger（schema dvs-cec-ledger-v1）"]
  verdict["verdict：consistent / review_required / conflict / invalid"]
  exit_code["exit_code：0 / 1 / 2"]
  scope_ra["scope 中的 risk_adaptive 配置（仅显式启用）"]
  risk_decision["risk_decision 事件（base_risk / effective_risk / allowed）"]
  risk_ack["risk_acknowledgement（R3 及以上复用）"]
  reason_ceiling["reason_code=risk_ceiling（超出天花板即拒绝）"]
  action_started --> journal
  action_finished --> journal
  journal --> evidence_link
  evidence_link --> ledger
  ledger --> verdict
  verdict -->|"rc 0 / 1 / 2"| exit_code
  scope_ra --> risk_decision
  risk_decision --> risk_ack
  risk_decision --> reason_ceiling
```

读图要点：

- `action_started` / `action_finished` 写入**同一条** journal 哈希链，没有并行事件库。
- `verdict` 的四个取值对应 `exit_code`：`consistent` / `review_required` → 0，
  `conflict` → 1，`invalid` → 2。
- V2R 分支的起点是 `scope["risk_adaptive"]`，**仅显式启用**时存在；
  有效风险只升不降、封顶 R4，超限时以 `reason_code=risk_ceiling` 拒绝。

## 4. 图 3：Demo 执行流程

`run_demo.py` 依次跑六个场景，每个场景对应一个可观察点与退出码。

```mermaid
flowchart LR
  demo["run_demo.py（演示入口）"]
  s1["场景 1 V2P + Evidence Journal"]
  s2["场景 2 V2V 执行前校验"]
  s3["场景 3 V2R 风险自适应授权"]
  s4["场景 4 CEC standalone"]
  s5["场景 5 CEC conflict"]
  s6["场景 6 CEC review_required"]
  o1["观察：run_start / run_end / action_started / action_finished 存在，哈希链校验通过"]
  o2["观察：REFUSED，详情 fs_target_outside_allowed_roots，gitleaks 未执行"]
  o3["观察：risk_decision 出现，base_risk=R1 升为 effective_risk=R2，allowed=false"]
  o4["观察：consistent / 幂等 / invalid"]
  o5["观察：conflict 与 duplicate_turn_id，ledger 字节不变"]
  o6["观察：review_required 与 prior_absent_after_completion，ledger 追加且链校验通过"]
  rc["整套 run_demo.py 全部通过 rc=0"]
  demo --> s1
  demo --> s2
  demo --> s3
  demo --> s4
  demo --> s5
  demo --> s6
  s1 --> o1
  s2 --> o2
  s3 --> o3
  s4 -->|"rc=0 / rc=0 / rc=2"| o4
  s5 -->|"rc=1"| o5
  s6 -->|"rc=0"| o6
  o1 --> rc
  o2 --> rc
  o3 --> rc
  o4 --> rc
  o5 --> rc
  o6 --> rc
```

读图要点：

- 场景 4 是三次独立调用：首次 `rc=0`、重跑 `rc=0`（幂等）、`--ledger` 指向 journal 时 `rc=2`。
- 场景 5 为 `conflict`，`rc=1`；场景 6 为 `review_required`，`rc=0`（软人工复核信号，不是 conflict）。
- 六个场景全部通过时，`run_demo.py` 整体 `rc=0`。

## 5. 边界与不声称

以下边界必须与图一起读，缺一条就会把「已实现」误读成「已治理」：

- **CEC 是 standalone 审计器**：用法为 `python -m vuln_hunter.evidence_consistency`，
  它**没有**授权或门控效果；对 evidence 目录**只读**，仅在合法且非幂等时向独立
  append-only ledger 追加，`--report` 只写独立报告文件。
- **`correlation=NONE`**：CEC 不新增 session，不做跨轮次关联。
- **`granularity=SINGLE_EXECUTION`**：CEC 的判定粒度是单次执行加一个已完成 turn。
- **无外部可信锚点**：检测限于链内自检加重复 turn 检测，不声称能检测 ledger 的整体本地替换。
- **未接入运行链**：CEC 不接 `__main__.py` / `report.py` / runner，
  因此不存在「Agent 每次执行自动触发 CEC」「report.py 自动包含 CEC」
  「runner 自动根据 CEC 阻断执行」。
- **Evidence Journal 仍是唯一权威原始证据日志**，CEC ledger 不能取代它。
- **adapter 代码存在不等于真实工具端到端验证**：图的实线只表示代码路径关系，
  不表示某个外部工具已在真实环境跑通。

## 6. 未来规划区

以下各项**全部为「未来规划（未实现）」**，不属于 V2 Preview 已交付范围，
不画入第 2–4 节的任何实线链路：

| 项 | 状态 | 来源 |
|---|---|---|
| Agent Execution Graph | 未来规划（未实现） | [README.md](../README.md) §8；[V2-PREVIEW.md](V2-PREVIEW.md) §7 |
| 多设备协作 | 未来规划（未实现） | [README.md](../README.md) §8；[V2-PREVIEW.md](V2-PREVIEW.md) §7 |
| `correlation` 聚合 | 未来规划（未实现） | [V2-PREVIEW.md](V2-PREVIEW.md) §7 |
| `Severity`（`SeverityAssessment` / `SeverityMapping`） | 未来规划（未实现） | [V2-PREVIEW.md](V2-PREVIEW.md) §7 |
| 断点续跑 | 未来规划（未实现） | [V2-PREVIEW.md](V2-PREVIEW.md) §7 |
| CEC 运行时接入（默认关闭，需另行设计） | 未来规划（未实现） | [V2-PREVIEW.md](V2-PREVIEW.md) §7 |
| 跨 run `EvidenceRef` 真实绑定、`CorrelationRef`、`Severity` | 未来规划（未实现） | [V2-PREVIEW.md](V2-PREVIEW.md) §7 |

## 7. 事实来源索引

本文每条断言的出处。行号对应当前工作区文件。

| 断言 | 来源 |
|---|---|
| 文档快照 `adf5221` / `2026-12-20`、`54bcc98` 为历史起点 | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L10–L11；[README.md](../README.md) L187 |
| 快照是时间点、不代表 `main` 仍停在该提交 | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L10–L12；[README.md](../README.md) L187 |
| CLI 与退出码 0/1/2/3、`gate-check` 用法 | [README.md](../README.md) L98–L114；[CONTRIBUTING.md](../CONTRIBUTING.md) L28 |
| scope 在隔离子进程中校验 | [README.md](../README.md) L59；[CONTRIBUTING.md](../CONTRIBUTING.md) L30 |
| planner 为确定性静态模板、非模型驱动 | [README.md](../README.md) L61、L179；[CONTRIBUTING.md](../CONTRIBUTING.md) L31 |
| runner 的 12 步检查链 | [README.md](../README.md) L61；[CONTRIBUTING.md](../CONTRIBUTING.md) L35 |
| adapters：nuclei / bandit 核心，gitleaks / semgrep 可选 | [README.md](../README.md) L62；[CONTRIBUTING.md](../CONTRIBUTING.md) L36–L37 |
| journal 为 append-only SHA-256 哈希链（`seq` / `prev` / `h`） | [README.md](../README.md) L63；[CONTRIBUTING.md](../CONTRIBUTING.md) L39 |
| report 带诚实限制 | [README.md](../README.md) L64；[CONTRIBUTING.md](../CONTRIBUTING.md) L40 |
| V2P 发 `action_started`（12 字段）/ `action_finished`（7 字段），与其余事件共享同一条链 | [README.md](../README.md) L199；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L19–L24 |
| V2P 不新增事件名、不改 journal 链结构 | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L27–L28 |
| V2V 为纯函数执行前校验，不写 journal、不读时钟、不导入 adapters | [README.md](../README.md) L200；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L33–L38 |
| V2V 错误码含 `fs_target_outside_allowed_roots` | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L36–L37 |
| V2R 默认关闭，仅 `scope["risk_adaptive"]` 存在时生效 | [README.md](../README.md) L201；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L51–L54 |
| 有效风险只升不降、封顶 R4 | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L60–L61 |
| R3 及以上复用 `risk_acknowledgement` | [README.md](../README.md) L201；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L62–L63 |
| `risk_decision` 事件字段 | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L64–L66 |
| `reason_code=risk_ceiling` | [README.md](../README.md) L201；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L67–L69 |
| CEC 为 standalone、read-only CLI 审计器 | [README.md](../README.md) L202；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L76–L77 |
| CEC 用法与退出码 0/1/2 | [README.md](../README.md) L207–L210；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L80–L84、L90–L92 |
| CEC ledger schema `dvs-cec-ledger-v1`、只存指纹不存原文 | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L86–L89、L103–L116 |
| `correlation` 保持 `NONE`、`granularity` 保持 `SINGLE_EXECUTION`、无外部可信锚点 | [README.md](../README.md) L213–L217；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L96–L99 |
| CEC 未接入 `__main__.py` / `report.py` / runner | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L96–L99 |
| Evidence Journal 为唯一权威原始证据日志，ledger 不能取代 | [README.md](../README.md) L215–L217；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L87–L89 |
| adapter 代码存在不等于真实工具端到端验证 | [README.md](../README.md) L66–L68、L179–L181 |
| Demo 入口 `demo/v2_preview/run_demo.py` | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L27 |
| 六个场景的做什么与期望观察 | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L41–L48 |
| 场景 4 三次调用 rc=0 / rc=0 / rc=2 | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L46 |
| 场景 5 `conflict` rc=1 | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L47 |
| 场景 6 `review_required` rc=0 | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L48 |
| 全部通过 rc=0 | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L37 |
| 未来规划项（Agent Execution Graph、多设备协作、correlation 聚合、Severity、断点续跑、CEC 运行时接入、EvidenceRef） | [README.md](../README.md) L177；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L228–L231 |
