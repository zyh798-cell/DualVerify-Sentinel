# V2 Preview

V2 Preview 是 DualVerify-Sentinel 在 Gen-1（授权门、确定性执行器、哈希链证据
日志）之上增加的四条主线：动作轨迹、执行前校验、风险自适应授权、跨轮次证据
一致性。本文档说明它们**做了什么、当前如何使用、适用边界、尚未实现或未集成
的部分**，并附验证结果与后续路线。

## 1. 范围与基线

- 文档快照：`main` @ `adf5221428e4330b87d373b12a91bee105ab2002`（2026-12-20 复核）。
  这是快照时间点，不代表此后 `main` 仍停留该提交；`54bcc98` 为 V2 Preview / CEC 的历史起点。
- 本文档只描述该快照下的实现，不断言各阶段提交历史。
- 四条主线均由显式代码路径强制执行，不依赖模型判断。

## 2. 四条主线

### 2.1 V2P Action Trace

- **已实现**：`action_started`（12 字段）与 `action_finished`（7 字段）事件，
  通过 `journal.append()` 写入，与其余事件共享同一条哈希链（无并行事件库、无
  journal schema 变更）。写入前做严格键校验（六类拒绝），任一失败抛
  `ActionTraceError` 且**不写任何内容**（fail-closed）。参数递归脱敏使用稳定
  占位词表，并做幂等自检（`args_redacted` 必须是脱敏不动点）。进程内生命
  周期状态（`_pending` / `_finished` / `_issued` / `_emit_seq`）**不持久化**。
- **当前使用方式**：执行器按每次 attempt 发出动作事件；授权决定通过
  `authz_decision` 记录。
- **适用边界**：不新增其它事件名；不读取或改写既有事件；不生成 finding 索引；
  不引入第二套 ID 系统；不改变 journal 链结构。
- **尚未实现/未集成**：finding-index 生成；跨轮次实体追踪。

### 2.2 V2V Pre-tool-call Verification

- **已实现**：`verify_pre_call(*, step, adapter, policy, ticket)`，在工具执行
  前校验一次调用。纯标准库（`re`、`pathlib`），**不写 journal、不读时钟、
  不导入 adapters**；首个失败即抛 `PreToolRefusal`。稳定错误码：
  `args_invalid` / `fs_target_invalid` / `fs_target_outside_allowed_roots` /
  `fs_policy_invalid`。失败详情**不包含**调用方提供的任何值（无字段值、无异常
  文本、无路径）。
- **检查顺序**：先读 `scope.allowed_fs_roots`（对任何适配器都读）→ `step`
  必须是 dict → 键白名单 → `adapter` 字段须等于实时适配器 id → `id` 有界
  非空 → `deps` 为严格 str 列表 → `target` 必填、有界、无控制换行 →
  `target_kind ∈ {net, fs_path}` → `timeout` 为精确 int 且 1..3600 → 适配器
  特定选项（`nuclei_ids` / `nuclei_tags` / `semgrep_rules`）→ 文件系统目标检查
  （绝对路径、必须是目录、非根、非家目录、且在 `allowed_fs_roots` 内）。
- **当前使用方式**：每次工具调用前调用一次。
- **适用边界**：只做执行前校验，不执行工具、不产生副作用。
- **尚未实现/未集成**：无（本模块为独立校验层）。

### 2.3 V2R Risk-adaptive Authorization

- **已实现**：可选启用。仅当 scope 含 `risk_adaptive` 对象时生效
  （`parse_config` 解析，缺省返回 `None`，保持 legacy 行为）。配置键限定为
  `sensitive_targets` / `sensitive_paths` / `evidence_trigger_severity`，
  **未知键直接拒绝**。
- **四维风险输入**：基础风险（模式天花板 / 适配器风险）、能力画像
  （`CAPABILITY_PROFILES`：`http_probe` / `nuclei` / `bandit` / `semgrep` /
  `gitleaks`）、目标敏感性（命中 `sensitive_targets` / `sensitive_paths`）、
  证据触发（先前 COMPLETED 结果中非合成 finding 的最大 severity 达到
  `evidence_trigger_severity` 且能力为 `network_active_scan`）。
- **核心口径**：有效风险**只升不降**、**封顶 R4**（`min(index+1, 4)`）；
  `unknown` 能力直接取 R4。
- **R3+ 复用 `risk_acknowledgement`**：`risk_requirement_error` 在有效风险
  ≥ R3 时复用 `ack_error()` 的既有确认检查。
- **Journal 事件 `risk_decision`**：记录 `base_risk` / `effective_risk` /
  `capability` / `sensitive` / `evidence_triggered` / `max_evidence_severity` /
  `factors` / `mode` / `risk_ceiling` / `allowed` / `reason`。
- **Action Trace reason_code 新增 `risk_ceiling`**：`issue_ticket` 在
  risk-adaptive 缺少上下文、step 上下文不匹配或有效风险超天花板时抛
  `PolicyRefusal(..., reason_code="risk_ceiling")`。
- **适用边界**：仅在显式启用时生效，未启用时完全走 legacy 路径；不改变模式
  天花板本身。
- **尚未实现/未集成**：与 CEC 无任何联动；不写回 FindingRecord。

### 2.4 CEC Cross-turn Evidence Consistency

- **定位**：独立 CLI 校验器。**不是**已接入 Agent 执行链的实时治理系统，
  **也不是**带外部可信锚点的独立证明系统。
- **用法**：

  ```bash
  python -m vuln_hunter.evidence_consistency \
    --current-evidence-dir <dir-with-journal.jsonl> \
    --ledger <ledger.jsonl> [--report <report.json>]
  ```

- **ledger**：schema `dvs-cec-ledger-v1`；UTF-8 JSONL，一 turn 一条；
  `seq` / `prev` / `h` 构成 append-only 摘要指纹链；**不存 finding 原文**
  （只存指纹）。Evidence Journal 仍是唯一权威原始证据日志，CEC ledger
  **不能取代**它。
- **退出码**：`consistent` / `review_required` → 0；`conflict` → 1；
  `invalid` → 2。**合法且非幂等**才追加 ledger。`--report` 独占创建、不覆盖，
  且不得写入 evidence 目录内部。
- **判定规则**：见 §4。
- **四条边界**：`UNKNOWN` 不是终态；`review_required` 不是 `conflict`；
  `invalid` 不等于安全攻击；哈希一致不等于证据真实。
- **明确未实现/未集成**：尚未接入 `__main__.py` / `report.py` / runner 运行链；
  不新增 session；`correlation` 保持 `NONE`；`granularity` 保持
  `SINGLE_EXECUTION`；不写回 `FindingRecord`；无外部可信锚点，仅链内自检 +
  重复 turn 检测。

## 3. CEC ledger 与报告 schema 摘要

### 3.1 ledger 条目（`dvs-cec-ledger-v1`）

| 字段 | 含义 |
|---|---|
| `schema` | 固定 `dvs-cec-ledger-v1` |
| `seq` | 从 1 起连续递增 |
| `prev` | 上一条的 `h`；首条为 64 个 `0` |
| `recorded_at` | 记录时间（复用 journal 时钟） |
| `turn_id` | 该轮 turn 标识 |
| `journal_head` | 该轮 journal 链头 |
| `journal_event_count` | 该轮事件数 |
| `journal_file_sha256` | journal 文件原始字节哈希 |
| `findings` | 该轮 finding 摘要数组（按 `(finding_id, identity_digest)` 升序） |
| `h` | `sha256(canonical_json(去 h))` |

`findings[]` 元素键：`finding_id`、`adapter_id`、`target_kind`、`target`、
`severity`、`identity_digest`、`verification_state`、`conclusion_state`、
`evidence_links`。`evidence_links[]` 键：`link_key`、`record_digest`。

`identity_digest = sha256(canonical_json({finding_id, tool, finding_type,
severity, target, location, rule_id}))`。注意 `finding_id` 本身由
`sha256-5tuple-v1` 从五元组 `(tool, finding_type, target, location, rule_id)`
计算，因此改动 `rule_id` / `location` / `target` 会连带改动 `finding_id`。

### 3.2 报告（`dvs-cec-report-v1`）

顶层键：`schema`、`verdict`、`exit_code`、`turn_id`、`journal_head`、
`ledger_before_entries`、`ledger_appended`、`ledger_entry_seq`、
`ledger_entry_hash`、`counts`、`items`、`errors`。

`counts` 键：`current_findings`、`reobserved`、`new_findings`、
`prior_absent_after_completion`、`prior_not_reexamined`、`conflicts`、
`review_required`。

## 4. 一致性规则与退出码

判定优先级：`invalid` → `conflict` → `review_required` → `consistent`。

- **identity 冲突**：同一 `finding_id` 的 `identity_digest` 冲突 → `conflict`
  （identity 含 severity 等，**不含** description / evidence 原文）。
- **verification / conclusion 两个状态域分别处理**：历史最近非 `UNKNOWN` 终态
  不可被当前另一非 `UNKNOWN` 状态覆盖；当前 `UNKNOWN` 视为本轮未报告，
  **不冲突、不覆盖历史终态记忆**；**跨域不推断**（不建混合状态机）。
  终态集合：verification = `VERIFIED` / `REFUTED` / `NOT_VERIFIABLE`；
  conclusion = `CONFIRMED` / `DISMISSED`。
- **evidence link 冲突**：同一 `link_key` 的 `record_digest` 冲突 → `conflict`。
- **重复 turn_id**：内容相同 → 幂等，不重复追加（`ledger_appended=false`，
  item `turn_already_recorded`）；内容不同 → `conflict`。
- **结构非法**：ledger 链或输入结构非法 → `invalid`；同一 turn 内重复
  `finding_id` → `invalid`。
- **历史消失**：历史 finding 在当前同 `(adapter_id, target_kind, target)`
  COMPLETED 后未再出现 → `prior_absent_after_completion` → `review_required`。
- **路径安全**：ledger / report 不得等于 journal、不得在 evidence 目录内、
  三者互指 → `invalid` / rc=2 / 零写入；ledger 父目录必须存在。

### review_required 语义

`review_required` 是**软人工复核信号**：不等于 security finding、不等于
verification failure、不等于授权拒绝、不自动阻断执行、不自动改变 Finding
原始结论。退出码仍为 0，但报告必须明确列出待复核项。

## 5. 安全不变量与「不声称什么」

安全不变量：

- 本模块不修改 Journal；对 Ledger 不执行覆盖或改写，仅在符合条件时向独立 append-only Ledger 追加记录；不写 evidence 目录、不追加 journal
  事件、不动 journal 链、不重写 `FindingRecord` / `Verification` /
  `Conclusion` / `CorrelationRef` / `EvidenceRef`。
- 不调用适配器、策略引擎或 runner：**无授权或门控效果**。
- fail-closed：链断裂、非严格记录、路径冲突或未知 schema → `invalid` 且零写入。
- 无外部可信锚点；检测限于链内自检 + 重复 turn 检测，不声称能检测 ledger
  的整体本地替换。

四条必须写明的边界：

1. `UNKNOWN` 不是终态；
2. `review_required` 不是 `conflict`；
3. `invalid` 不等于安全攻击；
4. 哈希一致不等于证据真实。

**不声称**（当前实现不支持）：不可篡改的独立证明；可抵抗账本整体替换的审计
系统；已实现第三方独立验证；完整 Finding correlation；根因聚合；跨轮次实体
追踪；Agent 每次执行自动触发 CEC；`report.py` 自动包含 CEC；runner 自动根据
CEC 阻断执行。

## 6. 验证附录

> 本附录区分三类证据：CEC-E0 历史测试结果、可复核的测试文件路径、E 阶段 Demo
> 结果。**本轮（文档口径修正）未重跑任何测试或 demo。**

### 6.1 CEC-E0 历史测试结果（记录的历史验证结果）

- `tests/test_evidence_consistency.py`：**101 checks / 0 failures / rc=0**
  （CEC-E0 验收的**历史验证结果**。来源：`docs/V2P-CEC-E0-IMPLEMENTATION-REPORT-20261220.md`，
  该报告为**内部留档、不在公开仓库中**；本轮未重新运行，数字为历史记录。）
- 既有回归在 CEC-E0 记录为全部 rc=0，计数与 V2R 基线一致：
  `s1` 129、`findings_integration` 90、`action_trace` 43、`engine` 30、
  `decision` 44、`graph_loop` 25、`risk_adaptive` 47、`adapters_gate` 17、
  `pre_tool_verify` 77（77 + 1 skip）、`semgrep` 48、`gitleaks` 34、
  `s2_hardening` 15、`ext12` 36、`taskgraph` 35、`p9` ALL PASSED。
  这些数字是**记录的历史验证结果**，未附文件级映射，本轮未重跑。
- 未修改任何旧测试；`PROTECTED` 9 项、`HISTORICAL_PROTECTED`、adapters
  前缀均未变。

### 6.2 可复核的测试文件路径（本轮 glob 确认存在，未运行）

`tests/test_evidence_consistency.py`、`tests/test_s1_finding_contract.py`、
`tests/test_findings_integration.py`、`tests/test_action_trace.py`、
`tests/test_engine.py`、`tests/test_decision.py`、`tests/test_graph_loop.py`、
`tests/test_risk_adaptive.py`、`tests/test_adapters_gate.py`、
`tests/test_pre_tool_verify.py`、`tests/test_semgrep_integration.py`、
`tests/test_gitleaks_integration.py`、`tests/test_s2_hardening.py`、
`tests/test_ext12_registration.py`、`tests/test_taskgraph.py`、
`tests/test_p9.py`。

### 6.3 E 阶段 Demo 结果（2026-12-20）

- 入口：`demo/v2_preview/run_demo.py`。
- 结果：demo 脚本内部检查 **103 checks / 0 failures / rc=0**（两次独立运行）。
  这是 **demo 内部自检计数**，不是「103 套独立测试」，也不构成安全保证。
- 来源：`docs/V2P-V2-PREVIEW-DEMO-COVERAGE-REPORT-20261220.md` §4/§9（内部
  ignored 文档）。**本轮未重跑。**

## 7. 已知限制与后续路线

- **CEC 运行时接入**（可选、默认关闭）需另行设计，当前未接入运行链。
- 跨 run `EvidenceRef` 真实绑定、`correlation` 聚合、
  `SeverityAssessment` / `SeverityMapping`、断点续跑均为未来路线，**不属于**
  V2 Preview 已交付范围。
- 维护项（客观遗留，未在本轮修复）：`runner.py` docstring 的 gate 清单、
  历史临时目录、`test_d2c_first_run` 超时不稳定。
