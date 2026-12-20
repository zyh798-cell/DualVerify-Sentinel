# V2 Preview 演示（`demo/v2_preview/`）

一个可直接运行的本地演示，用仓库**现有的真实 CLI 与模块**展示 V2 Preview 的四条主线：
V2P Action Trace、V2V 执行前校验、V2R 风险自适应授权、CEC 跨 turn 证据一致性；
并在 CEC 主线上补齐 `conflict` 与 `review_required` 两个可稳定复现的场景（场景 5、6）。

本目录只是演示入口，**不是运行时治理链路的一部分**：不修改任何生产代码、测试或契约，
也不改变 CEC 的 standalone 定位。

## 前置条件

| 项 | 要求 |
| --- | --- |
| 解释器 | Python 3.13（与仓库 CI/开发使用的版本一致） |
| 工作目录 | 仓库根（含 `vuln_hunter/__main__.py` 的那一层） |
| 依赖 | 仅 Python 标准库；不安装任何新依赖 |
| `gitleaks` | **需要**。`planner` 只有在二进制可解析时才规划 `s4-gitleaks` 步骤 |
| `bandit` / `semgrep` | 可选。规划与否及缺失行为按适配器而异：<br>**Bandit**：提供源目录即规划；无 preflight 二进制可用性覆盖，binary 不可用时执行并 `FAILED`，不会被报告为 preflight skip。<br>**Gitleaks**：仅在提供源目录且 binary 可用时规划；binary 不可用则不规划 step。<br>**Semgrep**：仅在提供源目录、binary 可用且已配置本地 rules source 时规划；任一条件不满足则不规划 step。<br>**Nuclei**：仅在 `vuln_validation` (R2)、`attack_simulation` (R3)、`high_risk` (R4) 模式规划；binary 不可用时已规划的 step 由 preflight 跳过（`SKIPPED`）。<br>未被规划的 step 不产生 preflight skip 记录。 |
| 网络 | 不需要。全部目标都是 `127.0.0.1` 与临时本地目录 |

脚本启动时会自检仓库根与 `gitleaks` 是否存在；任一不满足即**在创建任何输出之前**
以非 0 退出，并打印原因。

## 运行

```
python -B demo/v2_preview/run_demo.py
```

建议始终带 `-B`，避免在仓库内产生字节码缓存。脚本会：

1. 自检仓库根与工具存在性；
2. 在系统临时目录下创建唯一演示根 `dvs-v2-preview-demo-*`（**仓库之外**）；
3. 动态生成覆盖当前时刻的授权窗口与 scope 文件；
4. 仅使用虚构密钥样例作为夹具；
5. 依次执行六个场景并逐条断言（场景 5、6 各重复两次）；
6. 打印工具状态、摘要与演示根路径后退出（全部通过 rc=0，任一失败 rc≠0）。

## 场景与预期输出

| # | 主线 | 做什么 | 期望观察 |
| --- | --- | --- | --- |
| 1 | V2P + Evidence Journal | 对本地临时样本执行一次授权 `gitleaks` 扫描（`safe_scan`，循环回探针对 `127.0.0.1` 上由脚本启动的本地 HTTP 服务） | `run_start` / `run_end` / `action_started` / `action_finished` 等事件存在；journal 哈希链校验通过；`s4-gitleaks` 为 `COMPLETED`，attempt 日志记录真实的 gitleaks 调用行与退出状态；报告与 journal 中不出现夹具占位符原文 |
| 2 | V2V 执行前校验 | scope 声明 `allowed_fs_roots` 为另一个目录，而 `s4-gitleaks` 的 `fs_path` 目标在允许根之外 | 该步骤 `REFUSED`，详情为 `pre-tool verification failed: fs_target_outside_allowed_roots`；gitleaks **未执行**；同一次的 probe 步骤不受影响 |
| 3 | V2R 风险自适应授权 | 同一目标分别用 legacy scope（不含 `risk_adaptive`）与 adaptive scope（`sensitive_paths` 命中样本目录）各跑一次 | adaptive 那次出现 `risk_decision` 事件（`base_risk=R1` → `effective_risk=R2`、`allowed=false`），步骤在**签发许可证之前**被拒且不执行；legacy 那次没有任何 `risk_decision`，且同一步骤正常 `COMPLETED` |
| 4 | CEC standalone | 对场景 1 的 evidence 目录调用 `python -m vuln_hunter.evidence_consistency` | 首次：`verdict=consistent`、rc=0、ledger 追加一条；重跑：rc=0、`ledger_appended=false`、item `turn_already_recorded`；故意把 `--ledger` 指向 `<evidence>/journal.jsonl`：`verdict=invalid`、rc=2、零写入 |
| 5 | CEC `conflict` | 用**真实** `findings` + `journal` API 在运行时构造两轮结构合法的 turn：turn B 复用 turn A 已记录的 `turn_id`，但内容不同 | `verdict=conflict`、rc=1、item `duplicate_turn_id`、ledger **字节不变**（零写入）；连续两次运行结果一致 |
| 6 | CEC `review_required` | 同一 `(adapter_id, target_kind, target)` 上，round2 换用新 rule 重新构造并 `COMPLETED`，而 round1 的历史 finding 不再出现 | `verdict=review_required`、rc=0、item `prior_absent_after_completion`（`finding_id` 等于 round1 的 finding）、ledger 追加且链校验通过（`seq=2`、`prev=seq1.h`、`h` 可重算）；连续两次运行结果一致 |

场景 5、6 的输入**不新增任何 fixture 文件**：turn 与 finding 全部由脚本在运行时调用仓库的
`vuln_hunter.findings.build_finding_record` / `read_finding_record` 与
`vuln_hunter.journal.EvidenceJournal` 构造，与 `tests/test_evidence_consistency.py`
的夹具走同一条生产路径，因此不经过手写 JSON 绕过严格读取。

**fixture 语义**：场景 5、6 的 finding 由 `build_finding_record` 在运行时合成，
`adapter_id="nuclei"` / `raw_record_type="nuclei_finding"` 仅为构造合法 `FindingRecord`
所需的标签，**本演示未执行 nuclei 扫描**，与工具状态行的 `NOT RUN` 并不矛盾。

## 安全范围

- 只允许 `127.0.0.1` 与临时本地目录；**不**对任何真实外部域名、内网或生产目标扫描、探测或攻击。
- 脚本自行启动一个仅绑定 `127.0.0.1` 的临时 HTTP 服务用于探针步骤，退出时关闭。
- 夹具只包含虚构密钥形状（与仓库测试使用的占位符一致），不含任何真实凭据。
- 演示过程中仓库内已有文件不被修改；所有 scope / fixture / evidence / ledger / report
  都写入仓库外的演示根目录。

## 工具状态口径

脚本结束前会打印每个相关工具的**唯一**状态。判定**只**来自场景 1 的真实 journal
`step_end` 与 `shutil.which`，未运行的工具不会被显示为通过；不出现裸 `RAN` /
裸 `NOT RUN` 这类含糊写法。

匹配方式：在场景 1 的 `step_end` 记录中**按 `adapter` 字段匹配**（大小写不敏感相等），
并以「`step id` 中包含工具名」作为兜底；不使用硬编码的猜测 step id 作为唯一条件。
匹配到多条时取状态非空者；若多条状态不一致（歧义）则打印全部并让对应 check **显式失败**，
不静默取一条。

| 状态 | 含义 | 判定 |
| --- | --- | --- |
| `RAN - completed` | 工具真实执行且步骤 `COMPLETED` | 匹配到 `step_end` 且 `status=COMPLETED` |
| `RAN - FAILED` | 工具真实执行但以失败告终（如实报告，不算通过） | 匹配到 `step_end` 且 `status=FAILED` |
| `RAN - SKIPPED` | 工具步骤被跳过（其他非 COMPLETED 状态同理，`RAN - <status>` 如实输出） | 匹配到 `step_end` 且 `status` 为其他值 |
| `NOT RUN - step not planned` | 内置适配器（`http_probe`）本次没有匹配到步骤 | 未匹配到有效 `step_end` 且非外部依赖 |
| `NOT RUN - dependency unavailable` | 依赖二进制缺失，无法执行 | 未匹配到有效 `step_end` 且 `shutil.which` 为空 |
| `NOT RUN - outside selected safe_scan plan` | 依赖存在，但不在本次 `safe_scan`（R1）规划内 | 未匹配到有效 `step_end` 且 `shutil.which` 非空 |

状态来源：`gitleaks` / `http_probe` / `bandit` / `semgrep` / `nuclei` 均在场景 1 的
journal 中按 `adapter` 匹配真实 `step_end`；匹配不到时才按上表依据依赖可用性归类。

**fixture 语义**：场景 5、6 的 `adapter_id="nuclei"` / `raw_record_type="nuclei_finding"`
只是构造合法 `FindingRecord` 的标签，**本演示未执行 nuclei 扫描**，因此 nuclei 仍按上表
显示为 `NOT RUN`（依赖缺失或规划外），二者并不矛盾。

## 输出目录与保留

- 演示根由 `tempfile.mkdtemp(prefix="dvs-v2-preview-demo-")` 创建，**默认保留**以便查验，
  脚本结束时打印其完整路径。
- 需要清理时，请单独授权：先列清单、逐项确认后再删除（不要在未确认的情况下批量删目录）。

## 已知限制

- **`gitleaks` 不存在时**：`planner` 不会规划 `s4-gitleaks`，场景 1/2/3 的相应断言无法成立。
  脚本会在预检阶段直接以非 0 退出并说明缺什么——这是诚实的失败，不会伪造通过，也不会
  悄悄跳过该主线。
- **finding 数量不构成判据**：夹具使用虚构占位符；当前版本的 gitleaks 可能将其判为 0 条
  泄漏（退出码 0），也可能报泄漏（退出码 1）。两种情况适配器都返回 `COMPLETED`，演示只
  要求「扫描真实执行且报告可解析」，不把 finding 数当作通过条件。
- **`bandit` / `semgrep` 缺失**：规划与否及缺失行为按适配器而异——Bandit 提供源目录即规划，binary 不可用时执行并 `FAILED`；Semgrep 仅在源目录、binary 与本地 rules source 均可用时规划，任一条件不满足则不规划 step。
  演示不把未执行的步骤当作「已执行」的证据，状态行会如实标注（如 `NOT RUN - dependency unavailable` 或 `RAN - FAILED`）。
- **`nuclei` 未演示**：`safe_scan`（R1）规划不含 nuclei 步骤，本演示未执行 nuclei 扫描；
  即使二进制存在，状态行也标为 `NOT RUN - outside selected safe_scan plan`。
- **CEC 是 standalone 审计器**：本演示展示的是 run 结束后手动调用 CEC 的行为，
  不代表 CEC 已接入运行链。场景 5、6 只演示 CEC 对 `conflict` / `review_required`
  的裁决，不改变其 standalone 定位。
- **私有 API 依赖（显式）**：场景 6 用 `vuln_hunter.evidence_consistency._entry_hash`
  重算 ledger 链。本演示**刻意**依赖该模块私有符号；若它被重命名或移除，演示会以
  `AttributeError` **显式失败**，不做静默降级。
- 演示只覆盖 `safe_scan`（R1）下的行为，不代表 R2~R4 模式的组合语义。
- 本演示**不证明**任何未实现能力（例如外部锚点、correlation、跨运行关联模型）。
