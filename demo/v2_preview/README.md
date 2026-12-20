# V2 Preview 演示（`demo/v2_preview/`）

一个可直接运行的本地演示，用仓库**现有的真实 CLI 与模块**展示 V2 Preview 的四条主线：
V2P Action Trace、V2V 执行前校验、V2R 风险自适应授权、CEC 跨 turn 证据一致性。

本目录只是演示入口，**不是运行时治理链路的一部分**：不修改任何生产代码、测试或契约，
也不改变 CEC 的 standalone 定位。

## 前置条件

| 项 | 要求 |
| --- | --- |
| 解释器 | Python 3.13（与仓库 CI/开发使用的版本一致） |
| 工作目录 | 仓库根（含 `vuln_hunter/__main__.py` 的那一层） |
| 依赖 | 仅 Python 标准库；不安装任何新依赖 |
| `gitleaks` | **需要**。`planner` 只有在二进制可解析时才规划 `s4-gitleaks` 步骤 |
| `bandit` / `semgrep` | 可选。缺失时对应步骤会被规划但 preflight `SKIPPED`（或未规划），属正常现象 |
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
5. 依次执行四个场景并逐条断言；
6. 打印摘要与演示根路径后退出（全部通过 rc=0，任一失败 rc≠0）。

## 场景与预期输出

| # | 主线 | 做什么 | 期望观察 |
| --- | --- | --- | --- |
| 1 | V2P + Evidence Journal | 对本地临时样本执行一次授权 `gitleaks` 扫描（`safe_scan`，循环回探针对 `127.0.0.1` 上由脚本启动的本地 HTTP 服务） | `run_start` / `run_end` / `action_started` / `action_finished` 等事件存在；journal 哈希链校验通过；`s4-gitleaks` 为 `COMPLETED`，attempt 日志记录真实的 gitleaks 调用行与退出状态；报告与 journal 中不出现夹具占位符原文 |
| 2 | V2V 执行前校验 | scope 声明 `allowed_fs_roots` 为另一个目录，而 `s4-gitleaks` 的 `fs_path` 目标在允许根之外 | 该步骤 `REFUSED`，详情为 `pre-tool verification failed: fs_target_outside_allowed_roots`；gitleaks **未执行**；同一次的 probe 步骤不受影响 |
| 3 | V2R 风险自适应授权 | 同一目标分别用 legacy scope（不含 `risk_adaptive`）与 adaptive scope（`sensitive_paths` 命中样本目录）各跑一次 | adaptive 那次出现 `risk_decision` 事件（`base_risk=R1` → `effective_risk=R2`、`allowed=false`），步骤在**签发许可证之前**被拒且不执行；legacy 那次没有任何 `risk_decision`，且同一步骤正常 `COMPLETED` |
| 4 | CEC standalone | 对场景 1 的 evidence 目录调用 `python -m vuln_hunter.evidence_consistency` | 首次：`verdict=consistent`、rc=0、ledger 追加一条；重跑：rc=0、`ledger_appended=false`、item `turn_already_recorded`；故意把 `--ledger` 指向 `<evidence>/journal.jsonl`：`verdict=invalid`、rc=2、零写入 |

## 安全范围

- 只允许 `127.0.0.1` 与临时本地目录；**不**对任何真实外部域名、内网或生产目标扫描、探测或攻击。
- 脚本自行启动一个仅绑定 `127.0.0.1` 的临时 HTTP 服务用于探针步骤，退出时关闭。
- 夹具只包含虚构密钥形状（与仓库测试使用的占位符一致），不含任何真实凭据。
- 演示过程中仓库内已有文件不被修改；所有 scope / fixture / evidence / ledger / report
  都写入仓库外的演示根目录。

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
- **`bandit` / `semgrep` 缺失**：相关步骤要么未被规划，要么 preflight `SKIPPED`；
  演示不把这类步骤当作「已执行」的证据。
- **`nuclei` 未演示**：`safe_scan`（R1）规划不含 nuclei 步骤，本演示未执行 nuclei 扫描。
- **CEC 是 standalone 审计器**：本演示展示的是 run 结束后手动调用 CEC 的行为，
  不代表 CEC 已接入运行链。
- **不演示 `conflict` / `review_required`**：缺少稳定、合法的 fixture，演示不硬造这两类结论。
- 演示只覆盖 `safe_scan`（R1）下的行为，不代表 R2~R4 模式的组合语义。
- 本演示**不证明**任何未实现能力（例如外部锚点、correlation、跨运行关联模型）。
