# V2 Preview 十分钟演示讲稿

本文是 `demo/v2_preview/` 的操作手册式讲稿：按顺序讲清每个场景「敲什么、看什么、
能说明什么、不能说明什么」。演示只用仓库现有的真实 CLI 与模块，不修改生产代码、
测试或契约，也不改变 CEC 的 standalone 定位。

**快照口径**：本文所描述的验证快照为 `adf5221` / `2026-12-20`，是**历史验证快照**，
**不是当前 `main` 提交**。演示中的行为以你本机实际输出为准。

## 0. 前置条件

| 项 | 要求 |
|---|---|
| 解释器 | Python 3.13（与仓库 CI / 开发使用的版本一致） |
| 工作目录 | 仓库根（含 `vuln_hunter/__main__.py` 的那一层） |
| 依赖 | 仅 Python 标准库，不安装任何新依赖 |
| `gitleaks` | **必需**。`planner` 只有在二进制可解析时才规划 `s4-gitleaks` 步骤 |
| `bandit` / `semgrep` | 可选。规划与否及缺失行为按适配器而异：Bandit 提供源目录即规划，binary 不可用时执行并 `FAILED`；Semgrep 仅在源目录、binary 与本地 rules source 均可用时规划，任一条件不满足则不规划 step。 |
| 网络 | **不需要**。全部目标都是 `127.0.0.1` 与临时本地目录 |

脚本启动时会自检仓库根与 `gitleaks` 是否存在；任一不满足即在**创建任何输出之前**
以非 0 退出并打印原因。这是诚实的失败，不会伪造通过。

## 1. 总时长表

| 段 | 时长 |
|---|---|
| 开场与产品价值 | 1:00 |
| 场景 1 V2P + Evidence Journal | 1:30 |
| 场景 2 V2V 执行前校验 | 1:30 |
| 场景 3 V2R 风险自适应授权 | 2:00 |
| 场景 4 CEC standalone | 1:00 |
| 场景 5 CEC `conflict` | 1:00 |
| 场景 6 CEC `review_required` | 1:00 |
| 边界与收尾 | 1:00 |
| **合计** | **10:00** |

## 2. 开场与产品价值（1:00）

**一句话定位**：DualVerify-Sentinel 是一个策略驱动的安全校验引擎——每一步执行都要
对上机器可读的授权 scope，写进可检测篡改的证据日志，并且 fail-closed：授权缺失、损坏或过期
只会得到拒绝，不会得到「跳过检查」。

**今天演示的四条主线**（Gen-1 之上新增的一层，让记录能解释自己）：

- **V2P** 动作轨迹：每次尝试留下 `action_started` / `action_finished`，进同一条哈希链。
- **V2V** 执行前校验：工具真正被调用之前，先做一次纯函数校验，越界即拒绝。
- **V2R** 风险自适应授权：可选开启，按目标敏感性与既有证据重估风险，只升不降、封顶 R4。
- **CEC** 跨 turn 证据一致性：standalone 只读审计器，判断新一轮结论是否与历史矛盾。

**口播**：「这四条都不是模型判断，全部由显式代码路径强制执行。」

## 3. 场景 1：V2P + Evidence Journal（1:30）

**命令**

```bash
python -B demo/v2_preview/run_demo.py
```

**做什么**：对本地临时样本执行一次授权 `gitleaks` 扫描（`safe_scan`），循环回探针对
`127.0.0.1` 上由脚本启动的本地 HTTP 服务。

**预期观察**（逐字对齐 [demo/v2_preview/README.md](../demo/v2_preview/README.md) L43）：

> `run_start` / `run_end` / `action_started` / `action_finished` 等事件存在；journal 哈希链校验通过；
> `s4-gitleaks` 为 `COMPLETED`，attempt 日志记录真实的 gitleaks 调用行与退出状态；
> 报告与 journal 中不出现夹具占位符原文

**退出码**：整体 `rc=0`。

**口播要点**：
1. 「动作轨迹不是新事件库，是同一个 journal 链上多了两类事件。」
2. 「每次尝试都留痕，参数是脱敏的，报告里也不写夹具原文。」
3. 「链内校验通过，说明没发现篡改或重排；但不等于能防账本整体替换——那需要
   外部锚点，而 CEC 没有。」

**禁止夸大**：不得说「已完成真实 gitleaks 端到端验证」——adapter 代码存在不等于真实
工具端到端验证已完成。

## 4. 场景 2：V2V 执行前校验（1:30）

**命令**

```bash
python -B demo/v2_preview/run_demo.py
```

**做什么**：scope 声明 `allowed_fs_roots` 为另一个目录，而 `s4-gitleaks` 的 `fs_path`
目标在允许根之外。

**预期观察**（逐字对齐 [demo/v2_preview/README.md](../demo/v2_preview/README.md) L44）：

> 该步骤 `REFUSED`，详情为 `pre-tool verification failed: fs_target_outside_allowed_roots`；
> gitleaks **未执行**；同一次的 probe 步骤不受影响

**退出码**：整体 `rc=0`。

**口播要点**：
1. 「校验发生在工具执行之前，不是事后审计。」
2. 「失败即拒绝，越界那一步没有任何副作用。」
3. 「只影响越界的那一步，同一次运行的 probe 照常完成。」

**禁止夸大**：不得说「能阻止所有越界」——本模块只做执行前校验，不执行工具、不产生副作用，
也不覆盖运行期其它路径。

## 5. 场景 3：V2R 风险自适应授权（2:00）

**命令**

```bash
python -B demo/v2_preview/run_demo.py
```

**做什么**：同一目标分别用 legacy scope（不含 `risk_adaptive`）与 adaptive scope
（`sensitive_paths` 命中样本目录）各跑一次。

**预期观察**（逐字对齐 [demo/v2_preview/README.md](../demo/v2_preview/README.md) L45）：

> adaptive 那次出现 `risk_decision` 事件（`base_risk=R1` → `effective_risk=R2`、`allowed=false`），
> 步骤在**签发许可证之前**被拒且不执行；legacy 那次没有任何 `risk_decision`，
> 且同一步骤正常 `COMPLETED`

**退出码**：整体 `rc=0`。

**口播要点**：
1. 「默认关闭，只有 scope 显式带 `risk_adaptive` 才生效。」
2. 「有效风险只升不降、封顶 R4；这里 R1 升到 R2，超过天花板就被拒。」
3. 「拒绝发生在签发许可证之前，工具根本没被调用。」

**禁止夸大**：不得说「默认开启」——V2R 是可选模块，未启用时完全走 legacy 路径；
也不得说它改变了模式本身的 R0–R4 天花板。

## 6. 场景 4：CEC standalone（1:00）

**命令**

```bash
python -B demo/v2_preview/run_demo.py
python -m vuln_hunter.evidence_consistency --current-evidence-dir <dir-with-journal.jsonl> --ledger <ledger.jsonl> [--report <report.json>]
```

**做什么**：对场景 1 的 evidence 目录调用 CEC 审计器，分别演示首次、重跑（幂等）与
路径冲突三种情况。

**预期观察**（逐字对齐 [demo/v2_preview/README.md](../demo/v2_preview/README.md) L46）：

> 首次：`verdict=consistent`、rc=0、ledger 追加一条；重跑：rc=0、`ledger_appended=false`、
> item `turn_already_recorded`；故意把 `--ledger` 指向 `<evidence>/journal.jsonl`：
> `verdict=invalid`、rc=2、零写入

**退出码**：三次调用分别为 `rc=0` / `rc=0` / `rc=2`（`invalid` 为 2）。

**口播要点**：
1. 「CEC 是 standalone 审计器，run 结束之后手动调用，不接运行链。」
2. 「只有合法且非幂等才追加 ledger，重复 turn 不会重复记账。」
3. 「ledger 指向 journal 属于路径冲突，直接 invalid，零写入。」

**禁止夸大**：不得说 CEC 提供「独立证明」或「外部锚点」——它没有外部可信锚点，
检测限于链内自检加重复 turn 检测。

## 7. 场景 5：CEC `conflict`（1:00）

**命令**

```bash
python -B demo/v2_preview/run_demo.py
```

**做什么**：用**真实** `findings` + `journal` API 在运行时构造两轮结构合法的 turn：
turn B 复用 turn A 已记录的 `turn_id`，但内容不同。

**预期观察**（逐字对齐 [demo/v2_preview/README.md](../demo/v2_preview/README.md) L47）：

> `verdict=conflict`、rc=1、item `duplicate_turn_id`、ledger **字节不变**（零写入）；
> 连续两次运行结果一致

**退出码**：`rc=1`。

**口播要点**：
1. 「同一个 `turn_id`、内容不同，就是 conflict。」
2. 「冲突是零写入的，ledger 一个字节都不变。」
3. 「连续跑两次结果一致，这个场景可以稳定复现。」

**禁止夸大**：不得说「能检测所有篡改」——检测限于链内自检与重复 turn 检测，
不声称能检测 ledger 的整体本地替换。

## 8. 场景 6：CEC `review_required`（1:00）

**命令**

```bash
python -B demo/v2_preview/run_demo.py
```

**做什么**：同一 `(adapter_id, target_kind, target)` 上，round2 换用新 rule 重新构造并
`COMPLETED`，而 round1 的历史 finding 不再出现。

**预期观察**（逐字对齐 [demo/v2_preview/README.md](../demo/v2_preview/README.md) L48）：

> `verdict=review_required`、rc=0、item `prior_absent_after_completion`
> （`finding_id` 等于 round1 的 finding）、ledger 追加且链校验通过
> （`seq=2`、`prev=seq1.h`、`h` 可重算）；连续两次运行结果一致

**退出码**：`rc=0`。

**口播要点**：
1. 「`review_required` 是软人工复核信号，不是 conflict。」
2. 「退出码仍是 0，但报告必须把待复核项明确列出来。」
3. 「ledger 正常追加，链校验通过，`h` 可以重算。」

**禁止夸大**：不得把 `review_required` 说成 `conflict` 或安全发现——它不等于 security finding、
不等于 verification failure、不等于授权拒绝，也不自动阻断执行。

## 9. 边界与收尾（1:00）

**必须讲清的五条边界**：

1. **CEC 是 standalone**：`python -m vuln_hunter.evidence_consistency`，没有授权或门控效果。
2. **`correlation=NONE`**：CEC 不新增 session，不做跨轮次关联；
   **`granularity=SINGLE_EXECUTION`**：判定粒度是单次执行加一个已完成 turn。
3. **无外部可信锚点**：Evidence Journal 仍是唯一权威原始证据日志，CEC ledger 不能取代它。
4. **未接入运行链**：CEC 不接 `__main__.py` / `report.py` / runner，
   因此没有「每次执行自动触发 CEC」「报告自动包含 CEC」「runner 自动阻断」这类行为。
5. **数字口径**：`103` 是 demo 脚本的**内部自检计数**，不是「103 套独立测试」，
   也**不构成安全保证**；若提到 `101`，那是 CEC-E0 验收的**历史验证结果**，
   来源为内部留档、**本轮未重跑**。这些数字都不作为能力声明，口径详见
   [docs/V2-PREVIEW.md](V2-PREVIEW.md) 验证附录。

**收尾一句话**：Gen-1 让每一步都有授权、有记录；V2 Preview 让这条记录能解释自己——
试过什么、调用前验过什么、风险为什么被抬高、新一轮结论和历史是否矛盾。

**收尾一句仓库入口**：源码与演示入口见 [README.md](../README.md)，
架构图见 [docs/V2-PREVIEW-ARCHITECTURE.md](V2-PREVIEW-ARCHITECTURE.md)。

## 10. 已知限制

- **`gitleaks` 不存在时**：`planner` 不会规划 `s4-gitleaks`，场景 1/2/3 的相应断言无法成立。
  脚本会在预检阶段直接以非 0 退出并说明缺什么——这是诚实的失败，不会伪造通过。
- **finding 数不构成判据**：夹具使用虚构占位符；当前版本的 gitleaks 可能报 0 条也可能报泄漏，
  两种情况适配器都返回 `COMPLETED`。演示只要求「扫描真实执行且报告可解析」。
- **`bandit` / `semgrep` 缺失**：规划与否及缺失行为按适配器而异——Bandit 提供源目录即规划，
  binary 不可用时执行并 `FAILED`；Semgrep 仅在源目录、binary 与本地 rules source
  均可用时规划，任一条件不满足则不规划 step。演示不把未执行的步骤当作「已执行」的证据。
- **`nuclei` 未演示**：`safe_scan`（R1）规划不含 nuclei 步骤；即使二进制存在，
  状态行也标为 `NOT RUN - outside selected safe_scan plan`。
- **私有 API 依赖（显式）**：场景 6 用 `vuln_hunter.evidence_consistency._entry_hash`
  重算 ledger 链。这是刻意依赖私有符号；若它被重命名或移除，演示会以 `AttributeError`
  显式失败，不做静默降级。
- **只覆盖 `safe_scan`（R1）**：不代表 R2~R4 模式的组合语义。
- **不证明任何未实现能力**：例如外部锚点、`correlation`、跨运行关联模型。

## 11. 事实来源索引

| 断言 | 来源 |
|---|---|
| 前置条件（Python 3.13、仓库根、仅标准库、gitleaks 必需、不需网络） | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L10–L22 |
| 运行命令 `python -B demo/v2_preview/run_demo.py` | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L27 |
| 六个场景的「做什么」与「期望观察」 | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L41–L48 |
| 全部通过 `rc=0`、任一失败 `rc≠0` | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L37 |
| 工具状态口径（`RAN - completed` / `REFUSED` / `NOT RUN - ...`） | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L69–L92 |
| 已知限制（gitleaks 必需、finding 数不构成判据、nuclei 未演示、私有 API 依赖、只覆盖 R1） | [demo/v2_preview/README.md](../demo/v2_preview/README.md) L100–L119 |
| CEC 用法与退出码 0/1/2 | [README.md](../README.md) L207–L210；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L80–L84、L90–L92 |
| `correlation=NONE`、`granularity=SINGLE_EXECUTION`、无外部可信锚点、未接入运行链 | [README.md](../README.md) L213–L217；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L96–L99 |
| V2P 事件与同链写入 | [README.md](../README.md) L199；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L19–L24 |
| V2V 纯函数执行前校验 | [README.md](../README.md) L200；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L33–L38 |
| V2R 默认关闭、只升不降、封顶 R4 | [README.md](../README.md) L201；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L51–L61 |
| `review_required` 为软人工复核信号、退出码仍为 0 | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L158–L162 |
| `101` 为 CEC-E0 历史验证结果、来源内部留档、本轮未重跑 | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L193–L197 |
| `103` 为 demo 内部自检计数、不是独立测试、不构成安全保证 | [docs/V2-PREVIEW.md](V2-PREVIEW.md) L221–L222 |
| 快照 `adf5221` / `2026-12-20` 为历史验证快照 | [README.md](../README.md) L187；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L10–L11 |
| 未实现能力清单（外部锚点、correlation、跨运行关联模型） | [README.md](../README.md) L177；[docs/V2-PREVIEW.md](V2-PREVIEW.md) L228–L231 |
