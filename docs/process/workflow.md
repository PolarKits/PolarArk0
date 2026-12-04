# PolarArk 自动化开发与协作流程

> 单人类维护者 `@janssenkm` 把控技术与产品方向。AI 编排器驱动 Issue、隔离开发、独立审查、验证和合并。

---

## 一、角色分工与放行证据

1. **维护者**决定未获授权的依赖扩展、技术栈、治理和重大产品方向，亲自放行受保护文件，并完成实机里程碑验收。一般纠偏通过 `type:feedback` 进入后续计划。
2. **编排器**拆解里程碑 Issue，先冻结 `crates/plugin-abi` 契约，再按依赖顺序领取 `status:ready` Issue，先检查待处理反馈。每个 Issue 由一个实现会话写入对应 worktree。遇到需要方向决策的变更时，保留该 PR 的 Draft 状态，继续验证和推进其他 Issue。
3. **实现者**按 Issue 范围编码并运行 `bash scripts/verify-gate.sh`，记录命令、退出码与关键输出。
4. **审查者**在与实现者隔离的只读会话中审查 Issue 验收项、当前 diff 和测试证据，输出模型、40 位 HEAD SHA、`PASS` 或 `BLOCK` 及按严重程度记录的问题。常规 PR 用一路审查，高风险路径用两个不同模型独立审查同一 HEAD。阻断问题返工后交回独立会话复审。超时、空回复及主会话自评均不能作为独立通过结果。
5. **发布与合并**由编排器在 PR 留下当前 HEAD 的真实审查摘要，注明由自动化发布。常规审查由编排器核验。高风险路径另外使用下述标记触发 GitHub 治理检查。受保护路径走维护者的独立放行流程。

### 高风险 PR 审查标记

两路审查均对当前 HEAD 给出 `PASS` 且无未解决 P0/P1 后，编排器使用维护者账户发布一条 PR 评论。填写实际使用的两个不同模型标识，并在同一评论保留双方的结论与证据。

```text
<!-- polarark-ai-cross-review-pass -->
AI-CROSS-REVIEW-PASS: <40-hex-sha>
Reviewers: <实际模型 A>, <实际模型 B>
P0-P1: none
```

治理检查核对发布账号、当前 HEAD、单条记录中的完整字段与至少两个不同的模型名称。以正式 PR review 作为已有证据时，其状态须为 `APPROVED` 或 `COMMENTED`。相同账号的人工操作与代理操作在 GitHub 上共享身份。编排器只发自动化审查记录，`approved:protected` 和 `APPROVE-HEAD` 留给维护者本人。

---

## 二、标准标签体系与编号命名规范

### 1. 标准标签体系（GitHub Issues / PRs）

| 标签 | 类别 | 用途 |
| :--- | :--- | :--- |
| `type:task` | 类型 | 常规功能、重构或工程任务 |
| `type:bug` | 类型 | 缺陷修复（需先写复现失败测试再修复） |
| `type:adr` | 类型 | 架构调整或修改受保护文件的变更提案 |
| `type:feedback` | 类型 | 维护者提出的新方向、命名调整或纠偏意见（模板默认附带 `priority:high`） |
| `type:milestone` | 类型 | 里程碑阶段验收汇总单 |
| `status:needs-spec` | 状态 | 规格不完整、作者未受信任或类型标签冲突，禁止领单 |
| `status:ready` | 状态 | 规格校验通过，可由智能体领取开工 |
| `status:blocked` | 状态 | 因外部依赖或等待维护者决策而阻塞 |
| `priority:high` | 优先级 | 高优先级（`type:feedback` Issue 模板默认自动携带，优先处理） |
| `approved:protected` | 放行 | 仅限 `@janssenkm` 在审查当前 PR HEAD SHA 后手动添加，配合 `APPROVE-HEAD` 由 `governance-guard` 写入 `polarark/governance-approval` 状态；PR 产生任何新提交后须重新确认，AI 交叉审查标记不能替代本标签 |

### 2. 编号与命名规范（全仓无前导零）

- **GitHub Issue**：直接使用 GitHub 原生 `#<n>`，标题格式 `<scope>: <简明标题>`（不加编号前缀），类型完全由 `type:*` 标签区分。
- **里程碑**：`M0`–`M7` 与 GitHub 原生 Milestone 名称严格一致；Issue 正文填写的所属/目标里程碑由 `issue-guard` 自动同步至 GitHub 原生 Milestone 字段。
- **架构决策记录（ADR）**：独立连续自然数编号（无前导零），归档于 `docs/adr/ADR-<n>-<short-topic>.md`，正文关联对应 `type:adr` Issue `#<n>`。
- **分支与工作目录**：普通 Issue（含 `type:adr`）统一使用 `scripts/new-worktree.sh issue-<n>`（分支 `issue/<n>`、临时目录 `.scratch/issues/<n>/`）；里程碑验收使用 `scripts/new-worktree.sh M<n>`（分支 `milestone/M<n>`、临时目录 `.scratch/milestones/M<n>/`）。全仓所有编号不使用前导零（如 `01` / `001`）。

---

## 三、日常 Issue 驱动闭环

1. **建单与规格校验**：按 `.github/ISSUE_TEMPLATE/` 创建 GitHub Issue；`.github/workflows/issue-guard.yml` 自动校验必填段落、标题规范、`open` 里程碑与原生 `blocked_by` 依赖互斥，通过后自动打上 `status:ready` 标签。外部贡献者提交的 Issue 须经维护者在核对/补全规格后评论 `/adopt` 显式采纳，方可进入 `status:ready`。
2. **优先消化反馈**：领取任何新任务前，先执行 `gh issue list --label type:feedback --state open`，优先消化挂起的 `type:feedback` Issue；不强行粗暴中断已进入收尾的分支。
3. **隔离开发与本地门禁**
   - 执行 `git fetch origin`，再运行 `bash scripts/new-worktree.sh issue-<n> origin/main`。从脚本输出的目录工作，保留 Issue 的 `.scratch/issues/<n>/` 验证记录。
   - 提交前运行项目钩子。预提交门禁校验路径、依赖、占位实现、格式、lint 和测试，提交消息钩子校验归因和邮箱隐私。
4. **PR、CI 和合并**
   - 每个 Issue 建一个 PR，正文填写未加反引号的 `Closes #<n>` 与实际验证证据。评估根目录及子目录的依赖清单和锁文件。按已经接受的 Issue 或 ADR 判断新增依赖是否在授权范围内。
   - GitHub 的必需检查为 `CI & Commit Guard`、`MSRV 1.100.1`、`RustSec Audit`、`Dependency Review` 和 `polarark/governance-approval`。安全套件同时运行 Secret Scanning、Push Protection、Dependabot（3 天冷却期与周分组更新）和 CodeQL。第三方 Actions 尽量固定完整提交 SHA，PR 在低权限 runner 上运行，发布凭据仅用于受信任的发布流程。外部 Fork 按 [贡献规范](../../.github/CONTRIBUTING.md) 处理。
   - `governance-guard` 从受信任的 `main` 检出脚本，读取 PR 元数据并向当前 HEAD 写入治理状态。受保护文件必须关联有效 ADR，由维护者亲自加 `approved:protected` 标签并发布对应 HEAD 的 `APPROVE-HEAD` 评论触发重评。
   - 编排器核对最终 HEAD 的独立审查结果、方向授权和必需检查，随后执行 `gh pr merge <PR> --squash --match-head-commit <reviewed-sha>`。分支因主线更新而重新提交时，对新 HEAD 重跑验证与独立审查。
   - 收到合并结果后，保留所需证据，检查 worktree 有无未提交工作，再清理对应 scratch、worktree 和本地分支。

---

## 四、UI 轻量化把关机制（减少人类重复介入）

1. 核心界面 Issue 先明确路由、`loading`、`empty`、`error`、`success` 状态、断点和关键交互。
2. 涉及界面变更的 PR 自 M1 集成 `apps/ui` 后在桌面和窄屏视口、深色主题下生成截图差异，供独立审查使用。
3. 新核心页面或重大交互方向由维护者确认方案。现有契约内的修复、样式迭代和截图基线更新按相应风险等级审查。

---

## 五、仓库拓扑与 M7 演进原则

- **全周期默认单仓（`PolarKits/PolarArk`）**：M0–M6 全部代码、驱动与构建 Profile 均在单仓 Monorepo 演进，不再预置额外驱动仓。
- **M7 安全基线同仓先孵化**：M7 基线规则先在主仓独立目录、独立 schema 校验与独立签名发布流水线中演进并验证版本兼容契约；仅当未来规则更新节奏或贡献权限出现明确的独立拆仓需求时，再通过 ADR 评估迁出。

---

## 六、人工介入边界汇总

| 触发场景 | 人工要求 |
| :--- | :--- |
| 新增未授权依赖、技术栈变更、治理或重大产品方向 | 提交 `type:adr`，说明影响和回滚。涉及变更的 PR 保持 Draft 等待决策，其他任务继续。 |
| 受保护文件 | 关联有效 ADR，维护者本人对最终 HEAD 添加 `approved:protected` 与发布 `APPROVE-HEAD`。 |
| 高风险实现 | 已获授权范围内由两路独立审查与治理检查放行，编排器合并。 |
| 里程碑验收 | 汇总自动化门禁、真实环境回归（M2 起）和分设备档实测基准（`docs/benchmarks/`）。维护者实机验收并关闭 `type:milestone` Issue 后开启下一里程碑。 |

---

## 七、`.scratch/` 临时目录生命周期

- 临时工作文件统一由 `scripts/new-worktree.sh` 初始化至 `.scratch/issues/<n>/` 或 `.scratch/milestones/M<n>/`；
- 单个 Issue 合入或里程碑关闭后，运行 `bash scripts/clean-scratch.sh --issue <n>`（或 `--milestone M<n>` / `--all`）及时清理，避免本地磁盘膨胀。
