# PolarArk 自动化开发与协作流程

> 本项目采用**单人类维护者（`@janssenkm`）把控方向、高风险与 UI，AI 工具主力完成拆解、编码、测试与跨模型独立只读审查**的工程协作模式。架构同时保持对标准 GitHub Collaborator 协作的兼容。

---

## 一、角色分工与诚实制衡原则

由于仓库当前以单一 GitHub 维护者账户（`@janssenkm`）运作，流程中**不虚构多名 GitHub 人工账户互相审批**，而是通过“技术门禁阻断 + 跨模型独立只读审查绑定 Commit SHA + 高风险/UI 人工显式放行”实现可追溯的工程制衡：

1. **人类维护者（`@janssenkm`）**：
   - 把控产品定位与优先级、随时通过 `type:feedback` Issue 纠偏；
   - **必须由人类确认放行的边界**：修改受保护治理/CI/依赖文件（`type:adr` Issue）、高风险路径 PR（`core-crypto`、Vault 存储格式、规则/插件签名、M7 修复执行逻辑）、新页面契约与 UI 视觉基线 Diff 变更，以及每个里程碑关闭前的实机验收。
2. **协调与规划（Orchestrator）**：
   - 拆解里程碑 Issue、冻结 `crates/plugin-abi` 契约、按依赖顺序派发 `status:ready` 任务，并在领取新任务前优先检查未关闭的 `type:feedback` Issue。
3. **开发实现（Worker）**：
   - 必须通过 `bash scripts/new-worktree.sh issue-<n>` 在独立分支与独立 worktree 中开发，禁止多会话共享工作目录；
   - 仅修改 Issue `Scope` 允许的目录与文件，补充边界/异常测试用例并跑通 `bash scripts/verify-gate.sh`。
4. **独立只读审查（Reviewer — 跨模型隔离会话）**：
   - 审查智能体必须使用**与实现者隔离的独立会话/不同模型**（例如实现阶段与审查阶段分别交叉调用 `codex-plus` / `mmx` / 独立只读审查上下文），以只读方式审查 PR Diff、Issue 验收条件与测试证据；
   - **绑定最终 HEAD SHA**：PR 审查意见必须写明所审的 40 位 Commit SHA；只要分支发生任何新提交（包括追加提交或 rebase），原有 AI 审查结论与高风险人工放行**自动失效**，必须针对新 HEAD 重新审查。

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
| `approved:protected` | 放行 | 仅限 `@janssenkm` 在审查当前 PR HEAD SHA 后手动添加，CI `Enforce Protected Files Approval` 检查通过；PR 产生任何新提交后须重新确认 |

### 2. 编号与命名规范（全仓无前导零）

- **GitHub Issue**：直接使用 GitHub 原生 `#<n>`，标题格式 `<scope>: <简明标题>`（不加编号前缀），类型完全由 `type:*` 标签区分。
- **里程碑**：`M0`–`M7` 与 GitHub 原生 Milestone 名称严格一致；Issue 正文填写的所属/目标里程碑由 `issue-guard` 自动同步至 GitHub 原生 Milestone 字段。
- **架构决策记录（ADR）**：独立连续自然数编号（无前导零），归档于 `docs/adr/ADR-<n>-<short-topic>.md`，正文关联对应 `type:adr` Issue `#<n>`。
- **分支与工作目录**：普通 Issue（含 `type:adr`）统一使用 `scripts/new-worktree.sh issue-<n>`（分支 `issue/<n>`、临时目录 `.scratch/issues/<n>/`）；里程碑验收使用 `scripts/new-worktree.sh M<n>`（分支 `milestone/M<n>`、临时目录 `.scratch/milestones/M<n>/`）。全仓所有编号不使用前导零（如 `01` / `001`）。

---

## 三、日常 Issue 驱动闭环

1. **建单与规格校验**：按 `.github/ISSUE_TEMPLATE/` 创建 GitHub Issue；`.github/workflows/issue-guard.yml` 自动校验必填段落、标题规范、`open` 里程碑与原生 `blocked_by` 依赖互斥，通过后自动打上 `status:ready` 标签。外部贡献者提交的 Issue 须经维护者在核对/补全规格后评论 `/adopt` 显式采纳，方可进入 `status:ready`。
2. **优先消化反馈**：领取任何新任务前，先执行 `gh issue list --label type:feedback --state open`，优先消化挂起的 `type:feedback` Issue；不强行粗暴中断已进入收尾的分支。
3. **隔离开发与本地门禁**：
   - 运行 `bash scripts/new-worktree.sh issue-<n>` 创建隔离工作区与 `.scratch/issues/<n>/`；
   - 提交前自动执行 `.githooks/pre-commit`（路径白名单、禁止依赖、零占位符扫描、`rustfmt`、`clippy -D warnings`、`cargo test`、Node 测试）与 `.githooks/commit-msg`（硬禁 `Claude`/`Anthropic` 署名、强制 `janssenkm` 使用 `@users.noreply.github.com` 隐私邮箱）。
4. **PR、CI 与分级合并**：
   - 提交 PR，正文按 `.github/PULL_REQUEST_TEMPLATE.md` 填写未加反引号的 `Closes #<n>` 与 `bash scripts/verify-gate.sh` 真实输出；
   - 第三方 GitHub Actions 尽量固定完整 40 位 Commit SHA，普通 PR 与外部 Fork PR 均在低权限 runner 上运行且不暴露发布/商店签名凭据（外部贡献规范见 `.github/CONTRIBUTING.md` 与 `.github/SECURITY.md`）；
   - **常规任务 / Bug PR**：等待确定性 GitHub CI 门禁（`CI & Commit Guard`、`MSRV 1.100.1`、`RustSec Audit`、`Trusted Governance Approval` / `polarark/governance-approval`，以及稳定后的 `Dependency Review`）全绿，完成跨模型独立只读审查（咨询性检查，绑定当前 HEAD SHA，且需处理其中的 P0/P1 风险发现）→ 采用 Squash Merge 合入 `main` 并清理临时 worktree 与 `.scratch/issues/<n>/`。
   - **安全套件与 `Step-5-preview` 只读审查**：仓库已启用 Secret Scanning、Push Protection、Dependabot（3 天冷却期与周分组更新，`.github/dependabot.yml`）、CodeQL（`rust` / `actions`，`.github/workflows/codeql.yml`）与 fail-closed 的 PR `Dependency Review`；同时可通过仓库 Secret `STEPFUN_API_KEY` 触发咨询性的 `AI Code Review (Step-5-preview)`（`.github/workflows/ai-review.yml`，不列入 `protect-main` 必需检查，避免外部模型波动锁死合入）：同仓 PR 自动运行，外部 Fork PR 须由 `@janssenkm` 评论 `/ai-review` 且仅检出受信任 `main` 脚本读取只读 Diff，外发前由 `scripts/ai-pr-review.py` 执行本地敏感凭据与邮箱脱敏，AI 仅输出绑定当前 HEAD SHA 的审查建议，无合入或打标权限。
   - **受保护与高风险路径 PR**（`.github/CODEOWNERS` 与 `scripts/lib/path_policy.py` 标记的受保护治理/CI/许可/工作区配置，以及 `crates/core-crypto/`、`crates/core-vault/`、`baselines/`、`plugins/` 等高风险路径，或新页面/UI 基线变更）：由运行在受信任 `main` 分支的只读工作流 `.github/workflows/governance-guard.yml`（`pull_request_target` + `issue_comment`）通过 GitHub API 校验变更路径、存在性已核验的 `ADR-<n>`、`approved:protected` 标签及 `@janssenkm` 绑定当前 40 位 HEAD SHA 的 `APPROVE-HEAD: <40-char-sha>` 指令，并向 HEAD 提交写入 `polarark/governance-approval` Commit Status（`ci.yml` 内保留同规则纵深检查）；任何新提交使旧 `APPROVE-HEAD` 自动失效。

---

## 四、UI 轻量化把关机制（减少人类重复介入）

为让人类维护者无需逐行看前端代码，同时避免 UI 失控或擅自大改版面：

1. **页面契约先行**：每个核心界面在对应 UI Issue 中先明确路由入口、状态集合（`loading` / `empty` / `error` / `success`）、断点与核心交互，禁止无关文件格式化或未授权全站重设计；
2. **视觉 Diff 差异优先**：涉及前端界面/样式变更的 PR（自 M1 集成 `apps/ui` 起接入）应在 CI/测试环境固定视口（桌面/窄屏）与深色主题生成截图差异；
3. **固定人类审查点**：常规 UI Bug 修复与组件微调由跨模型审查 + 截图对比自治完成；**仅当新增核心页面、修改全局视觉基线或调整关键交互路径时**，请求 `@janssenkm` 查看截图 Diff 并确认。

---

## 五、仓库拓扑与 M7 演进原则

- **全周期默认单仓（`PolarKits/PolarArk`）**：M0–M6 全部代码、驱动与构建 Profile 均在单仓 Monorepo 演进，不再预置额外驱动仓。
- **M7 安全基线同仓先孵化**：M7 基线规则先在主仓独立目录、独立 schema 校验与独立签名发布流水线中演进并验证版本兼容契约；仅当未来规则更新节奏或贡献权限出现明确的独立拆仓需求时，再通过 ADR 评估迁出。

---

## 六、人工介入边界汇总

| 触发场景 | 人工要求 |
| :--- | :--- |
| **`type:adr` Issue**（修改受保护文件、依赖白名单、CI/规则） | 提交影响与回滚说明，等待 `@janssenkm` 同意后方可启用 `ALLOW_PROTECTED_EDIT=1` 合入，并由维护者在 PR 添加 `approved:protected` 标签 |
| **高风险 PR**（`core-crypto` / Vault 格式 / 签名 / 修复执行 / 新页面与视觉基线） | 必须关联当前 PR HEAD SHA 由 `@janssenkm` 确认放行 |
| **`type:milestone` Issue**（阶段验收与关闭） | 汇总自动化门禁、真实环境回归（M2 起）、分设备档实测基准报告（`docs/benchmarks/`），经 `@janssenkm` 实机试用并关闭该 Issue 后，方可建单开启下一里程碑 |

---

## 七、`.scratch/` 临时目录生命周期

- 临时工作文件统一由 `scripts/new-worktree.sh` 初始化至 `.scratch/issues/<n>/` 或 `.scratch/milestones/M<n>/`；
- 单个 Issue 合入或里程碑关闭后，运行 `bash scripts/clean-scratch.sh --issue <n>`（或 `--milestone M<n>` / `--all`）及时清理，避免本地磁盘膨胀。
