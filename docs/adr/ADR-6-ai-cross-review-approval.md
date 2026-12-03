# ADR-6：AI 交叉审查放行高风险 PR 并调整受信任门禁触发方式

- **状态**：`Accepted`
- **关联 Issue**：`#24`
- **日期**：2026-12-03

## 背景（Background）
- `AGENTS.md` 与 `docs/process/workflow.md` 目前要求高风险路径 PR 必须由 `@janssenkm` 本人以 `APPROVE-HEAD` 放行。维护者已授权 GptPlus / GptTeam 与 GLM 独立审查 PR（常规 PR 可代审代批，高风险 PR 在交叉辩论通过后放行），但该授权尚未写入文档，也没有机器可验证的放行证据。
- ADR-4 引入的 `.github/workflows/governance-guard.yml` 依赖 `pull_request_target` 触发，实测不可用：截至 2026-12-03，`pull_request_target` 触发的 51 次运行全部为 `startup_failure`，没有任何 job 被执行；成功的 2 次运行均由 `issue_comment` 触发。GitHub 只提示“可能是工作流文件问题”，未给出确定根因。
- `.github/workflows/ci.yml` 的 `Enforce Protected & High-Risk Approval` 步骤运行在 `pull_request` 上下文，检出并执行的是 PR 分支自身的 `scripts/check-pr-approval.py`，PR 只要修改该脚本即可让针对自己的审批检查通过。`ci.yml` 也不监听评论事件，评论 `APPROVE-HEAD` 不会触发它重跑。
- `protect-main` Ruleset 当前的必需检查只有 `CI & Commit Guard`、`MSRV 1.100.1`、`RustSec Audit`、`Dependency Review`，未包含 `polarark/governance-approval`，且 `required_approving_review_count` 为 `0`、未启用 code owner 审查。受保护文件因此只受上述可被 PR 自改的步骤约束。

## 决策（Decision）
- **审批分级与授权边界**（全部绑定 PR 的 40 位 HEAD SHA，任何新提交都使已有审查结论与放行失效）：
  - **常规 PR**（不触及受保护路径与高风险路径）：GptPlus 或 GptTeam 独立只读审查，绑定当前 40 位 HEAD SHA 输出 `PASS`，可代审代批；审查中的 P0/P1 必须处理，无需维护者额外发布人工批准。
  - **高风险 PR**（`scripts/lib/path_policy.py` 中 `HIGH_RISK_PREFIXES` 标记的 `crates/core-crypto/`、`crates/core-vault/`、`baselines/`、`plugins/`）：GptPlus 主审 + GLM 对抗审查，交叉辩论后双方针对同一 40 位 HEAD SHA 输出 `PASS` 且无 P0/P1，方可放行。
  - **受保护文件是例外**：仍必须由 `@janssenkm` 在关联 `type:adr` Issue 获同意后人工添加 `approved:protected` 标签，并在 PR issue comment 或 review 中给出 `APPROVE-HEAD: <40-char-sha>`。AI 交叉审查不能替代；同时触及受保护与高风险路径的 PR 优先执行人工批准规则。
  - 最终合并由 `@janssenkm` 执行。新页面与 UI 视觉基线变更不在本次授权范围内，仍由 `@janssenkm` 确认放行。
- **机器可验证标记**：高风险 PR 的交叉审查结论以下列标记记录，由 `@janssenkm` 发布在 PR 的 issue comment 或 review 中，`<40-hex-sha>` 必须与当前 HEAD 一致：

  ```text
  <!-- polarark-ai-cross-review-pass -->
  AI-CROSS-REVIEW-PASS: <40-hex-sha>
  Reviewers: GptPlus, GLM
  P0-P1: none
  ```

  - 标记只替代高风险路径的 `APPROVE-HEAD`，对受保护文件无效；
  - 以下情况一律拒绝：缺少 HTML 标记、SHA 或任一字段，`Reviewers` 缺少 GptPlus 或 GLM 任一方、`P0-P1` 不是 `none`、发布者不是 `@janssenkm`、标记中的 SHA 与当前 HEAD 不一致（陈旧 SHA）；字段拆分布在多条评论中也拒绝；若标记发布在 PR review 中，review 的 `state` 不是 `APPROVED` 或 `COMMENTED`（例如 `REQUEST_CHANGES`、`DISMISSED`、`PENDING`）时同样拒绝；
  - 门禁校验的是标记的发布账号、字段与 SHA，不校验 AI 审查过程本身，也无法区分账号背后是人工还是使用同一凭据的自动化进程。维护者须在核对双方 `PASS` 结论后再发布标记，审查结论保留在 PR 评论中备查。
- **门禁架构调整**：
  - `.github/workflows/governance-guard.yml` 移除 `pull_request_target`，改为 `workflow_run`（监听 `PolarArk CI Gate`）+ `issue_comment` 两种触发；工作流只检出 `main` 上的可信脚本，绝不检出或执行 PR 代码。`workflow_run` 事件不携带 PR 编号，须通过 REST API 按触发运行的 HEAD SHA 定位目标为 `main` 的 PR 及其当前 HEAD，再向该 HEAD 写入 `polarark/governance-approval` Commit Status；
  - `.github/workflows/ci.yml` 移除 PR 自身的 `Enforce Protected & High-Risk Approval` 步骤，`pull_request.types` 收敛为 `opened` / `synchronize` / `reopened`。标签变更与 PR 编辑不再触发 `ci.yml`，`approved:protected` 加挂后的重评依赖维护者评论 `APPROVE-HEAD:`（或 `AI-CROSS-REVIEW-PASS:`）触发 `issue_comment`；
  - 合并后由维护者把 `polarark/governance-approval` 加入 `protect-main` 必需检查。
- **启用前置条件**：以下三项全部满足前，不启用高风险 PR 的 AI 代批，高风险路径仍由 `@janssenkm` 以 `APPROVE-HEAD` 放行：
  1. 本 ADR 合并；
  2. `governance-guard` 在真实 PR 上运行成功并写入 `polarark/governance-approval`（`workflow_run` 只触发默认分支上的工作流，新架构只能在合并后验证）；
  3. `polarark/governance-approval` 已加入 `protect-main` 必需检查。
- **与既有 ADR 的关系**：本 ADR 修订 ADR-4 中以 `pull_request_target` 触发 `governance-guard` 及在 `ci.yml` 保留同规则检查的决策，并修订 ADR-2 中高风险路径只接受维护者 `APPROVE-HEAD` 的决策；受保护文件的人工审批规则（ADR-2、ADR-4）不变。

## 备选方案（Alternatives）
- **方案 A（采用）：AI 交叉审查标记 + 受信任 `workflow_run` / `issue_comment` 门禁**：GptPlus 与 GLM 对同一 HEAD 独立审查并交叉辩论，双方 `PASS` 后由 `@janssenkm` 发布 `AI-CROSS-REVIEW-PASS: <sha>`；门禁只执行默认分支上的可信脚本并向当前 HEAD 写入 `polarark/governance-approval`；受保护文件仍要求人工 `approved:protected` 与 `APPROVE-HEAD`。审批证据可被机器校验，同时消除 PR 自改门禁脚本的绕过路径。
- **方案 B：保留 `pull_request_target` 并配置 Actions 策略**：改动较少，但 `pull_request_target` 实测全部启动失败，公开仓库的平台策略与安全边界还依赖额外配置，也没有解决 `pull_request` 上下文执行 PR 自身脚本的绕过风险。
- **方案 C：仅修改文档允许 AI 代批**：不产生机器可验证证据，无法阻止陈旧 SHA 或缺少审查者的情况，也不解决当前门禁不可用的问题，拒绝采用。

## 影响文件（Protected Files）
- `AGENTS.md`
- `docs/process/workflow.md`
- `docs/adr/ADR-6-ai-cross-review-approval.md`
- `docs/adr/README.md`
- `.github/workflows/ci.yml`
- `.github/workflows/governance-guard.yml`
- `scripts/check-pr-approval.py`
- `scripts/tests/pr-approval.test.mjs`
- 仓库设置：`protect-main` Ruleset 必需检查（不在仓内，由维护者在合并后调整）

## 回滚与验收（Rollback & Verification）
- **验收命令**（全部通过）：
  - `node --test scripts/tests/*.test.mjs`
  - `bash scripts/verify-gate.sh`
  - `actionlint`：`.github/workflows/ci.yml` 与 `.github/workflows/governance-guard.yml` 通过校验，且后者不再包含 `pull_request_target`。
- **回归用例**（`scripts/tests/pr-approval.test.mjs`）须覆盖：
  1. 仅高风险路径 + `@janssenkm` 发布的完整标记（SHA 与 HEAD 一致、`Reviewers` 同时含 GptPlus 与 GLM、`P0-P1: none`）→ 通过；
  2. `Reviewers` 缺少任一审查者 → 拒绝；
  3. `P0-P1` 不是 `none` → 拒绝；
  4. 标记由非维护者发布 → 拒绝；
  5. 标记中的 SHA 与当前 HEAD 不一致 → 拒绝；
  6. 受保护文件只有 AI 标记、缺少 `approved:protected` 标签或 `APPROVE-HEAD` → 拒绝（AI 交叉审查不能替代人工审批）；
  7. GitHub API 返回的文件数小于 `changed_files` → fail-closed 阻断。
- **合并后步骤**（维护者执行）：
  1. 将 `polarark/governance-approval` 加入 `protect-main` 必需检查（可通过 `gh api repos/PolarKits/PolarArk/rulesets` 核对）。加入之前该状态只是非必需信息，其间不合并其他触及受保护或高风险路径的 PR；
  2. 在一个真实 PR 上确认新架构的 `governance-guard` 运行成功：`workflow_run` 路径写入状态，评论 `APPROVE-HEAD:` / `AI-CROSS-REVIEW-PASS:` 后 `issue_comment` 路径完成重评；
  3. 用一次高风险 PR 验证评论重评流程；三项启用前置条件全部满足后，AI 高风险代批生效。
- **回滚方案**：`git revert` 本 ADR 对应的 Squash 提交，恢复 `pull_request_target` 触发、`ci.yml` 审批步骤与“高风险路径仅接受 `APPROVE-HEAD`”的文档口径，并同步恢复 `protect-main` 必需检查配置。
