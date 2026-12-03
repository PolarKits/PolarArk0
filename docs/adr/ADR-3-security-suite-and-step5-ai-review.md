# ADR-3：启用 GitHub 免费安全套件并接入 Step-5-preview 只读 PR 审查

- **状态**：`Accepted`
- **关联 Issue**：`#5`
- **日期**：2026-12-03

## 背景（Background）
- `PolarKits/PolarArk` 为公开仓库，具备 GitHub 免费开源安全额度，此前尚未启用 Secret Scanning、Push Protection、Dependabot Security Updates、CodeQL（Rust / Actions）与 PR Dependency Review。
- 同时 `docs/process/workflow.md` 规定 PR 须经过跨模型独立只读审查；当前已具备 StepFun 海外版 `step_plan` 接口（`https://api.stepfun.ai/step_plan/v1/chat/completions`，`step-5-preview`），可在不采购 Copilot 套餐的情况下实现自动化、SHA 绑定的只读代码审查。

## 决策（Decision）
- **开启 GitHub 原生免费安全套件**：
  - 仓库级启用 `secret_scanning`、`secret_scanning_push_protection` 与 `dependabot_security_updates`；
  - 新增 `.github/dependabot.yml`，按 `cargo`、`npm`、`github-actions` 三个生态每周一合并分组更新，并统一设置最小 3 天发布冷却期（Major 7 天），与 `.cargo/config.toml` 供应链冷却期对齐；
  - 新增 `.github/workflows/codeql.yml`，在 `push`、`pull_request` 与每周定时扫描 `rust`（`build-mode: none`）与 `actions`；
  - 在 `.github/workflows/security.yml` 新增 `dependency-review` 作业，在 PR 阶段自动拦截高危 CVE（`fail-on-severity: high`）与不兼容 Copyleft 许可证。
- **接入 `Step-5-preview` 只读自动化审查**：
  - 新增 `scripts/ai-pr-review.py`、`scripts/tests/ai-pr-review.test.mjs` 与 `.github/workflows/ai-review.yml`，使用仓库 Secret `STEPFUN_API_KEY` 调用 `https://api.stepfun.ai/step_plan/v1/chat/completions`（默认模型 `step-5-preview`）；
  - 同仓 PR 自动触发；外部 Fork PR 必须由维护者 `@janssenkm` 评论 `/ai-review` 显式触发，且 workflow 仅检出受信任 `main` 分支并通过只读 GitHub API 拉取 Diff，绝不执行 Fork 代码、绝不向未审核 Fork 暴露 `STEPFUN_API_KEY`；
  - AI 审查仅具备 `contents: read` 与 `pull-requests: write`（仅发结构化 `<!-- polarark-ai-review -->` 评论，绑定当前 40 位 `HEAD_SHA`），无合入、打标签或改代码权限；
  - 未配置 `STEPFUN_API_KEY` 时脚本优雅跳过（退出 `0`）；`AI Code Review` 与 `CodeQL` 保持咨询性检查，不加入 `protect-main` 必需阻塞列表，避免外部大模型波动锁死合入。

## 备选方案（Alternatives）
- **方案 A（将 AI Code Review 与 CodeQL 设为 `protect-main` 必需阻塞检查）**：外部 API 限流或模型误报会锁死所有紧急修复合并。
- **方案 B（采用：免费原生安全套件全开 + `Step-5-preview` 咨询式只读审查）**：确定性门禁（`CI & Commit Guard`、`MSRV 1.100.1`、`RustSec Audit`、`APPROVE-HEAD`）把住合并底线，CodeQL、Dependency Review 与 `Step-5-preview` 负责持续纵深防御与跨模型审查。

## 影响文件（Protected Files）
- `docs/adr/ADR-3-security-suite-and-step5-ai-review.md`
- `.github/dependabot.yml`
- `.github/workflows/codeql.yml`
- `.github/workflows/security.yml`
- `.github/workflows/ai-review.yml`
- `scripts/ai-pr-review.py`
- `scripts/tests/ai-pr-review.test.mjs`
- `docs/process/workflow.md`

## 回滚与验收（Rollback & Verification）
- **验收命令**：`bash scripts/verify-gate.sh` 与 `node --test scripts/tests/*.test.mjs` 全绿，且远端 PR 上 `CodeQL`、`Dependency Review`、`PolarArk CI Gate` 与 `AI Code Review (Step-5-preview)` 均正常执行。
- **回滚方案**：`git revert` 本 ADR 对应的 Squash 提交即可移除新增工作流与脚本；仓库安全设置可在 GitHub Web UI 或 API 随时调整。
