# ADR-4：闭环受信任门禁审批、修复 Dependabot 并补齐 AI 审查脱敏

- **状态**：`Accepted`
- **关联 Issue**：`#16`
- **日期**：2026-12-03

## 背景（Background）
- `.github/dependabot.yml` 在 `github-actions` 生态错误配置了 `cooldown.semver-major-days`、`semver-minor-days` 与 `semver-patch-days`，导致 GitHub 侧整体配置校验失败，版本更新停摆。
- `.github/workflows/ci.yml` 中的受保护与高风险路径审批运行在 `pull_request` 上下文中并执行 PR 分支自身脚本，理论上可被 Fork PR 同名修改绕过；同时 `ADR-<n>` 仅做文本正则匹配而未校验对应 ADR 文件真实存在，且 `LICENSE`、`LICENSE-MIT`、`LICENSE-APACHE`、`package.json`、`pnpm-workspace.yaml` 尚未纳入受保护路径。
- `.github/workflows/security.yml` 中的 `Dependency Review` 仍先探测已标记弃用的 `/dependency-graph/sbom` 端点，并在非 200 时跳过且报绿，存在 fail-open 风险。
- `scripts/ai-pr-review.py` 在向 StepFun 外发 PR 标题、描述与 Diff 前缺乏本地敏感凭据脱敏；此外 `docs/process/workflow.md` 仍将 AI 审查表述为合并必需 `PASS`，与 ADR-3 确立的咨询性检查口径不一致。

## 决策（Decision）
- **新增受信任只读审批工作流（`.github/workflows/governance-guard.yml`）**：
  - 使用 `pull_request_target`（含 `edited`、`labeled`、`unlabeled`、`synchronize`）与维护者 `APPROVE-HEAD:` 评论触发的 `issue_comment`（允许 `@janssenkm` 在组织仓库 `PolarKits/PolarArk` 的 `OWNER` 或 `MEMBER` 关联身份，且将 `governance-guard.yml` 与 `ai-review.yml` 的 `concurrency` 下沉至 job 级，防止无关评论误取消进行中的任务），仅检出默认分支 `main` 的脚本且绝不检出或执行 PR 代码；
  - 通过 GitHub REST API 拉取 PR 变更文件（含 `previous_filename` 重命名路径，并在 API 返回文件数小于 `changed_files` 时 fail-closed 阻断），校验 `docs/adr/ADR-<n>*.md` 真实存在且未被删除，并向当前 `HEAD_SHA` 写入 `polarark/governance-approval` Commit Status；
  - 合入 `main` 后将其与稳定运行的 `Dependency Review` 纳入 `protect-main` 必需检查。
- **补齐受保护路径与 Dependabot 修复**：
  - 在 `scripts/lib/path_policy.py`、`.github/CODEOWNERS` 与 `AGENTS.md` 补齐 `LICENSE`、`LICENSE-MIT`、`LICENSE-APACHE`、`package.json`、`pnpm-workspace.yaml` 受保护锁定（保持 `Cargo.lock` 与业务开发初期目录不被过度锁定）；
  - 删除 `.github/dependabot.yml` 中 `github-actions` 的三个 `semver-*` 冷却键，保留 `default-days: 3`，并增加 `scripts/tests/dependabot-config.test.mjs` 回归测试。
- **安全与流水线加固**：
  - 删除 `.github/workflows/security.yml` 中已弃用的 SBOM 探测步骤，使 `Dependency Review` fail-closed 运行，并为 `ci.yml` 与 `security.yml` 补齐 `concurrency` 与 `timeout-minutes`；
  - 在 `scripts/ai-pr-review.py` 新增 `redact_sensitive_text`，对私钥、GitHub/AWS/Slack/Google/API Token、JWT、`Authorization` 头、URI 密码、通用密钥赋值与非 `noreply`/示例邮箱在本地脱敏后再外发，并补充单测；
  - 对齐 `docs/process/workflow.md` 口径，明确 `AI Code Review (Step-5-preview)` 为带本地脱敏的咨询性 SHA 绑定审查，由确定性门禁与维护者放行承担合并硬阻断。

## 备选方案（Alternatives）
- **方案 A（自建独立 GitHub App 或引入双 Ruleset bypass + Terraform 状态管理）**：隔离边界强，但在 M0 单维护者阶段引入额外 App 私钥、外部托管与状态维护成本，投入产出比偏低。
- **方案 B（采用：纯 GitHub 原生只读 `pull_request_target` Commit Status + 本地脱敏 + 最小精准修复）**：零外部基础设施依赖，可防 PR 自改门禁绕过并保留现有 `ci.yml` 纵深校验。

## 影响文件（Protected Files）
- `AGENTS.md`
- `.github/CODEOWNERS`
- `.github/dependabot.yml`
- `.github/workflows/ai-review.yml`
- `.github/workflows/ci.yml`
- `.github/workflows/governance-guard.yml`
- `.github/workflows/security.yml`
- `docs/adr/ADR-4-governance-loop-hardening.md`
- `docs/process/workflow.md`
- `scripts/ai-pr-review.py`
- `scripts/check-pr-approval.py`
- `scripts/lib/path_policy.py`
- `scripts/tests/ai-pr-review.test.mjs`
- `scripts/tests/dependabot-config.test.mjs`
- `scripts/tests/pr-approval.test.mjs`
- `scripts/verify-gate.sh`

## 回滚与验收（Rollback & Verification）
- **验收命令**：`bash scripts/verify-gate.sh`、`node --test scripts/tests/*.test.mjs`、`shellcheck scripts/verify-gate.sh` 与 GitHub YAML 解析全部通过。
- **回滚方案**：`git revert` 本 ADR 对应的 Squash 提交即可恢复原工作流、脚本与文档基线。
