# ADR-2：加固 SHA 绑定放行门禁、修复 Issue Guard 并补齐 M0 前置安全与依赖边界

- **状态**：`Accepted`
- **关联 Issue**：`#3`
- **日期**：2026-12-03

## 背景（Background）
- 现有 `.github/workflows/ci.yml` 中的受保护文件检查仅校验 PR 是否带有 `approved:protected` 标签，追加提交后旧标签仍保留，且未覆盖 `crates/core-crypto/`、`crates/core-vault/`、`baselines/`、`plugins/` 等高风险代码路径，也未校验维护者针对当前 40 位 HEAD SHA 的确认记录及关联 ADR。
- 现有 `.github/scripts/issue-guard.mjs` 未将 `status:ready` 与 `status:blocked` / 原生 `blocked_by` 依赖做互斥校验，未验证目标里程碑仍处于 `open`，且缺乏外部作者提交经维护者显式 `/adopt` 采纳的流转；同时缺陷表单、里程碑模板与 PR 模板存在格式冲突（如反引号包裹 `Closes #` 导致无法自动闭单）。
- 在 Vault 存储格式冻结前，必须明确 `vault.cache.db`（FTS5 全文索引与 WAL/临时文件）的保密性边界及 KDF 格式上限与设备可执行预算的区分，并补齐 `M0-8` 对 `M0-4` 的依赖与 `M0-7` 对 `drivers/` 的 Scope，同时补齐社区协作与安全披露文件并开启 GitHub 私密漏洞报告。

## 决策（Decision）
- **升级受保护与高风险路径门禁**：在 `scripts/lib/path_policy.py` 定义高风险路径前缀（`crates/core-crypto/`、`crates/core-vault/`、`baselines/`、`plugins/`），新增 `scripts/check-pr-approval.py` 并在 `.github/workflows/ci.yml` 的 `Enforce Protected & High-Risk Approval` 步骤运行：
  - 修改受保护文件时，强制同时校验：`approved:protected` 标签存在、维护者 `@janssenkm` 在当前 PR 评论或 Review 中留下绑定当前 40 位 HEAD SHA 的 `APPROVE-HEAD: <40-char-sha>`、且本次变更或 PR 标题/正文关联 `ADR-<n>`；
  - 仅修改高风险代码路径时，强制校验 `@janssenkm` 对当前 40 位 HEAD SHA 的 `APPROVE-HEAD: <40-char-sha>` 放行（追加提交后旧 SHA 放行自动失效）。
- **修复 Issue 状态机与社区规范**：升级 `.github/scripts/issue-guard.mjs` 与 `.github/workflows/issue-guard.yml`，强制 `status:ready` 与 `status:blocked` / 原生 `blocked_by` 互斥、仅匹配 `open` 里程碑、支持维护者评论 `/adopt` 采纳外部 Issue；统一 `bug-report.yml`、`milestone.yml`、`PULL_REQUEST_TEMPLATE.md`（去除 `Closes #` 外层反引号并列明 `APPROVE-HEAD:` 指令）；新增 `.github/CONTRIBUTING.md`、`.github/SECURITY.md` 并开启 GitHub 私密漏洞报告。
- **锁定 Vault 前置安全边界与 M0 依赖图**：
  - 在 `docs/architecture/2-vault-crypto-and-hierarchy.md` 与 `docs/milestones/M0-issues.md` 明确 FTS5 索引默认仅在内存库（`:memory:`）分批重建并于锁库/退出时擦除，禁止未加密 FTS5/WAL/临时文件默认落盘；明确区分 KDF 格式硬上限（`1 GiB`）与设备档运行期可执行内存预算；
  - `M0-8` 补齐对 `M0-4` 的前置依赖；`M0-7` 范围显式包含 `drivers/sql-sqlite/` 与 `drivers/sql-postgres/`，并规定分 Profile 验证必须按独立 `--no-default-features --features <profile>` 核查依赖图、IPC 注册表与构建产物；`M0-5` 明确 `crates/plugin-abi` 保持极轻依赖且第三方 WIT 稳定性承诺延至 M4。

## 备选方案（Alternatives）
- **方案 A（立即自建独立 GitHub App 托管外部检查）**：可完全脱离 PR workflow 运行检查，但在 M0 单维护者阶段引入独立 App 密钥、Webhook 服务与运维复杂度过高。
- **方案 B（采用：低权限只读 CI 校验 `APPROVE-HEAD` + `.github/` 受保护锁 + 延后评估 GitHub App）**：现阶段已能阻止静态标签绕过、非维护者伪造与追加提交残留放行，且零额外运维成本；待 M1/M2 高频外部协作时再评估独立 GitHub App。

## 影响文件（Protected Files）
- `docs/adr/ADR-2-governance-hardening-and-m0-spec-fixes.md`
- `scripts/lib/path_policy.py`
- `scripts/check-pr-approval.py`
- `scripts/tests/pr-approval.test.mjs`
- `scripts/tests/issue-guard.test.mjs`
- `.github/workflows/ci.yml`
- `.github/workflows/issue-guard.yml`
- `.github/scripts/issue-guard.mjs`
- `.github/ISSUE_TEMPLATE/bug-report.yml`
- `.github/ISSUE_TEMPLATE/milestone.yml`
- `.github/PULL_REQUEST_TEMPLATE.md`
- `.github/CONTRIBUTING.md`
- `.github/SECURITY.md`
- `docs/architecture/2-vault-crypto-and-hierarchy.md`
- `docs/milestones/M0-issues.md`
- `docs/process/workflow.md`

## 回滚与验收（Rollback & Verification）
- **验收命令**：`bash scripts/verify-gate.sh` 与 `node --test scripts/tests/*.test.mjs` 全部通过；且本 ADR 对应的 PR 实测未放行阻断、评论 `APPROVE-HEAD: <HEAD_SHA>` + 添加 `approved:protected` 后 CI 全绿合入。
- **回滚方案**：`git revert` 本 ADR 对应的 Squash 提交即可恢复原工作流、模板与文档基线。
