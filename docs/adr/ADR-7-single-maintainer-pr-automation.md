# ADR-7：单维护者 PR 自治与独立审查

- **状态**：`Accepted`（经维护者放行并合入后生效）
- **关联 Issue**：`#31`
- **日期**：2026-12-04

## 背景

- 仓库已要求通过 PR 合入，采用 Squash Merge 和必需检查，原生批准数为零。同一维护者账户可创建和合并 PR。
- Step-5 工作流提供咨询意见。现有记录多数没有审查正文，实际放行要求来自独立审查与 `governance-guard`。
- 现有治理标记绑定 HEAD，但独立审查采用固定模型名称，且常规和高风险 PR 的最终合并依赖维护者执行。

## 决策

1. 保留现有分支规则与确定性 CI。编排器按 Issue 隔离工作树，收集独立审查意见，在必需检查通过后以 `gh pr merge --squash --match-head-commit` 合并当前审查提交。
2. 常规 PR 由一路独立只读审查。高风险路径由两个不同模型分别对最终 HEAD 完成审查，编排器在现有维护者账号下发布 `AI-CROSS-REVIEW-PASS`，清楚标示自动化来源。治理检查校验当前 SHA、发布账号、字段和不同模型名称，实际独立审查由编排器核对。兼容此前格式正确、绑定当前 HEAD 的标记和维护者人工放行。
3. 维护者决定未获现有授权的新增依赖、技术栈变更、治理或重大产品方向。相关 PR 可在 Draft 中继续验证，其他 Issue 照常推进。已有架构和工作范围内的高风险实现可以自治推进。
4. 受保护路径仍要求有效 ADR、`approved:protected` 和匹配 HEAD 的维护者亲自授权。代理与真人以同一 GitHub 账号操作时，账号名无法区分两者。编排器的自治权限仅覆盖本 ADR 列明的变更。未来若要由平台强制区分发布者，需接入独立的应用身份。
5. 撤下 Step-5 工作流及专用脚本与测试。保留 ADR-3 和 ADR-4 的历史决策。仓库 Secret 在此 PR 合入后清理。
6. 本 ADR 修订 ADR-6 中的固定模型、标记发布人和日常合并执行人。合并本 ADR 的 PR 本身按现行人工放行规则执行。

## 备选方案

1. 复用现有治理检查，由 AI 工具提供独立审查和编排。该方案保留单账户工作流程和复核证据。
2. 由独立 GitHub App 管理审查发布与权限。该方案可以强制区分账号，需额外部署和维护应用。

## 影响文件

- `AGENTS.md`、`docs/process/workflow.md`、`docs/adr/README.md`、本 ADR 与 `.github/PULL_REQUEST_TEMPLATE.md`。
- `scripts/check-pr-approval.py` 与 `scripts/tests/pr-approval.test.mjs`。
- 删除 `.github/workflows/ai-review.yml`、`scripts/ai-pr-review.py` 与 `scripts/tests/ai-pr-review.test.mjs`。

## 验收与回滚

1. 运行 `node --test scripts/tests/*.test.mjs`、`bash scripts/verify-gate.sh` 和 `git diff --check`。
2. 核对当前 HEAD 上的两个不同模型能通过，高风险旧 SHA 或重复模型阻断，受保护文件仍须显式授权。
3. 合并后在 #14 记录常规及高风险 PR 的真实结果，覆盖新增提交后重审和方向变更在 Draft 中等待两条路径。
4. 回滚时通过受保护 PR 撤销本 ADR 的代码与规范变更。确需恢复旧工作流时再启用工作流并配置凭据。
