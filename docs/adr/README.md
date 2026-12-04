# 架构决策记录（ADR）

- 命名：`ADR-<序号>-<short-topic>.md`，序号为独立连续递增的自然数（无前导零，如 `ADR-1-pure-rust-monorepo.md`），不等同于 GitHub Issue 编号。
- 每份 ADR 正文须关联对应的 GitHub `type:adr` Issue（`#<n>`），并列明背景、备选方案、影响文件与回滚方案。
- 修改 `docs/adr/` 与其他受保护文件的 PR，须经 `@janssenkm` 确认并添加 `approved:protected` 标签，同时发布匹配当前 HEAD 的 `APPROVE-HEAD`；AI 交叉审查不能替代人工批准。
- [ADR-6：AI 交叉审查放行高风险 PR 并调整受信任门禁触发方式](ADR-6-ai-cross-review-approval.md)（`#24`）：规定常规与高风险 PR 的 AI 审批边界、SHA 绑定批准标记及门禁启用前置条件，并修订 ADR-4 的工作流触发方式。
- [ADR-7：单维护者 PR 自治与独立审查](ADR-7-single-maintainer-pr-automation.md)（`#31`）：修订 ADR-6 的独立审查、发布与合并流程，停用 ADR-3 引入的咨询性审查。
- 模板见 [TEMPLATE.md](TEMPLATE.md)。
