# Claude Code 工作指引 — PolarArk（极地方舟）

在执行本仓库中的任何分析、编码、重构或审查任务前，**必须先完整阅读并严格遵守**：

1. [AGENTS.md](AGENTS.md) — 工程规范（核心原则、纯 Rust + TypeScript 架构与安全红线、文件白名单与 `.scratch/` 目录规范）
2. [docs/process/workflow.md](docs/process/workflow.md) — 单账户 AI 主力开发流程、跨模型独立只读审查与里程碑验收标准
3. 当前任务对应的 GitHub Issue 与 [docs/milestones/M0-issues.md](docs/milestones/M0-issues.md)

**特别硬性约束**：
- **严禁 Claude 作为贡献者提交代码**：Author、Committer 及 Commit Message（包括 `Co-Authored-By`）中禁止出现 `Claude` 或 `Anthropic`；提交前必须通过 `.githooks/commit-msg` 与 CI 检查。
- **严禁绕过本地钩子**：交付前必须运行 `bash scripts/verify-gate.sh` 并附上真实退出码与关键测试输出。
