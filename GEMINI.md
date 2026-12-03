# Gemini Agent 工作指引 — PolarArk（极地方舟）

在执行本仓库中的任何分析、编码、重构或审查任务前，**必须先完整阅读并严格遵守**：

1. [AGENTS.md](AGENTS.md) — 工程规范（核心原则、纯 Rust + TypeScript 架构与安全红线、文件白名单与 `.scratch/` 目录规范）
2. [docs/process/workflow.md](docs/process/workflow.md) — 单账户 AI 主力开发流程、跨模型独立只读审查与里程碑验收标准
3. 当前任务对应的 GitHub Issue 与 [docs/milestones/M0-issues.md](docs/milestones/M0-issues.md)

提交或汇报完成前，必须真实运行 `bash scripts/verify-gate.sh` 并在汇报中附上命令退出码与关键测试输出；严禁在提交信息中添加 `Claude` 或 `Anthropic` 署名。
