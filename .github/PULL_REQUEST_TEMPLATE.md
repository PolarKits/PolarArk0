## 关联 Issue
- 关联 Issue：`Closes #`

## 变更范围（Scope Check）
- [ ] 仅修改了关联 Issue 授权目录下的文件
- [ ] 未未经授权修改受保护文件（`AGENTS.md` / `docs/` / `scripts/` / `.githooks/` / `.github/` 等；如确需修改，须已提交 ADR 并由 `@janssenkm` 为本 PR 添加 `approved:protected` 标签）

## 工程红线与隐私核验
- [ ] 无 `todo!()`、`unimplemented!()`、空壳返回或跳过/放宽断言的测试
- [ ] 未引入禁用或未登记 C/FFI 依赖（`openssl-sys` / `aws-lc-*` / `libdbus-sys` / `taos-sys` / `odpi` / `freerdp` / `libvnc` / `gmssl`；清单见 `docs/architecture/5-external-dependencies.md`）
- [ ] 提交作者与 Commit Message 不含 Claude/Anthropic 署名，且已配置使用隐私邮箱
- [ ] 未使用 `--no-verify` 绕过本地 Git 钩子

## 验证输出（Verification Evidence）
```text
$ bash scripts/verify-gate.sh
（请粘贴实际命令退出码与关键测试通过摘要）
```

## 跨模型独立只读审查记录
- **Reviewer 模型与上下文**：`codex-plus` / `mmx` / 独立只读会话
- **绑定 PR HEAD SHA**：`<40-char commit sha>`（任何新增提交后旧审查自动失效）
- **审查结论**：`PENDING` / `PASS`

## 高风险路径与 UI 视觉 Diff 放行确认（供 `@janssenkm`）
- 是否涉及高风险路径（`core-crypto`、Vault 存储格式、受保护治理/CI 文件、规则签名、M7 修复执行、新页面或 UI 视觉基线变更）：`否` / `是`
- 视觉 Diff / 关键放行绑定 HEAD SHA：`<40-char commit sha or N/A>`
- `@janssenkm` 确认状态：`N/A（低风险常规变更）` / `PENDING` / `APPROVED`（受保护路径须同步加挂 `approved:protected` 标签）
