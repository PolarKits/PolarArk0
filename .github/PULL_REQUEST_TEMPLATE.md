## 关联 Issue
- 关联 Issue：Closes #

## 变更范围（Scope Check）
- [ ] 仅修改了关联 Issue 授权目录下的文件
- [ ] 未未经授权修改受保护文件（`AGENTS.md` / `docs/` / `scripts/` / `.githooks/` / `.github/` / `.cargo/` 等；如确需修改，须已提交 ADR 并由 `@janssenkm` 为本 PR 添加 `approved:protected` 标签及 `APPROVE-HEAD: <40-char-sha>` 确认）

## 工程红线与隐私核验
- [ ] 无 `todo!()`、`unimplemented!()`、空壳返回或跳过/放宽断言的测试
- [ ] 未引入禁用或未登记 C/FFI 依赖（`openssl-sys` / `aws-lc-*` / `libdbus-sys` / `taos-sys` / `odpi` / `freerdp` / `libvnc` / `gmssl`；清单见 `docs/architecture/5-external-dependencies.md`）
- [ ] 提交作者与 Commit Message 不含禁用署名，且已配置使用隐私邮箱
- [ ] 未使用 `--no-verify` 绕过本地 Git 钩子

## 验证输出（Verification Evidence）
```text
$ bash scripts/verify-gate.sh
（请粘贴实际命令退出码与关键测试通过摘要）
```

## 独立只读审查记录
- 审查模型与会话：
- 当前 PR HEAD SHA：
- 结论与未解决问题：
- 验证证据或审查链接：

常规变更需要一路独立审查。高风险路径需要两个不同模型对同一 HEAD 给出通过结论，由编排器发布治理标记。

## 方向决策与受保护文件
- 方向决策及关联 ADR：
- 保护路径与所需人工放行：

涉及方向决策的变更保持 Draft。受保护文件由维护者本人对最终 HEAD 完成放行。
