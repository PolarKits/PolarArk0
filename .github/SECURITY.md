# 安全政策与漏洞披露（Security Policy）

## 一、漏洞报告渠道

请**勿**在公开 GitHub Issue 或 Pull Request 中直接披露未修复的安全漏洞或可利用细节。

请通过本仓库的 **GitHub Private Vulnerability Reporting（私密漏洞报告）** 入口提交报告（仓库页面 `Security` → `Advisories` → `Report a vulnerability`）。

报告时请尽量提供：
- 影响版本 / Commit SHA、受影响的构建 Profile（`desktop-direct` / `desktop-store` / `mobile-store`）与目标平台；
- 最小可复现步骤或 PoC（切勿包含真实生产凭据、私钥或个人隐私数据）；
- 潜在影响评估（密钥暴露、沙箱逃逸、跨权限调用、数据篡改或 DoS）。

## 二、零知识边界与安全基线

关于 PolarArk 零知识加密覆盖范围（Vault 本地与远端密文边界 vs 远端目标主机/终端明文会话边界）、WASI 0.2 沙箱隔离与 M7 只读/确认式加固隔离说明，请参考：
- [docs/architecture/1-system-overview.md](../docs/architecture/1-system-overview.md)
- [docs/architecture/2-vault-crypto-and-hierarchy.md](../docs/architecture/2-vault-crypto-and-hierarchy.md)
- [docs/architecture/3-plugin-abi-and-tunnels.md](../docs/architecture/3-plugin-abi-and-tunnels.md)
