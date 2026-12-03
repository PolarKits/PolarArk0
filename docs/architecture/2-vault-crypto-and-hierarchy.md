# 2. 资产加密体系、多层分组跳板继承与同步设计

## 一、零知识密钥体系与覆盖边界

### 1.0 零知识覆盖边界（诚实声明）
- **覆盖范围内**：本地加密保险库（`vault.db`、`vault.replay.db`、`vault.anchor`）与同步远端（WebDAV / S3 / 零知识中继）仅存储客户端侧 AEAD 加密后的密文、长度盲化分片与加密字段级 Oplog，服务端无法读取任何主密码、Root Key、凭据、笔记正文或主机配置。
- **覆盖范围外（明文处理边界）**：建立连接后的目标数据库服务器、目标 SSH/RDP/VNC 主机、用户本机交互会话终端输出、当前正展示于界面中的查询结果与缩略图、用户主动导出的备份/日志，以及经本地脱敏网关清洗后发往第三方 AI 接口的提示词上下文，均按各自安全边界处理；AI 网关与崩溃日志默认阻断凭据明文外泄。
- **关键恢复责任**：2SKD 依赖用户的「主密码 + 32 字节本地 Secret Key 恢复卡」与加密同步锚点；若两者同时永久遗失，客户端与同步服务均无法找回数据。

### 1.1 并行域分离 2SKD 与分层密钥信封

```text
Master Password (NFKC 规范化)            Account Secret Key (32B CSPRNG，编码恢复卡，永不上传)
        │                                               │
        ▼ salt_pw = HKDF-Expand(vault_salt, "pw-salt")  ▼ HKDF-SHA256(ikm=sk, salt=vault_salt, info="sk"||key_id)
  Argon2id (m≥19MiB, t≥2, p≥1；桌面默认 m=64MiB,t=3,p=4)  K_sk (栈上 Zeroizing<[u8;32]>，不入 Argon2 堆内存)
        │                                               │
        └───────────────────────┬───────────────────────┘
                                ▼ HKDF-SHA256(ikm = K_pw || K_sk, salt=vault_salt, info="polarark/muk/v1")
                        Master Unlock Key (MUK) ──(加密封装)──▶ Vault Root Key (VRK, 256-bit)
                                                                       │
                                  ┌────────────────────────────────────┴───────────────────────────────┐
                                  ▼                                                                    ▼
                         PersonalKeyset (VRK 封装 VK_personal)                     TeamKeyset (X25519 成员槽 + Ed25519 签名 + vk_epoch)
                                  │                                                                    │
                                  └───────────────────────┬────────────────────────────────────────────┘
                                                          ▼ 每条 Item / 每个新 revision 重新生成随机 256-bit DEK
                                                 Item / Blob Payload ──▶ AEAD (默认 XChaCha20-Poly1305)
```

### 1.2 2SKD 与 KDF 安全边界
- **`vault_salt`**：每个密钥槽使用独立 **32 字节 CSPRNG** 随机数；Secret Key 绝不送入 64 MiB Argon2id 工作内存（避免大内存无法 `mlock` 引发 Swap 侧信道暴露，同时保持密码校验与参数迁移独立）。
- **恢复卡编码**：Secret Key 采用 `版本前缀 + Crockford Base32 + 校验和` 格式展示与导出（防抄错），严禁自动生成明文 PDF 落盘。
- **Argon2id 上下界、设备预算与并发锁**：
  - **格式允许硬上下界**：下限 `memory_kib >= 19 * 1024`（19 MiB）、`iterations >= 2`、`parallelism >= 1`，且满足 Argon2 规范 `memory_kib >= 8 * parallelism`；上限（防恶意 `manifest.json` 触发 OOM DoS）`memory_kib <= 1024 * 1024`（1 GiB）、`iterations <= 32`、`parallelism <= 16`；
  - **设备档运行期可执行预算（与格式上限严格分离）**：即使某个密钥槽的参数处于上述格式允许硬上限内，解锁前仍须校验其 `memory_kib` 是否超出当前设备档安全可执行预算（如移动端/受限设备实时可用内存余量）；超限时在分配 Argon2 缓冲前即拒绝执行并提示切换绑定同一 `VRK` 的低配 MUK 密钥槽，严禁硬分配触发 Jetsam/OOM；
  - 解锁派生强制全局单并发锁（并发度 = 1），避免移动端/低配设备多路并发派生叠加触发 OOM/Jetsam；
  - `kdf_params`、`salt` 与 `manifest_version` 强制写入 `VRK` 密文信封的 AAD 中，客户端同时拒绝低于本地安全下限的参数配置；跨高/低配设备解锁同一 Vault 时，通过为低配设备额外派生绑定同一 `VRK` 的**多 MUK 密钥槽**实现。

### 1.3 Nonce、DEK、AAD 与防回滚规范
1. **AEAD 与 Nonce 规则**：
   - 默认套件 `XChaCha20-Poly1305` 使用 192-bit CSPRNG Nonce；
   - 可选硬件加速套件 `Aes256Gcm`（96-bit Nonce）**严禁对长期密钥（`VRK` / `VK` / `DEK`）直接使用随机 96-bit Nonce**，必须采用 **HKDF 扩展 Nonce AES-256-GCM**（PolarArk 自定义构造：信封携带 192-bit 随机 Nonce，`subkey = HKDF-SHA256(ikm = key, salt = 192-bit_nonce, info = "polarark/xaes256gcm/v1")`，再以固定全零 96-bit Nonce 调用 `Aes256Gcm`）。该构造**不是** C2SP `XAES-256-GCM`（两者不互通），文档与代码不得将其简称为 `XAES-256-GCM`，`polarark/xaes256gcm/v1` 仅为内部域分离标签且不可随意修改。
   - 每次更新 Item（生成 `revision + 1`）强制重新生成全新 256-bit 随机 `DEK`；大文件分片采用 `STREAM` 构造（显式将 `blob_id`、`chunk_index`、`is_final` 写入 AAD）防止块重排、改号与伪造结尾标记；末尾分片丢弃由 blob 层按 manifest 的 `chunk_count` 校验。
2. **AAD 规范编码**：
   - 采用**固定域标签 + 每字段 `u32` 大端长度前缀**的确定性编码（消除无前缀 `||` 拼接碰撞），强制包含：`vault_id`、`item_id`、`item_type`、`schema_version`、`revision`、`cipher_suite`、`vk_version`（分片加密追加 `blob_id`、`chunk_index`、`is_final`）。
3. **不可信存储下的回滚防护与重启恢复**：
   - 本地回滚防护由三层构成：① 独立加密持久化的高水位库 `vault.replay.db`（由 VaultKey 派生密钥 AEAD 认证 + hash-chain）；② 设备/管理员 Ed25519 签名的 Hash-chain（M4 同步接入）；③ 独立于主库存放的库外锚点 `vault.anchor`；
   - 严格写入顺序：`vault.db` → `vault.replay.db` → `vault.anchor`，崩溃窗口重启后必须完成对账修复；
   - 新设备加入同步仅以加入时刻作为信任引导点，加入之前的云端回放不可检测（UI 须如实提示该边界）；整机快照一并回退且覆盖锚点所在存储亦不在本机制保护范围内；
   - M0 存储格式冻结前须实测验证：**写入落盘 → 关闭 → 重启解锁、错误口令/错误 Secret Key 拒绝、断电/崩溃写入中断恢复、替换旧 `vault.db` 准确触发 `ReplayAnchorRegression` 拒绝打开**。

### 1.4 密钥层级、生物识别与团队撤销
- **生物识别快速解锁**：系统硬件密钥库（macOS Keychain/TouchID、Windows DPAPI/Hello、Android Keystore、iOS Secure Enclave、HarmonyOS **HUKS**）仅托管由 `MUK` 派生的会话封装密钥（绑定 `auth_epoch` 版本号）；改密或轮换 Secret Key 递增 `auth_epoch` 令旧凭据失效。
- **团队 `VK_team_x` 分发与撤销**：通过成员 `X25519` 公钥信封槽分发并附管理员 `Ed25519` 签名与单调版本号 `vk_epoch`；移除成员时必须为所有仍保留且可由旧密钥解开的 `revision` 重加密生成新 `DEK` 封装（撤销不追溯已外流明文，未全部重加密完成前显示“撤销未完成”）。

### 1.5 内存保护与安全剪贴板（分平台）
1. **内存擦除与防交换**：
   - 所有敏感字节封装为 `Zeroizing` / `Pin<Box<Zeroizing<...>>>`，严禁敏感凭据经 `serde_json::Value` 或普通 `String` 中转造成堆拷贝残留；
   - `mlock` / `VirtualLock` 仅锁定 `< 16 KiB` 根密钥小页（`MUK` / `VRK` / `VK`），绝不锁定 64 MiB Argon2 缓冲；受系统限制失败时优雅降级并在 UI 提示安全状态；
   - 桌面 Linux 启动后设置 `RLIMIT_CORE = 0` 并补充 `prctl(PR_SET_DUMPABLE, 0)`；
   - `unsafe` 只允许出现在 `crates/core-crypto::mem_guard` 与 `apps/tauri/src/platform/`，模块级优先使用 `#[expect(unsafe_code, reason = "...")]` 且每个独立 `unsafe {}` 块逐处附 `// SAFETY:` 注释。
2. **分平台安全剪贴板**：Windows 禁用云同步与历史并 30s 清空；macOS 附加 Concealed/Transient 标记；iOS 使用 `localOnly + expirationDate`；Android 13+ 使用 `EXTRA_IS_SENSITIVE`；Linux Wayland 采用短生命周期 selection 并提示第三方剪贴板管理风险。

---

## 二、多层资产分组与「跳板机 / 凭据 / 监控 / 安全标」继承模型

支持覆盖 **SSH / RDP / VNC / 串口（仅 `desktop-direct`）/ 关系型数据库（SQLite / MySQL / MariaDB / PostgreSQL / Oracle / SQL Server / 达梦 DM8 / 人大金仓 KingbaseES / 瀚高 HighGo DB）/ 时序数据库（TDengine）/ 键值数据库（Redis）/ 文档数据库（MongoDB）/ 搜索引擎（Elasticsearch）/ 空间与瓦片文件（`.udbx` / `.gpkg` / `.mbtiles` / `.pmtiles`）/ 多 ER 关系图元数据（`ErDiagram`）/ Markdown 笔记 / AI Provider** 的无限层级分组继承机制：

1. **全图有向无环图（DAG）防成环**：写入与移动节点时强制全图环路检测（`Override` 与 `Disabled` 节点不得跳过祖先链检查）。
2. **三态继承字段 `InheritPolicy<T>`**：`Inherit` / `Override(T)` / `Disabled`。
3. **四大继承策略**：
   - 多级跳板机链 `jump_chain`（`Jump1 -> Jump2 -> Target`）；
   - 凭据引用 `credential_ref`（凭据与连接配置解耦，引用存活资产时拒绝物理删除凭据）；
   - 网络代理 `proxy` 与无探针只读监控采样配置 `monitor_policy`；
   - 生产安全警戒标 `safety_tier`（`Production` 自动激活红色警戒框 + 无 `WHERE` 拦截 + 高危命令/删键二次确认）。
4. UI 清晰展示策略生效来源分组。

---

## 三、资产包存储结构与零知识增量同步

```text
vault_root/
├── manifest.json                                   # 格式版本、KDF 参数/Salt、Vault 摘要（Ed25519 签名）
├── keysets/
│   └── <hmac_vault_id>.keyset.enc                  # 盲化路径加密密钥集与轮换版本号
├── items/
│   └── <HMAC(K_path, vault_id||item_id)>/<random_obj_id>.enc  # 盲化资产路径与随机对象 ID
├── blobs/
│   └── <ab>/<HMAC(K_blob, plaintext) | random_blob_id>.blob.enc # 盲化内容寻址/随机填充块（禁止裸 sha256）
├── oplog/
│   └── <HMAC(K_path, device_id)>/<random_op_id>.op.enc         # 盲化设备键与随机文件名
└── local_cache/                                    # 【绝不同步】仅存图标/非敏感缓存；FTS5 默认走内存库，严禁默认明文落盘
```

- **FTS5 全文索引保密性边界**：“可重建且不同步”不等价于允许明文落盘。`FTS5` 全文索引默认仅在解锁会话的内存 SQLite（`:memory:`，关闭/锁库即销毁）中从密文库 `vault.db` 按有界批次流式重建，**严禁将未加密的 FTS5 索引表、SQLite WAL 或临时文件默认写入磁盘**；未来若需持久化索引缓存，必须对索引库整页或字段级加密落盘后方可启用。
- 支持 WebDAV / S3 / 自托管零知识中继；采用带 HLC + `parent_rev` 的字段级 Op-CRDT 合并，并发冲突保留双值；分组与凭据采用 Tombstone 软删除，冲突成环按确定性 HLC `break_cycle` 破环并移入系统 `Recovered` / `Unassigned` 恢复区。

---

## 四、笔记（Runbook）与多文件 AI Provider 网关

1. **Markdown 笔记**：采用标准 CommonMark + GFM + YAML Frontmatter，支持 `[[asset:<id>]]` 双向联动与可执行代码块（Runbook），正文加密分片同步。
2. **AI Provider 配置与本地脱敏网关**：多 `providers/*.toml`（OpenAI Responses / Chat、Anthropic Messages），仅写 `api_key_ref = "vault://..."`；外发前强制经本地自动脱敏网关清洗（明文/Base64/URL/Hex 指纹 + 高熵密钥/PEM/JWT/连接串检测），`{{SECRET_N}}` 反向映射严格按会话内存隔离、用完即清；AI 生成的任何变更指令仅入草稿确认。
