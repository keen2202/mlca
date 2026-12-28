# 02 - WebAuthn 全链路鉴权、按工作区授权与隐私安全规范

远程操作宿主机上的交互式 AI 编程工具在安全影响上**接近拥有该运行账号的本地终端权限**。本文档落实从宿主到 WSL 内部的双层非特权要求，定义从**首次配对 / WebAuthn 登录、浏览器票据交接、已打开 WebSocket 到期失效到并发设备撤销**的完整鉴权闭环，明确**按工作区授权、按设备即时撤销**的权限模型，并界定同账号风险与隐私承诺的真实边界。

---

## 1. 宿主与 WSL 双层非特权基线及真实权限边界

### 1.1 守护进程与 WSL 目标账号双重非特权校验

仅检查 Windows 宿主机守护进程未提权是不充分的——若 WSL2 发行版的默认用户被设为 `root`，不加约束的 `wsl.exe` 调用仍会在 Linux 侧以 `uid=0` 运行工具。因此非特权要求必须穿透落实到最终执行工具的操作系统用户：

1. **宿主机守护进程自检**：
   - **Linux / macOS**：启动时调用 `geteuid()`，若 `euid == 0`（`root`），立即报错退出（Exit Code `77`）。
   - **Windows**：启动时检查当前进程令牌 `TokenElevation` 与管理员组 SID（`S-1-5-32-544`），若处于管理员提权状态则立即拒绝启动。
2. **WSL 内部用户显式绑定与 `UID != 0` 预检**（依据微软 [WSL 基础命令规范](https://learn.microsoft.com/en-us/windows/wsl/basic-commands)）：
   - `config.toml` 中所有 `kind = "wsl2"` 的工作区必须显式配置非空普通用户名 `wsl_user`（配置解析期直接拒绝 `"root"` 或 `"0"`）。
   - 每次在 WSL 工作区启动预登记工具前，守护进程必须先以非交互方式执行 `wsl.exe --distribution <distro> --user <wsl_user> --exec /usr/bin/id -u` 与 `id -un`：
     - 若发行版不存在、指定的 `<wsl_user>` 在 WSL 内不存在、命令返回非零退出码、实测返回 `UID == 0` 或用户名与 `<wsl_user>` 不符，**一律拒绝启动会话**。
   - 正式启动工具时固定传入 `--distribution <distro> --user <wsl_user> --cd <cwd> --exec <program>`，绝不依赖发行版默认用户。
   - **强制验收用例**：将测试机 WSL2 发行版默认用户设为 `root`（如 `<distro> config --default-user root`），验证未指定合法普通用户或目标用户为 `root` 时守护进程 100% 拒绝启动，指定合法普通用户时实际工具进程 `uid != 0`。

### 1.2 诚实界定 `write` 权限与同账号配置改写边界

> [!WARNING]
> **`write` 权限只应授予你完全信任的设备（切勿将预登记目录或 RPC 限制误认为进程沙箱）**：
> 1. 宿主机 `config.toml` 预先登记 `workspaces` 和 `tools` 的作用是**收敛远程启动入口**，防止远程接口直接传入任意命令行。
> 2. 一旦某台设备获授 `write` 权限并在托管 PTY 中输入指令（或驱动 AI CLI 执行读写与命令工具），该 CLI 进程拥有与对应宿主/WSL 普通用户相同的操作系统文件访问权限，可以访问工作区目录之外的同账号文件。
> 3. **同账号配置边界提示**：虽然 MLCA 的远程 HTTP / JSON-RPC 接口不提供修改 `config.toml` 或新增配对设备的方法，但**如果 `mlca-daemon` 与受控 CLI 运行在同一个普通系统账号下（或 WSL 内进程可通过 `/mnt/c/Users/<user>/...` 访问 Windows 同用户配置目录），受控 CLI 进程在文件系统权限上同样可能读写该账号可写的 MLCA 配置文件**。若高敏场景需要阻断同账号进程修改守护进程配置，应将 `config.toml` 设为另一本机管理账号所有并对 `mlca-daemon` 运行账号仅授予只读权限（Windows 下也可在 `/etc/wsl.conf` 按需限制 automount 或使用独立服务运行普通账号）。

---

## 2. Tailnet 私网传输路径与可信 HTTPS 硬性门禁

### 2.1 私网绑定、加密 DERP 说明与 `tailscaled WhoIs` 源校验
1. **仅绑定 Tailscale 私网接口**：`mlca-daemon` 仅枚举并绑定宿主机上的 Tailscale 虚拟接口地址（`100.64.0.0/10` 与 `fd7a:115c:a1e0::/48`），不监听 `0.0.0.0` 或物理局域网网卡。
2. **中继路径准确说明**：MLCA 不运营任何自有中继服务；当控制端与宿主机之间无法建立点对点 WireGuard 直连时，Tailnet 流量会经由 Tailscale 的 **[DERP 中继服务器](https://tailscale.com/docs/reference/connection-types)**（或用户自建 DERP）以端到端 WireGuard 密文形式转发（DERP 节点无法解密 TLS 与 WireGuard 双重加密载荷）。
3. **Layer 0 `WhoIs` 前置拦截**：所有连入的 TCP/TLS 请求在进入任何 HTTP 路由（**包括登录页与首次配对入口**）之前，均先通过本机 `tailscaled` LocalAPI（Unix Socket 或 Windows Named Pipe）执行 `WhoIs(remote_ip:port)` 核验，获取对端 `Node.StableID` 与 `UserProfile.ID`。非允许 Tailscale 账号的节点在 Layer 0 直接返回 `403 Forbidden`。

### 2.2 可信 HTTPS 硬性门禁（无公信证书绝不开放网页端）
1. **强制浏览器可信证书**：网页端必须配置受客户端系统原生信任的 TLS 证书（如开启 Tailnet MagicDNS HTTPS 后通过 `tailscale cert <fqdn>` 获取的 Let's Encrypt 证书，或已在所有控制端装入系统受信任根库的私有 CA 证书），且证书 SAN 必须精确匹配 `config.toml` 中的 `tailnet_fqdn`。
2. **拒绝自签名回退**：证书缺失、过期或域名不匹配时，`mlca-daemon` 直接拒绝启动网页与 WebSocket 监听，不生成自签名证书，绝不引导用户在浏览器中点击跳过安全警告。
3. **热更新不断连**：通过 `rustls::server::ResolvesServerCert` 支持磁盘证书续期后原子热重载。由于 WebAuthn 绑定的是稳定的 `rp.id`（`tailnet_fqdn`）而非短期叶子证书哈希，证书正常续期不会破坏已配对设备的 WebAuthn 登录能力。

---

## 3. 从首次配对、WebAuthn 登录到 WebSocket 失效的完整鉴权流程

**网页端（Web / PWA）与阶段三独立原生客户端（Native App）分开设计鉴权**。以下完整定义首版网页端从“未配对浏览器打开页面”一直到“进入 WebSocket 业务通道及到期/撤销踢出”的端到端状态机。

### 3.1 入口路由严格分层：引导认证面 vs 已授权业务面

所有入口均处于 **Layer 0（Tailnet 私网 + 可信 TLS + `WhoIs` 账号匹配）** 保护之下，在此基础上严格拆分为两个访问面，既允许新设备打开页面完成首次配对，又确保未授权请求零可能触碰业务通道：

| 访问面分层 | 路由端点 | 准入条件与安全约束 |
| :--- | :--- | :--- |
| **A. 引导与认证入口**<br>*(Bootstrap & Auth Surface)* | • `GET /` 及静态前端壳资源<br>• `GET /v1/auth/status`<br>• `POST /v1/auth/pair/begin`<br>• `POST /v1/auth/pair/finish`<br>• `POST /v1/auth/login/begin`<br>• `POST /v1/auth/login/finish`<br>• `POST /v1/auth/reassert`<br>• `POST /v1/auth/logout` | • 无需已有登录票据即可访问静态登录/配对引导壳（静态壳**不含任何工作区名、路径或会话信息**，所有动态响应带 `Cache-Control: no-store`）；<br>• 所有 `POST` 请求强制校验 `Origin == https://<tailnet_fqdn>:<port>` 与自定义头 `X-MLCA-CSRF: 1`；<br>• `/v1/auth/pair/*` 额外要求宿主机本地 `mlca pair` 当前处于 60 秒激活窗口且提交正确一次性口令（输错 3 次立即作废该口令）。 |
| **B. 已授权业务入口**<br>*(Authorized Business Surface)* | • `POST /v1/auth/ws-ticket`<br>• `GET /v1/ws`（WebSocket 升级） | • **强制要求有效、未到期且未被撤销的设备认证凭证**；<br>• 任何未配对设备、已注销/已到期旧票据、被重放的单次升级码或 Tailscale `StableNodeID` 不匹配的请求一律返回 `401/403`，**绝不完成 `101 Switching Protocols`**。 |

### 3.2 票据签发、WebSocket 交票与连接期失效全流程

由于浏览器原生 `new WebSocket(url)` API 不支持自定义 HTTP `Authorization` 请求头，且仅靠自动携带 Cookie 存在跨站劫持隐患，同时已建立的长连接不能脱离票据有效期无限存活，MLCA 采用 **“`__Host-` 严格会话 Cookie + 15 秒单次即焚 `ws_ticket` + 连接期硬到期计时器”** 闭环机制：

```mermaid
sequenceDiagram
    participant Admin as "宿主机本地 CLI"
    participant Daemon as "mlca-daemon (SessionStore & ActiveConnRegistry)"
    participant TSD as "本机 tailscaled (WhoIs)"
    participant Browser as "手机/桌面浏览器 (Safari / Chrome)"

    Note over Admin,Daemon: === 阶段 A：首次配对 (或已配对设备走 /v1/auth/login/*) ===
    Admin->>Daemon: 1. mlca pair --label "iPhone" --workspaces mlca-main --perms view,write
    Daemon-->>Admin: 输出 60s 有效、单次使用的高熵 pairing_code 与配对 URL 二维码
    Browser->>Daemon: 2. POST /v1/auth/pair/begin { pairing_code } (校验 Origin + X-MLCA-CSRF + WhoIs)
    Daemon-->>Browser: 返回 WebAuthn CreationOptions (rp.id = tailnet_fqdn, ES256 / EdDSA, challenge)
    Browser->>Browser: 3. navigator.credentials.create() 完成平台认证器签名
    Browser->>Daemon: 4. POST /v1/auth/pair/finish { attestation }
    Daemon->>TSD: 核定当前连接 StableNodeID
    Daemon->>Daemon: 作废 pairing_code；落盘信任设备 { device_id, cred_id, pubkey, bound_node_id, workspaces, perms }
    Daemon->>Daemon: 创建内存主会话 AuthSession { sid_hash, device_id, bound_node_id, idle_exp, abs_exp }
    Daemon-->>Browser: 5. Set-Cookie: __Host-mlca_sid=<token>; Path=/; Secure; HttpOnly; SameSite=Strict

    Note over Daemon,Browser: === 阶段 B：浏览器向 WebSocket 业务通道显式交票 ===
    Browser->>Daemon: 6. POST /v1/auth/ws-ticket (自动带 __Host-mlca_sid + X-MLCA-CSRF: 1 + Origin)
    Daemon->>Daemon: 校验主会话未到期、设备未撤销、WhoIs.StableNodeID == bound_node_id
    Daemon-->>Browser: 7. 签发内存单次升级码 { ws_ticket, ttl_secs: 15 }
    Browser->>Daemon: 8. GET /v1/ws Upgrade (Sec-WebSocket-Protocol: mlca.v1, ticket.<ws_ticket>)
    Daemon->>Daemon: 锁内原子校验：Origin + WhoIs + 主会话存活 + 原子弹出销毁 ws_ticket (防重放) + 二次确认设备未撤销
    Daemon-->>Browser: 9. 101 Switching Protocols (注册入 ActiveConnectionRegistry 并挂载连接期到期定时器)

    Note over Daemon,Browser: === 阶段 C：已打开连接的到期续期或强制失效 ===
    alt 到期前用户仍在活跃操作
        Daemon-->>Browser: 0x10 RPC 通知: auth.expiring_soon { expiresInSecs: 300 }
        Browser->>Daemon: POST /v1/auth/reassert (调用 navigator.credentials.get() 重新断言)
        Daemon->>Daemon: 校验通过后顺延 AuthSession 与关联活跃 WebSocket 的截止时间
    else 到达 idle_exp / abs_exp 未完成续期 (或执行 POST /v1/auth/logout)
        Daemon->>Daemon: 立即销毁 AuthSession、释放该连接持有的单写者锁并清空待写队列
        Daemon-->>Browser: 主动发送 WebSocket Close(4403, "session_expired") 并关闭底层连接
    end
```

### 3.3 票据生命周期、并发撤销与重配对细则

1. **双阈值会话有效期**：
   - 每个内存 `AuthSession` 同时具有**空闲滑动超时 `idle_ttl`**（默认 `2 小时`，超时无交互即失效）和**绝对硬上限 `abs_ttl`**（默认 `12 小时`，均可在 `config.toml` 收紧）；守护进程重启后内存 `SessionStore` 清空，所有设备须重新通过 WebAuthn `navigator.credentials.get()` 登录。
   - **已打开的 WebSocket 严禁豁免到期检查**：每条活跃 WebSocket 不仅挂载指向 `min(idle_exp, abs_exp)` 的异步截止定时器（到点主动推送 `Close(4403, "session_expired")` 断连），而且服务端在每次处理该连接发来的任何 `0x02 PTY_STDIN` 或 `0x10 CONTROL_RPC` 帧之前，均同步检查关联 `AuthSession` 是否仍存活未过期。
2. **并发握手与撤销的原子互斥**：
   - 当宿主机执行 `mlca devices revoke <device_id>` 时，服务端在持有设备注册表写锁的同一临界区内：① 删除该设备的信任记录；② 批量销毁其名下所有 `AuthSession` 及尚未消费的 `ws_ticket`；③ 立即向所有已注册的活跃 WebSocket 发送 `Close(4401, "device_revoked")` 并强制掐断 Socket。
   - 任何在撤销同一时刻正处于 `/v1/auth/login/finish`、`/v1/auth/ws-ticket` 或 `GET /v1/ws` 升级半途中的并发请求，在获取读锁尝试写入 `SessionStore` 或 `ActiveConnectionRegistry` 时均会看到设备已被移除，从而 **100% 失败拦截，零漏网连接进入业务通道**。
3. **重配对规范（Re-Pairing）**：
   - 若设备清理了浏览器 Passkey、更换了新浏览器或曾被误撤销，不支持恢复旧会话或解冻旧记录；必须在宿主机本地重新运行 `mlca pair`（可通过 `--replace <old_device_id>` 在新配对完成瞬间原子清除旧设备条目）完成一次全新的 WebAuthn 注册。
4. **首版真实浏览器正负面验收门槛**：
   - 必须在真实的 **iOS Safari**、**Android Chrome** 与 **桌面主流浏览器** 上同时跑通正向配对登录与三类负面测试：**① 重放已用过的 `ws_ticket` 或携带已注销/过期的旧 Cookie 均无法升级 WebSocket；② 已打开的活跃 WebSocket 在票据到期瞬间被服务端准时主动断开；③ 并发发起握手期间执行设备撤销，所有已打开与半途连接全部被阻断**。

### 3.4 阶段三独立原生客户端 App 鉴权（独立设计、独立验收）
阶段三独立原生客户端（`modules-staged/native-app/`）默认关闭（`extensions.native_app_client = false` 时 0 路由挂载、0 状态分配，`/v1/native/*` 一律返回 `404`；本机 `mlca pair --native` 亦明确拒绝）。启用后与浏览器 WebAuthn/Cookie 面实施四重物理隔离：
1. **浏览器头防火墙**：所有 `/v1/native/*` 路由均处于 Layer 0 `tailscaled WhoIs` + 可信 TLS 保护之下，强制要求 `X-MLCA-Native-Client: mlca-native/1`，并**无条件拒绝携带 `Origin` 或 `Cookie` 请求头的任何请求（`403 Forbidden`）**，且永不下发 `Set-Cookie`。
2. **凭据与会话类型物理分离**：`devices.json` 与内存注册表将设备明确区分为 `DeviceAuthKind::WebAuthn` 与 `DeviceAuthKind::NativeKey`，将活跃会话与 15 秒单次升级票据明确区分为 `SessionKind::WebCookie` 与 `SessionKind::NativeBearer`；`mlca pair` 与 `mlca pair --native` 配对码、Cookie 与 `Authorization: Bearer mlca_nat_*` 令牌、`ws_ticket` 均 100% 不可跨面混用。
3. **每宿主独立密钥对与域分离 PoP 抄本**：客户端为每个配对的 Tailnet 宿主在平台安全密钥库（Windows DPAPI、macOS Keychain `security -i` stdin 管道、Linux Secret Service 或 `ring` AES-256-GCM + PBKDF2-HMAC-SHA256 60 万轮加密保险库，及面向未来 iOS Secure Enclave / Android StrongBox 的 `ExternalHardwareSigner` / C-ABI 边界）内生成独立 `ES256`（P-256 默认）或 `EdDSA`（Ed25519）密钥对，分别对绑定 `(ceremony, tailnet_fqdn:port, stable_node_id, challenge_id, challenge, sign_count)` 的 `pair` / `login` / `renew` 抄本签名，强制单调递增 `sign_count` 防回滚与单次销毁防重放。
4. **一致的业务权限与即时撤销/硬到期语义**：原生客户端升级 `GET /v1/native/ws`（携带 `Authorization: Bearer` + `X-MLCA-Native-Ws-Ticket` + `Sec-WebSocket-Protocol: mlca.v1`）后进入统一的 `ActiveConnectionRegistry` 与工作区 `view`/`write`/`manage` 裁决，支持 `auth.expiring_soon` 密钥库无感续期（`/v1/native/auth/renew/*`）、硬到期主动踢断（`Close(4403)`）、按设备即时撤销（`Close(4401)` 且零并发漏网连接）以及客户端零终端正文落盘。

---

## 4. 按工作区授权与按设备即时撤销（Workspace Authz & Device Revocation）

首版在授权模型上保持清晰克制：**承诺并严格兑现「按工作区与角色授权、按设备即时撤销」**（首版不设同一工作区内针对单个会话 ID 的独立撤销 ACL，避免引入复杂的逐会话权限继承歧义）。

### 4.1 预登记工作区隔离与三级角色权限（`view` / `write` / `manage`）

每台设备在宿主机 `mlca pair` 配对时，必须明确指定其可访问的 **预登记工作区集合（`allowed_workspaces`）** 与 **操作角色集合（`perms`）**：

| 角色权限 | 在获权工作区（`allowed_workspaces`）内允许的操作 | 明确禁止的操作与安全提示 |
| :--- | :--- | :--- |
| **`view`** | 列举获权工作区下的托管会话；调用 `session.attach` 只读观看实时终端画面与快照。 | 禁止看到未授权工作区的存在与会话；禁止获取写锁、禁止发送任何 `PTY_STDIN` 或 `session.resize`、禁止新建或关闭会话。 |
| **`write`** | 包含 `view`；允许在获权工作区的会话上申请**单写者租约（Writer Lease）**，在快照渲染确认后手动发送键盘/粘贴输入与尺寸同步。 | **仅可授予你完全信任的设备**（见 §1.2 同账号权限警示）；无 `manage` 权限时禁止启动新会话或关闭会话。 |
| **`manage`** | 包含 `view`（常与 `write` 组合授予主力设备）；允许按宿主机预登记的 `(workspace_id, tool_id)` 在获权工作区内启动新托管会话或关闭会话。 | 远程 RPC 协议层不提供修改 `config.toml` 或配对新设备的接口（但若同时授予了 `write` 权限，须知晓同账号 CLI 的文件系统访问边界）。 |

### 4.2 授权变更与设备撤销的即时生效规则
1. **按设备即时撤销（`mlca devices revoke <device_id>`）**：立即销毁该设备全部票据、清空其在任何会话上的待写输入队列、释放其持有的单写者锁并强制断开所有已打开连接，同时不影响其他已授权设备继续操作同一托管会话。
2. **按设备收窄工作区或降级角色（`mlca devices update <device_id> --workspaces ... --perms view`）**：在线即时重算该设备每一条活跃连接当前挂载的会话——若当前挂载会话所属的工作区已被移出授权范围，立即退订该会话流；若被移除了 `write` 角色，立即在底层 PTY 写入门禁处剥夺其单写者锁并清空待写队列。

---

## 5. “默认不额外保存终端正文”的精确适用边界

为防止用户误判主机与终端设备上的数据残留范围，MLCA 明确划定无痕策略的**承诺覆盖范围**与**外部不覆盖边界**：

1. **MLCA 自身承诺覆盖的范围（默认零额外正文落盘）**：
   - **`mlca-daemon` 侧**：仅在定长循环覆盖的进程内存 `RingBuffer`（默认上限 `2 MiB`）和 `vt100` 屏幕矩阵中保留当前托管会话输出；默认不创建任何记录终端正文的磁盘日志文件或数据库；会话关闭或守护进程正常退出时执行 `zeroize` 清零释放内存；Unix 下启动时设置 `RLIMIT_CORE = 0`（Linux 附加 `PR_SET_DUMPABLE = 0`）。
   - **MLCA 网页前端侧**：所有动态响应携带 `Cache-Control: no-store`，前端代码不将任何终端输出或输入草稿写入 `localStorage`、`sessionStorage` 或 `IndexedDB`；切后台超时后主动断开连接并清空 DOM 中的 `xterm.js` 缓冲区。
2. **本承诺不覆盖的外部系统与工具行为（使用者须知）**：
   - **被控 AI 工具自身的本地历史**：`Codex`、`Claude Code`、`agy`、`dsh` 以及系统 Shell（如 `.bash_history` / `.zsh_history`）自身默认会在宿主机或 WSL 磁盘上保存各自的会话日志、检查点与历史记录，MLCA 不会篡改或代删这些工具的原生数据。
   - **操作系统级虚拟内存与系统转储**：宿主机操作系统自身的内存交换分区（Swap / `pagefile.sys`）、系统休眠镜像（`hiberfil.sys`）或内核级全局崩溃转储不受普通用户态守护进程控制。
   - **客户端系统/浏览器多任务截屏**：尽管网页端在监听到 `visibilitychange` 时会覆盖遮罩层，但移动操作系统或桌面窗口管理器在切换应用瞬间截取的系统级多任务缩略图仍取决于客户端操作系统行为。

---

## 6. 原生运行环境一致性卫生守则

1. **直接运行本地官方二进制，不读取认证凭证**：仅按预登记路径启动用户在宿主机/WSL 内自行安装登录的官方 CLI，不读取、不解析也不中转任何 OAuth Token 或密钥文件。
2. **纯净环境变量继承**：启动子进程前剥离 `MLCA_*` 等守护进程内部变量，保留目标普通用户原本的环境变量与真实 TTY 窗口尺寸，不篡改用户配置的代理环境变量。
3. **不调试注入桌面客户端**：不对任何官方桌面客户端附加 `--remote-debugging-port`（CDP）或动态库注入。
4. **Tailscale Exit Node 状态提示**：在启动新会话前检测本机 `tailscaled` 是否开启了全局 Exit Node（开启后会改变宿主机上 AI 工具访问模型接口的公网出口 IP），若已开启则在前端给出明确提示供用户确认。
