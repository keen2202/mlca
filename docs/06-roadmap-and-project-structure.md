# 06 - 渐进式路线图、推荐目录结构与预登记配置规范

本文档按照**“先跑通最小高可信闭环（一个宿主 × 一个 CLI），再逐项实测扩平台与工具覆盖，最后对高阶模块分设独立验收门槛”**的工程节奏，定义 MLCA 的研发路线图（当前阶段一、阶段二核心 Crates 与 PWA 客户端，以及阶段三全套扩展模块——Gate 1 只读日志适配器与纯状态通知、Gate 2 DSH 独立 Origin 转发与真实 Win32/X11 单窗口后端、Gate 3 Linux Landlock+Seccomp 与 Windows AppContainer 沙箱插件宿主、以及独立密钥库鉴权的跨平台多节点原生客户端 `modules-staged/native-app`——均已编码就绪并通过自动化端到端验收；所有阶段三扩展出厂默认保持冷态零开销关闭，正处于各平台与 CLI 真机 Tailnet 实测签收阶段）、工程目录结构以及宿主机预登记配置文件标准。

---

## 1. 三阶段渐进式研发与实测验收路线图

```mermaid
flowchart LR
    M1["阶段一 (MVP · 待实测)：一个宿主 × 一个 CLI (Win + 单 WSL2 非 root Codex + Tailnet 网页)"]
    M2["阶段二 (扩覆盖 · 待实测)：补齐 Win 原生 / 远程 Linux + 逐项实测 Claude Code / agy / dsh"]
    M3["阶段三 (分项独立验收 · 待实测)：只读适配器 / 纯状态通知 / DSH 独立 Origin Web / 单窗口只读串流 / 原生 App / OS 沙箱插件"]

    M1 -->|"4 大类硬指标实机通过"| M2 -->|"四要素兼容表逐格实测填版"| M3
```

---

### 阶段一（首版 MVP）：先跑通「一个宿主 × 一个 CLI」

不在首版铺开多平台代理、多工具解析器或双套客户端，集中精力将非特权边界、WebAuthn 到 WebSocket 全链路鉴权、按工作区授权/按设备即时撤销以及两端接力状态语义做扎实：

- **锁定目标环境**：**Windows 宿主机（非管理员普通账号） + 指定单个 WSL2 发行版内指定普通用户（`wsl_user`）下的 `Codex` CLI**。
  - 依据微软 [WSL 基础命令规范](https://learn.microsoft.com/en-us/windows/wsl/basic-commands)，启动前先执行 `wsl.exe --distribution <distro> --user <wsl_user> --exec /usr/bin/id -u` 与 `id -un` 确认用户真实存在且 `UID != 0`，通过后再以 ConPTY 直接拉起工具，暂不开发通用 `mlca-wsl-helper`。
- **锁定控制端形态**：手机与电脑浏览器共用 **Tailnet 内具备可信 HTTPS 证书的同一套轻量网页（标准 WebAuthn 鉴权）**。
  - 无有效可信 TLS 证书直接拒绝开放网页服务；严格区分“引导认证入口”与“已授权业务入口”；覆盖从首次配对、登录交票、已打开连接硬到期踢出到并发撤销的完整生命周期。
  - 在真实的 **iOS Safari**、**Android Chrome** 与 **桌面主流浏览器** 上完成正负面全链路实测。
- **锁定授权与交互边界**：
  - **按工作区授权（`view` / `write` / `manage`）、按设备即时撤销**（首版不承诺同一工作区内的单会话独立撤销 ACL）；
  - 终端文本仅做非权威「可能待查看」弱提示，不生成任何审批按钮；
  - 清屏、改尺寸或接力夺锁时，强制先下发完整快照并在客户端完成渲染确认后才开放输入；写锁核验与旧队列清空落实到底层 PTY 写入临界区。

#### 阶段一唯一放行标准（四项硬性实测验收判据）

| 验收维度 | 必须通过的正向与负面/竞态实测用例 |
| :--- | :--- |
| **1. 身份与准入门禁**<br>*（未授权与高特权均进不去）* | • **非特权穿透至 WSL 实测**：守护进程以管理员/`root` 启动时直接拒绝运行；**将测试机 WSL2 发行版默认用户故意设为 `root`（如 `<distro> config --default-user root`）**，验证配置缺失 `wsl_user`、填写 `root`/UID `0` 或指定用户不存在时 100% 拒绝启动工具，配置合法普通用户时实际启动的工具进程 `UID != 0`；<br>• **网络与入口分层实测**：物理局域网 IP 与 `0.0.0.0` 无监听；缺少可信 HTTPS 证书时拒绝启动；未配对同账号 Tailnet 设备仅能打开不含业务信息的静态登录/配对引导页，无宿主机一次性配对码无法注册，访问 `/v1/auth/ws-ticket` 与 `/v1/ws` 业务入口一律返回 `401/403`；<br>• **旧票据与连接期到期实测**：重放已消费的 `ws_ticket` 或携带已注销/过期 Cookie 无法进入 `/v1/ws`；调短票据有效期测试，确认**已经打开并正在收发数据的 WebSocket 在票据到期未续期瞬间被服务端准时主动踢断（`4403`）**并释放写锁。 |
| **2. 按设备撤销立刻断开**<br>*（含并发握手竞态）* | • 手机正持有某会话写锁活跃输入，同时模拟该手机并发发起新的登录 / `ws-ticket` / WebSocket 升级请求，在此时宿主机执行 `mlca devices revoke <device_id>`；<br>• **通过判据**：所有已打开的活跃 WebSocket 毫秒级被 `Close(4401)` 强制掐断、写锁立即释放，所有处于半途的并发握手 100% 失败拦截（零漏网连接进入业务通道），且后台托管的 `Codex` 会话完全不中断。 |
| **3. 弱网切网与两端接力边界**<br>*（先恢复画面再输入、不越界残写、不重复发指令）* | • **不只看界面按钮是否变灰，在协议与受控测试进程 `stdin` 记录层复核两项接力边界**：<br>  ① **清屏/改尺寸接力栅栏**：电脑端清屏、进出 Alternate Screen 或改变窗口尺寸后保持静止（`pty_offset` 不变），手机重连或接力调用 `acquire_write`，确认强制先收到完整 `0x03 SCREEN_SNAPSHOT`，且在客户端完成渲染回发 `FLOW_ACK(>= syncWireSeq)` 前构造抢跑 `0x02` 输入被服务端 `0x05(RejectedSyncPending)` 100% 拦截（`0` 字节入 PTY）；<br>  ② **PTY 写入边界截断与部分写入语义**：连接 A 连续排队灌入多帧/大块粘贴的同时，连接 B 并发夺锁（或宿主机撤销 A），确认夺锁/撤销生效后 A 的残余队列被立即清空（**`0` 字节**继续写入 PTY）；只有完整写入才回执 `Delivered`，中途被打断的部分写入或断线未确认输入一律标为「未知」且 **0 次**自动补发；<br>• **高吞吐背压恢复**：限速弱网下持续高输出进入折叠态后可正常响应 `Ctrl+C`，消费完在途字节回发 `FLOW_ACK` 后 100% 退出折叠态并恢复最新完整画面，绝不卡死。 |
| **4. MLCA 自身默认不额外存正文** | • 运行并关闭会话后，检查 `mlca-daemon` 配置/工作目录与系统临时目录无任何额外终端正文日志或守护进程 Core Dump；<br>• 检查 iOS Safari、Android Chrome 与桌面浏览器的 `localStorage`、`sessionStorage`、`IndexedDB` 与 HTTP 磁盘缓存中不含任何终端正文（注：此验收范围仅限 MLCA 自身，不覆盖 `Codex` 等工具自有的本地会话历史或系统级休眠/多任务截图）。 |

---

### 阶段二：扩展宿主平台与 CLI 兼容矩阵（全部待实测）

在阶段一四项硬指标全部通过后，逐项实测扩展宿主环境与 CLI 工具：

1. **宿主平台扩展实测**：补齐 **Windows 原生 ConPTY** 与 **远程 Linux 服务器（非 `root` 普通账号）** 独立部署验证。
2. **CLI 逐项实测**：依次在真实环境下验证 **`Claude Code` (`claude`)**、**`Google Antigravity` (`agy`)**、**`DeepSeek Harness` (`dsh` CLI)**。
3. **据实更新四要素兼容表**：每实测通过一格，才在 [04-ai-tool-integration-matrix.md](04-ai-tool-integration-matrix.md) 中填入具体平台版本、工具版本、新建托管或接管模式、读写范围与所需授权，未测项保持「待实测」。

---

### 阶段三：高阶与周边模块分项独立准入验收（互不代替）

以下模块全部默认关闭，按各自准入门槛**独立排期、独立验收，绝不互相代替**：

1. **内置只读日志适配器**：验证未开启时 0 开销，开启时无外部网络且**彻底无 PTY 回写通道**。
2. **纯状态通知模块**：验证外发载荷**仅含会话编号与抽象状态**，不含项目路径、目录名、终端正文或审批摘要。
3. **DSH 官方 Web 模式与桌面单窗口串流（严格分开验收）**：
   - **DSH 官方 Web 模式**：按 [DSH 官方公开部署文档](https://deepseek-harness.github.io/deepseek-harness/en/guide/public-deployments) 验证，完整保留上游鉴权，并**分配独立 Web Origin（绝不与 MLCA 登录页同源）**；明确该验收**不能代替 DSH 桌面端本地会话验收**；
   - **Antigravity 桌面端**：维持不做私有内部语言服务器桥接（非敏感场景可直接使用厂商官方 [Remote Control](https://antigravity.google/docs/remote-control/)；未来若评估结构化协议交互，单列评估官方 [ACP](https://antigravity.google/docs/ide/extensions/acp/)，且不包装成接管任意已开桌面进程）；
   - **桌面单窗口画面串流**：先验收宿主机本机当面弹窗选窗口 + 纯只读预览；剪贴板投递与窗口内远程点击分别作为独立开关单独授权与单独验收。
4. **独立原生客户端 App**：与网页端 WebAuthn 分开设计原生密钥库鉴权并独立验收。
5. **第三方外部插件**：仅在目标操作系统内核级文件、网络与子进程强制隔离沙箱实测拦截 100% 逃逸用例后才允许开放。

---

## 2. 收敛后的工程目录结构规划

```text
mlca/
├── README.md
├── Cargo.toml                        # Rust Workspace 根配置
├── docs/                             # 架构、安全、协议与准入规范文档库 (01 ~ 06)
│
├── crates/                           # === 阶段一 & 阶段二 核心 Crates ===
│   ├── mlca-protocol/                # 二进制帧 (0x01~0x05, 0x10, 0x20, 0xFE/0xFF)、RFC 8878 Zstd 有界编解码、screen_gen 快照纪元、RPC 与配置强校验
│   ├── mlca-authn-web/               # Layer 0 WhoIs、引导面/业务面路由隔离、WebAuthn、__Host- Cookie + 单次 ws_ticket 与连接期到期器
│   ├── mlca-authz/                   # 预登记 Catalog 解析、按工作区 view/write/manage 裁决、按设备即时撤销与并发握手互斥锁
│   ├── mlca-pty/                     # Unix PTY / Windows ConPTY (Overlapped 非阻塞写 + Job Object) + WSL 非 root 预检、vt100 快照渲染栅栏、zeroize RingBuffer
│   └── mlca-daemon/                  # 守护进程与本地管理 CLI (`mlca start`、`mlca pair`、`mlca devices`、`mlca sessions`、`mlca window`、`mlca doctor`、`mlca config`)
│
├── web/                              # === 阶段一~三 共用 Tailnet 轻量网页端 ===
│   └── pwa-client/                   # TypeScript + xterm.js 前端 (配对/登录/续期、快照渲染栅栏、‘未知’输入告警条、物理按键栏、按需只读日志抽屉与独立 DSH Origin 外跳)
│
└── modules-staged/                   # === 阶段三 按独立准入门槛逐项引入的可选模块 (全部默认关闭 · 0 冷态开销) ===
    ├── adapter-readonly-transcript/  # [Gate 1 已实现] 无 mlca-pty/网络依赖、支持 local 与非 root wsl2 工作区的 0x20 单向只读会话日志适配器
    ├── notify-status-only/           # [Gate 1 已实现] 物理隔离路径与正文、强制 HTTPS 的纯状态通知模块
    ├── bridge-dsh-web/               # [Gate 2A 已实现] 独立 HTTPS 端口 Origin、剥离 MLCA Cookie、保留 DSH 上游鉴权的 HTTP/WS 转发桥
    ├── stream-single-window/         # [Gate 2B 已实现] Win32/X11 真实单窗口 PNG 捕获与防遮挡校验点击、macOS 预留、`mlca window list / grant --interactive`
    ├── plugin-sandbox/               # [Gate 3 已实现] Linux (x86_64/aarch64) Landlock+Seccomp / Win 0 能力 AppContainer+JobObject / macOS Seatbelt 预留 + plugin.toml SHA-256 双检宿主
    └── native-app/                   # [独立路线 已实现] 独立 `/v1/native/*` 密钥库 PoP 鉴权、多节点管理、Raw-TTY 终端接力与 C-ABI FFI 跨端原生客户端 (`mlca-native`)
```

---

## 3. 宿主机预登记配置文件标准范例（`~/.config/mlca/config.toml`）

```toml
[security]
# 启动强制检查：守护进程为 root 或 Windows 管理员提权进程时直接拒绝启动
refuse_privileged_execution = true
# 网页端主会话空闲滑动超时与绝对硬超时 (到期未完成 WebAuthn reassert 将主动踢断已打开的 WebSocket)
session_idle_ttl_secs = 7200   # 2 小时
session_abs_ttl_secs  = 43200  # 12 小时
# 可选：自定义受信任设备注册表 (devices.json) 与本机 Admin IPC 管道/套接字目录 (默认位于 config.toml 同级的 state/ 下)
# data_dir = "C:/Users/dev/.config/mlca/state"

[network]
# 仅绑定宿主机 Tailscale 私网虚拟网卡 (100.64.0.0/10, fd7a:115c:a1e0::/48)
listen_port = 8443
# WebAuthn RP ID 与严格 Origin 基准域名 (必须与下方可信 TLS 证书 SAN 完全匹配；证书缺失或无效时拒绝启动服务)
tailnet_fqdn  = "workstation.tailnet-example.ts.net"
tls_cert_path = "C:/Users/dev/.config/mlca/certs/workstation.tailnet-example.ts.net.crt"
tls_key_path  = "C:/Users/dev/.config/mlca/certs/workstation.tailnet-example.ts.net.key"
# 默认仅允许与宿主机相同的 Tailscale 登录账号通过 Layer 0 WhoIs 门禁
allowed_tailscale_users = []

[privacy]
# 每会话 MLCA 自身内存循环缓冲上限 (MLCA 默认不写磁盘终端正文日志；注意不覆盖被控工具自身的历史文件)
memory_ring_buffer_bytes = 2097152 # 2 MiB
# 网页切后台空闲超时断开并清空前端 DOM 屏幕缓冲的秒数
browser_idle_clear_secs = 120

[hygiene]
# 启动新托管会话前检查宿主机是否开启了全局 Tailscale Exit Node 并在前端提示
warn_on_tailscale_exit_node = true

# === 宿主机预登记工作区目录表 (客户端仅可引用 id；注意：仅用于收敛远程启动入口，非进程沙箱) ===
[[workspaces]]
id = "mlca-main"
display_name = "MLCA 项目 (WSL2 Ubuntu-24.04)"
kind = "wsl2"
distro = "Ubuntu-24.04"
# WSL2 工作区必填普通 Linux 用户名：严禁填 "root" 或 "0"，每次启动工具前强制预检 id -u != 0 且 id -un 匹配
wsl_user = "dev"
cwd = "/home/dev/workspace/mlca"

# === 宿主机预登记工具启动表 (客户端仅可引用 id，禁止远程传任意命令或动态参数) ===
[[tools]]
id = "codex-wsl"
display_name = "OpenAI Codex CLI"
family = "codex"
program = "/home/dev/.local/bin/codex"
args = []
allowed_workspaces = ["mlca-main"]

[extensions]
# 所有进阶模块出厂一律默认关闭 (enabled = false 时 0 线程 / 0 内存 / 0 监听开销)
# Gate 1 / Gate 2 / Gate 3 与独立原生客户端均可按独立验收门槛按需启用；其中 Gate 3 启动期强制校验当前平台 OS 内核沙箱可用
readonly_transcript_adapter  = false
status_only_notification     = false
dsh_official_web_forward     = false
single_window_preview        = false
external_third_party_plugins = false
native_app_client            = false

# 可选：当 extensions.native_app_client = true 时可收紧原生客户端短期令牌超时与 PoP 挑战有效期
# [native_client]
# token_idle_ttl_secs = 3600
# token_abs_ttl_secs  = 21600
# challenge_ttl_secs  = 60

# 可选：当 extensions.status_only_notification = true 时必填严格 https:// 推送端点 (仅外发抽象状态，零路径/零正文)
# [notification]
# webhook_url = "https://ntfy.example.com/mlca-alerts"

# 可选：当 extensions.readonly_transcript_adapter = true 时限制单次只读切片大小 (默认 262144 = 256 KiB)
# [transcript_adapter]
# max_read_bytes = 262144

# 可选：当 extensions.dsh_official_web_forward = true 时必填独立 HTTPS 端口 (!= network.listen_port) 与本机环回上游
# [dsh_web]
# listen_port   = 9443
# upstream_addr = "127.0.0.1:3000"

# 可选：当 extensions.single_window_preview = true 时限制单窗口 PNG 预览帧字节上限 (默认 1048576 = 1 MiB)
# [window_preview]
# max_frame_bytes = 1048576

# 可选：当 extensions.external_third_party_plugins = true 时须显式预登记插件清单、SHA-256 哈希与绑定的 local 工作区
# [[plugins]]
# id = "repo-inspector"
# manifest_path = "/home/dev/.config/mlca/plugins/repo-inspector/plugin.toml"
# binary_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
# view_html_sha256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
# allowed_workspaces = ["local-repo"]
```
