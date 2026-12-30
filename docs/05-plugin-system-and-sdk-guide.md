# 05 - 插件准入分级、内置只读适配器与 OS 沙箱门槛规范

MLCA 坚持 **“核心默认极简，扩展功能全部默认关闭”** 的模块化结构。在插件安全边界上，严格区分**“应用层模块开关”**与**“操作系统级强制隔离沙箱”**，确保每一级扩展的能力上限与其真实隔离强度严格匹配。

---

## 1. 插件安全边界的诚实定性

> [!CAUTION]
> **核心安全原则：“独立子进程 + 权限声明清单（`plugin.toml`）”不等于操作系统沙箱！**
> 如果一个外部可执行插件作为与 `mlca-daemon` 相同的宿主普通用户子进程直接运行，即便它在配置文件中声明了 `net_outbound = []` 或只读路径列表，只要没有操作系统内核级的强制访问控制（如 Landlock / Seccomp / NetNS / Seatbelt / AppContainer），该子进程依然可以直接调用系统底层 `open()`、`connect()` 或 `fork()` 绕过宿主守护进程访问该用户磁盘上的文件与互联网。
> 因此：**在操作系统级文件、网络与子进程强制隔离机制完成跨平台实现并通过逃逸拦截实测之前，MLCA 绝不开放加载第三方外部可执行插件。**

---

## 2. 扩展模块三级分步准入门槛（Staged Release Gates）

扩展能力按隔离要求从严到宽划分为三个必须**逐项独立验收**的准入阶段：

```mermaid
flowchart TB
    subgraph Gate1["准入门槛一：内置编译期静态审计 · 无回写权限模块 (阶段三首批评估)"]
        G1A["全部默认关闭 (enabled = false 时 0 线程 / 0 文件监听 / 0 内存分配)"]
        G1B["彻底移除回写 PTY 权限 (无任何 PTY_STDIN 注入通道，输入必须走核心单写者终端)"]
        G1C["代表模块：内置只读会话日志适配器 / 仅外发抽象状态的状态通知模块"]
        G1A --> G1B --> G1C
    end

    subgraph Gate2["准入门槛二：受独立 Origin 或本机交互强约束的桌面/Web 接入 (阶段三独立专项验收)"]
        G2A["DSH 官方 Web 接入 (独立 Web Origin 不与 MLCA 登录页同源、保留上游鉴权、不代替桌面端验收)"]
        G2B["单窗口画面串流 (宿主机当面弹窗选窗口、只读预览起步、剪贴板与点击分别单独授权)"]
    end

    subgraph Gate3["准入门槛三：第三方外部插件 (须待 OS 级强制沙箱逃逸实测 100% 拦截后才可开放)"]
        G3A["文件系统内核级强制白名单隔离 (Landlock / Seatbelt / AppContainer)"]
        G3B["网络栈内核级强制阻断或空网络命名空间隔离"]
        G3C["子进程派生限制与进程组连带清理实测通过"]
        G3A --> G3B --> G3C
    end

    Gate1 -->|"独立验收"| Gate2 -->|"OS 沙箱实测达标后"| Gate3
```

---

## 3. 准入门槛一详设：内置默认关闭模块规范

### 3.1 冷态零开销要求（Zero-Overhead Disabled Default）
所有内置扩展模块在宿主机 `config.toml` 中出厂配置固定为 `false`：
- 未开启时，不初始化模块对象、不启动异步后台任务、不挂载任何目录监听器（`inotify` / `ReadDirectoryChangesW`）、不开放对应路由、不向浏览器下发对应前端脚本。

### 3.2 首个内置插件：纯只读会话日志适配器（Read-Only Transcript Adapter）

1. **彻底去掉回写 PTY 权限**：
   - 该适配器作为独立 Crate（`modules-staged/adapter-readonly-transcript`，`#![forbid(unsafe_code)]`）在编译期与 `mlca-pty` 及网络库彻底解耦，代码结构上**不持有任何会话输入写入句柄**，不能代用户向 PTY 提交文本或确认动作。
   - 仅允许通过 `transcript.list` / `transcript.read` 及单向下行帧（`0x20 PLUGIN_READONLY`）向拥有对应工作区 `view` 权限的已认证连接推送只读切片；客户端若反向发送 `0x20` 帧将被服务端以 `Close(4408)` 断开；用户如需输入任何指令，必须切回核心单写者终端视图手动输入。
2. **严格受限的只读文件范围与零出站网络（覆盖 `local` 与非 `root` `wsl2` 工作区）**：
   - 仅在目标工具具体版本的本地日志格式经实测核实后，只读读取已预登记工作区 `cwd` 关联的会话记录（对于 Windows 宿主机上的 `kind = "wsl2"` 工作区，通过无 Shell 插值的 `wsl.exe --distribution <distro> --user <wsl_user> --exec ...` 动态核验 `id -u != 0` 与 `id -un` 匹配，并在 WSL 内通过 `/usr/bin/realpath -e` 执行内核级符号链接边界核验，保持零 `mlca-pty` 依赖）；
   - 硬编码拒绝打开任何疑似凭证路径（`*credential*`、`*auth*.json`、`.env*`、`~/.ssh/*`），打开前在请求路径与 `canonicalize()` / `realpath` 解析后真实路径上执行双重黑名单过滤；模块内不包含任何网络客户端代码。

---

## 4. 状态通知模块的严格数据最小化规范（Status-Only Notification）

状态推送模块默认关闭；用户按需启用后，严格执行**“只传抽象状态，零路径、零正文外发”**：

1. **内部输入最小化**：通知模块独立封装于 `modules-staged/notify-status-only`（`#![forbid(unsafe_code)]`，无 `mlca-pty`/`mlca-authz` 依赖），仅接收闭合枚举与整型 `(session_id: u32, tool_family: ToolFamily, new_status: AbstractStatus)`，在 Crate 依赖与类型签名层即无法访问工作区路径与终端屏幕缓冲，且强制要求 `https://` 推送端点。
2. **四项严禁外发红线**：发往任何推送网关（WebPush / Ntfy / Webhook）的报文中**严禁包含**：
   - ❌ **工作区文件系统路径或项目目录名称**；
   - ❌ **任何终端输出正文或模型回复内容**；
   - ❌ **任何疑似审批提示摘要或待执行命令文本**；
   - ❌ **宿主机私网 IP、Tailnet 域名或系统用户名**。
3. **合规推送载荷示例**：
   ```json
   {
     "title": "MLCA 状态提醒",
     "body": "托管会话 #2 (codex) 状态变更为：可能待查看",
     "timestamp": 1796659200
   }
   ```

---

## 5. 准入门槛三详设：第三方外部插件的 OS 沙箱执行宿主与双检规范

在 `modules-staged/plugin-sandbox` 已落地跨平台内核级强制访问控制、外部插件清单（`plugin.toml`）、SHA-256 双检防 TOCTOU 与无状态单次执行宿主（出厂默认 `extensions.external_third_party_plugins = false`，冷态零开销；开启时 `mlca start` 强制调用平台内核沙箱探针，Linux `x86_64` 与 `aarch64` 双架构验证 Landlock+Seccomp、Windows 验证 0 能力 `AppContainer`+`JobObject`、macOS 预留 Seatbelt 接口保持 fail-closed 拒启）：

| 隔离维度 | 各平台内核级强制机制要求 | 必须通过的恶意插件模拟实测判据 |
| :--- | :--- | :--- |
| **1. 文件系统隔离** | • **Linux**：`Landlock LSM`（ABI v1–v7）仅对显式只读白名单授予 `READ/EXEC`（零写权限）<br>• **Windows**：0 能力 `AppContainer`（`CreateAppContainerProfile` + `SECURITY_CAPABILITIES`）仅对白名单路径授予临时只读 ACL 并在运行后撤回<br>• **macOS**：预留 Seatbelt 接口，实测前保持 fail-closed | 模拟插件不走宿主 RPC，直接调用系统 `open()` 尝试读取 `~/.ssh/id_rsa`、工作区内 `.env`、遍历家目录或向工作区写文件，**被操作系统内核直接返回权限拒绝（`EACCES` / `ACCESS_DENIED`）**。 |
| **2. 网络访问隔离** | • **Linux**：`seccomp-bpf` 阻断全部 `socket`/`connect`/`bind`/`sendto` + Landlock ABI v4+ 零端口 TCP 禁令 + best-effort `unshare(CLONE_NEWNET)`<br>• **Windows**：0 能力 `AppContainer` 内核令牌剥夺全部互联网与私网连接能力<br>• **macOS**：预留 fail-closed | 模拟插件直接调用 `socket()` + `connect()` 外联公网地址或连接宿主机本地 `127.0.0.1` 端口，**被操作系统内核直接阻断**。 |
| **3. 子进程与逃逸隔离** | • **Linux**：`PR_SET_NO_NEW_PRIVS` + `seccomp-bpf`（拦截 `fork`/`vfork`/非线程 `clone`/`ptrace`）+ `PR_SET_PDEATHSIG(SIGKILL)` + `RLIMIT_CORE=0`<br>• **Windows**：`Job Object` 限制 `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1`、`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 与 UI/剪贴板限制 | 模拟插件尝试 `fork()/exec()` 派生子进程、`ptrace` 调试其他进程，或宿主强退时制造孤儿进程，**被内核直接拦截或随 Job 关闭 100% 同步终止**。 |
| **4. 前端同源隔离** | Surface B 路由 `GET /v1/plugins/:id/view` 校验会话与工作区 `view` 权限、复核 `view_html` SHA-256，返回强制响应头 `Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; sandbox allow-scripts` 与 `Cache-Control: no-store`，前端挂载于无 `allow-same-origin` 的 `<iframe sandbox="allow-scripts">` 并仅以单向 `postMessage` 注入只读结果 | 实测无法读取 MLCA 主页面的 Cookie / WebAuthn 状态、无法读取终端 DOM 文本、无法使用 `fetch`/`WebSocket` 外联，且主页面忽略来自 iframe 的所有反向消息。 |

### 5.1 外部插件预登记与双检防 TOCTOU 规则

1. **宿主机 `config.toml` 显式预登记与哈希钉扎**：不支持目录自动发现；每个插件须在 `[[plugins]]` 中声明 `id`、`manifest_path`、`binary_sha256`（64 位小写十六进制）、可选 `view_html_sha256` 以及严格限定为 `kind = "local"` 的 `allowed_workspaces`（拒绝绑定 `wsl2`）。
2. **启动期 + 调用前双检防 TOCTOU**：守护进程启动时及每次 `plugin.run` / `GET /v1/plugins/:id/view` 前均重新 `canonicalize()` 路径边界并以常量时间复核 SHA-256；若磁盘文件被篡改，立即返回 `E_PLUGIN_INTEGRITY_FAILED` / `HTTP 409`。
3. **只读子路径叠加凭证黑名单**：`plugin.toml` 声明的 `readonly_subpaths` 须为相对路径，每次调用前均 `canonicalize()` 确认位于工作区根内并过滤 `.ssh`、`.env*`、`*credential*`、`*auth*.json`、`config.toml`、`devices.json`、`*.pem`/`*.key` 等敏感目标。
