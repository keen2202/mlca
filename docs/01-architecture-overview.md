# 01 - 系统总体架构、会话托管边界与 WSL 非特权直连

本文档定义 MLCA 的私网传输拓扑、首版网页控制端与宿主守护进程（`mlca-daemon`）的职责边界、`vt100` 无头终端屏幕快照机制、非权威的“可能待查看”弱提示逻辑，以及显式固定并校验 WSL 非特权普通用户的 `wsl.exe` 直连方案。

---

## 1. 端到端系统拓扑与传输路径说明

MLCA 采用**“宿主机私网守护进程 + Tailnet 内可信 HTTPS 控制端”**架构。**MLCA 不运营任何自有云端或中继服务器**：控制端与宿主机之间的流量仅在用户自己的 Tailnet 内传输——当两端网络条件允许时建立点对点 WireGuard 直连；当受对称 NAT 或防火墙阻拦无法直连时，Tailscale 可能会通过端到端 WireGuard 加密的 **[DERP 中继节点](https://tailscale.com/docs/reference/connection-types)**（或用户自建的私有 DERP）转发密文数据包。

为确保鉴权链条在真实浏览器中可靠跑通，**网页端（Web / PWA）与独立原生客户端（Native App）在架构与验收上严格分离**。

```mermaid
flowchart TB
    subgraph Clients["首版控制端：共用 Tailnet 可信 HTTPS 网页 (Web / PWA)"]
        direction LR
        MobileBrowser["手机浏览器 / PWA (iOS Safari / Android Chrome)"]
        DesktopBrowser["桌面浏览器 (macOS / Windows / Linux)"]
    end

    subgraph FutureNative["后续独立验收形态 (阶段三，与 PWA 分开设计鉴权)"]
        NativeApp["跨平台原生客户端 (独立密钥库适配与多节点视图)"]
    end

    subgraph Tailnet["用户私有 Tailnet (点对点 WireGuard 直连或加密 DERP 转发)"]
        TSHTTPS["https://machine.tailnet.ts.net:port (无有效可信 TLS 证书则拒绝开放网页端)"]
    end

    subgraph HostWin["主力宿主机：Windows + 指定 WSL2 发行版 (双层非特权校验)"]
        WinDaemon["mlca-daemon.exe (Windows 非管理员运行 / 按工作区授权 / 按设备即时撤销)"]
        Catalog["预登记目录与身份表 (固定 workspace_id × tool_id × wsl_user)"]
        WSLCheck["WSL 非特权预检：wsl.exe -d <Distro> -u <User> --exec id -u (确认存在且 UID != 0)"]
        WSLDirect["受控会话启动：ConPTY 托管 wsl.exe -d <Distro> -u <User> --cd <Dir> --exec <Tool>"]
        NativeCLI["阶段二待实测扩展：Windows 原生 ConPTY 会话"]
        WinDaemon --> Catalog --> WSLCheck --> WSLDirect
        Catalog -.-> NativeCLI
    end

    subgraph HostLinux["阶段二待实测扩展：远程 Linux 服务器 (非 root 普通账号运行)"]
        LinDaemon["mlca-daemon (Linux 非 root 进程 + Unix PTY 托管预登记会话)"]
    end

    MobileBrowser <==>|"可信 HTTPS + WebAuthn -> 受控 WSS"| TSHTTPS
    DesktopBrowser <==>|"可信 HTTPS + WebAuthn -> 受控 WSS"| TSHTTPS
    NativeApp -.->|"独立客户端鉴权协议"| TSHTTPS
    TSHTTPS <==> WinDaemon
    TSHTTPS <-.-> LinDaemon
```

### 1.1 首版控制端取舍准则

1. **统一 Tailnet 可信 HTTPS 网页端**：手机与电脑通过 Tailnet 访问宿主机内置的同一套轻量网页，结合可信 HTTPS 证书与浏览器标准 **WebAuthn** 完成站点身份绑定与设备认证。
2. **无公信 TLS 证书绝不开放网页端**：若宿主机未配置浏览器原生信任的 HTTPS 证书（如 `tailscale cert` 签发的 Let's Encrypt 证书或已装入系统根证书库的私有 CA 证书），守护进程**直接拒绝启动网页与 WebSocket 服务**，不提供自签名证书回退，不引导用户跳过浏览器安全警告。
3. **原生客户端独立鉴权与多节点架构（阶段三独立路线）**：独立原生客户端（`modules-staged/native-app/`，`mlca-native` 与跨平台 Rust SDK / C-ABI FFI）归入阶段三，受默认关闭的 `extensions.native_app_client = false` 开关门控；启用后通过独立 `/v1/native/*` 路径采用平台密钥库（Windows DPAPI / macOS Keychain / Linux Secret Service 或 AES-256-GCM 加密本地保险库 / 外部硬件签名器）域分离 PoP 鉴权，支持多 Tailnet 宿主并行视图与跨端（PWA ↔ 原生客户端）单写者接力，不与首版网页端 Cookie/WebAuthn 混用前提假设。

---

## 2. 宿主微内核（`mlca-daemon`）内部模块划分

`mlca-daemon` 自身拒绝以 `root` 或 Windows 管理员高特权运行，并在跨入 WSL 启动工具前强制落地 Linux 侧非 `root` 身份核验。核心层仅保留以下必要模块：

```mermaid
flowchart TD
    subgraph DaemonCore["mlca-daemon 核心模块 (所有扩展模块默认关闭)"]
        StartupCheck["1. 宿主特权与证书门禁 (拒绝 root/管理员运行；校验 Tailscale 接口与可信 TLS 证书)"]
        AuthnFlow["2. WebAuthn 全链路会话层 (区分引导配对入口与业务入口；管理短期票据、单次升级码与连接期到期踢出)"]
        AuthzRegistry["3. 工作区授权与设备连接表 (按工作区 view/write/manage 裁决 + 按设备即时撤销断连)"]
        CatalogLauncher["4. 预登记与 WSL 身份校验启动器 (固定 wsl_user 预检 UID != 0，拒绝远程任意命令)"]
        TermEngine["5. PTY 与无头 VT100 引擎 (维护 screen_gen 快照纪元、定长内存 RingBuffer 与原子写入临界区)"]
        FlowAndFence["6. 已发字节流控与快照同步栅栏 (快照渲染确认前锁定只读；夺锁/撤销即时清空旧待写队列)"]
        HintDetector["7. 非权威弱提示检测器 (仅标记‘可能待查看’，不提取正文、不生成审批按钮)"]
        EnvGuard["8. 运行环境卫生检查 (纯净环境变量继承 + Tailscale Exit Node 变更提示)"]
    end

    StartupCheck --> AuthnFlow --> AuthzRegistry
    AuthzRegistry -->|"manage 权限"| CatalogLauncher
    AuthzRegistry -->|"view / 单写者 write"| FlowAndFence
    CatalogLauncher --> EnvGuard --> TermEngine
    TermEngine <--> FlowAndFence
    TermEngine --> HintDetector
```

### 2.1 托管会话 vs 外部已有进程：诚实的能力边界

- **核心层仅管理“由 `mlca-daemon` 启动的托管会话（Managed Sessions）”**：
  - 具备指定工作区 `manage` 权限的设备（或宿主机本地命令行）按预登记表拉起受控 PTY 会话后，获权设备可随时挂载查看或接力输入，网络断开不会中断该托管会话。
  - 核心层**不支持**附加或劫持用户在外部普通终端里未经过 `mlca` 直接启动的已有进程。即使预登记了工具自带的会话恢复参数（如 `--continue` / `--resume`），物理上也是由守护进程启动一个新的受控 PTY 进程读取该工具的历史记录。

### 2.2 内置 `vt100` 状态机与屏幕失效纪元（`screen_gen`）

`mlca-daemon` 为每个托管会话维护一个与当前终端行列一致的内存 `vt100::Parser` 屏幕矩阵、定长循环覆盖的 `RingBuffer`（默认上限 `2 MiB`）以及单调递增的**屏幕结构纪元号 `screen_gen`**。
- 每当会话发生**终端尺寸变化（`resize`）、清屏控制序列（如 `\x1b[2J` / `\x1bc`）、或进出 Alternate Screen（`\x1b[?1049h/l`）**时，即便后续没有新增大量字节输出，旧客户端本地残留的画面也已失效，`screen_gen` 立即递增。
- 客户端重连或接力夺锁时，凡 `screen_gen` 或终端尺寸不一致，服务端**一律强制先下发完整 `vt100` 屏幕快照**，客户端完成渲染确认前保持只读锁定，防止在失真旧画面上盲打误操作（详见 [03-wire-protocol-spec.md](03-wire-protocol-spec.md)）。

---

## 3. 终端状态提示边界：仅作“可能待查看”弱提示，不生成审批按钮

在纯终端字符流层面，**不能将屏幕文本匹配结果当作可信的结构化审批请求**：

1. **输出混淆风险**：模型输出、代码片段或构建日志可能打印与真实 CLI 审批框外观完全一致的字符；据此生成快捷批准按钮容易诱发误放行。
2. **屏幕状态竞态**：弱网延迟或重连瞬间，宿主机屏幕上下文可能已经改变，盲发预设按键序列（如 `1\r` 或 `y\r`）会产生不可控后果。
3. **无“始终允许”快捷入口**：MVP 不提供任何“批准本次”或“本会话始终允许”快捷按钮。

```mermaid
stateDiagram-v2
    [*] --> Starting : 按预登记 (workspace_id, tool_id) 通过非特权校验启动 PTY
    Starting --> ActiveOutput : PTY 产生持续终端输出
    ActiveOutput --> Quiet : 输出静默超过 500ms
    Quiet --> ActiveOutput : 产生新输出或用户手动输入
    Quiet --> MaybeAttention : 屏幕尾部命中疑似交互停留特征 (非权威弱提示)
    MaybeAttention --> ActiveOutput : 用户回原生终端看清最新快照后手动输入
    ActiveOutput --> Exited : 托管主进程退出
    Quiet --> Exited : 托管主进程退出
    MaybeAttention --> Exited : 托管主进程退出
    Exited --> [*] : 关闭会话并清零 MLCA 内存缓冲
```

- 会话处于 `MaybeAttention` 时，界面仅展示中性状态标签 **「可能待查看」**（不摘录任何终端文本）。用户切入该会话、等待最新终端画面同步完成并持有单写者锁后，直接在原生终端画面上看清上下文并手动敲击按键。

---

## 4. Windows + WSL2 接入架构：落实到 WSL 内部的非特权直连

在阶段一（`Windows 宿主机 × 单个 WSL2 发行版 × Codex CLI`）中，采用 Windows 原生 ConPTY 直接调用官方 `wsl.exe` 的极简架构（参考微软官方 [WSL 基础命令规范](https://learn.microsoft.com/en-us/windows/wsl/basic-commands)），暂不引入自举注入的 `mlca-wsl-helper` 二进制。

### 4.1 为什么必须显式固定并预检 WSL 内部用户？

Windows 侧的 `mlca-daemon.exe` 以非管理员普通账号运行，**并不自动保证 WSL2 内部的 Linux 进程不是 `root`**——如果用户曾将某 WSL 发行版的默认用户配置为 `root`（例如通过 `/etc/wsl.conf` 的 `[user] default=root` 或 `<distro> config --default-user root`），直接调用不带 `--user` 的 `wsl.exe -d <Distro>` 将直接以 Linux `root`（`uid=0`）身份启动 AI 编程工具！

因此，所有 `kind = "wsl2"` 的预登记工作区必须强制执行**“配置期显式绑定普通用户名 + 启动前实测核验 `UID != 0`”**双保险流程：

```mermaid
sequenceDiagram
    participant Browser as "已授权浏览器 (manage 权限)"
    participant WinD as "mlca-daemon.exe (Windows 非管理员)"
    participant Probe as "启动前身份预检 (wsl.exe 非交互管道)"
    participant ConPTY as "Windows ConPTY 受控会话"

    Note over WinD: config.toml 必填项: distro="Ubuntu-24.04", wsl_user="dev" (配置加载期即拒绝 "root" 或 "0")
    Browser->>WinD: 1. RPC: session.create(workspace_id="app", tool_id="codex-wsl")
    WinD->>Probe: 2. 执行: wsl.exe --distribution Ubuntu-24.04 --user dev --exec /usr/bin/id -u 与 id -un
    alt 发行版/用户不存在、命令报错、返回 UID == 0 或用户名 != "dev"
        Probe-->>WinD: 校验失败 (例如 dev 被篡改为 UID 0 或用户缺失)
        WinD-->>Browser: 拒绝启动并返回 E_WSL_USER_INVALID_OR_ROOT
    else 确认实际有效 UID > 0 且身份精确匹配 "dev"
        Probe-->>WinD: 校验通过 (例如 uid=1000, user="dev")
        WinD->>ConPTY: 3. 启动: wsl.exe --distribution Ubuntu-24.04 --user dev --cd /home/dev/app --exec /home/dev/.local/bin/codex
        Note over ConPTY: 显式传入 --user dev 与 --exec，绝不回退到发行版默认 root 用户；活跃句柄自然维持 WSL2 不休眠
        ConPTY-->>WinD: 4. 实时终端字节流
        WinD-->>Browser: 下发首屏 0x03 SCREEN_SNAPSHOT
    end
```

### 4.2 WSL 直连启动的四项强制规则
1. **`wsl_user` 必填且静态禁 `root`**：`config.toml` 中任何 `wsl2` 工作区若缺失 `wsl_user` 字段，或值为 `"root"` / `"0"`，守护进程在加载配置时直接报错拒绝加载该工作区。
2. **启动前动态 `UID != 0` 实测**：每次创建会话前必须通过 `--user <wsl_user> --exec /usr/bin/id -u` 实测返回十进制整数 `uid > 0`（防止 `/etc/passwd` 中某别名账号实际 UID 为 `0`，或 `--user` 目标账号不存在时发生异常回退）。
3. **固定 `--user` 与 `--exec` 参数数组调用**：正式拉起 ConPTY 时始终显式携带 `--distribution <distro>`、`--user <wsl_user>`、`--cd <cwd>`、`--exec <program>` 及静态参数数组，不经过 Windows `cmd.exe` 或 Linux 未受控字符串拼接。
4. **自然防空闲休眠**：会话存续期间 `mlca-daemon.exe` 持有该 `wsl.exe` 子进程活跃句柄，自然阻止 WSL2 空闲自动休眠；会话关闭后句柄释放，恢复正常系统节能。

---

## 5. 控制端网页（Web / PWA）视图与接力同步锁定布局

网页端严格围绕**“先看清同步完成的真实画面，再开放单写者手动输入”**组织交互状态：

```mermaid
flowchart TB
    subgraph WebUI["首版 Tailnet 网页端核心状态与视图结构"]
        Header["顶栏：宿主机标识 | 会话切换器 (含‘可能待查看’弱提示点) | 会话票据剩余时间与写锁状态"]
        UnknownBanner["条件告警条 (断线或部分写入未确认时出现)：‘上一条输入是否已完整提交未知，请核对最新画面后再决定是否手动重发’"]
        SyncLockBanner["接力/重连同步栅栏条：只读模式 ([接管输入权]) -> 画面快照同步中 (只读锁定) -> 快照渲染完成 (已开放输入)"]
        TerminalView["主视图：xterm.js 真实终端画面 (双指字号缩放、内存回滚查阅)"]
        KeyToolbar["移动端辅助按键栏 (仅在写锁已生效且最新快照渲染确认后可点击)：Esc | Tab | Shift+Tab | ↑ ↓ ← → | Ctrl+C | Enter"]
        DraftInput["手动多行输入抽屉 (仅在写锁生效且快照同步完成后可用；未确认输入保留原草稿不自动补发)"]
    end

    Header --> UnknownBanner --> SyncLockBanner --> TerminalView --> KeyToolbar --> DraftInput
```

- **接力时先恢复画面再开放输入**：当用户在手机端点击 **`[接管输入权]`**（或断网重连、后台切回、窗口尺寸改变）时，界面首先进入 **「画面同步中（只读）」** 过渡锁定态；待服务端完成尺寸调整并下发最新完整屏幕快照（`0x03 SCREEN_SNAPSHOT`），且手机端 `xterm.js` 完成渲染回调并向服务端回发确认帧后，键盘与粘贴输入栏才正式解锁——确保用户敲下的每一个字符都建立在最新、完整的真实画面之上。
