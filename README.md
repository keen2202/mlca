# MLCA — 面向私网的轻量 AI 编程工具远程控制底座

**MLCA**（*Mobile & Local Coding-Agent Bridge*）是一套运行在用户私有 Tailnet 内的轻量级会话托管与跨设备访问系统（当前阶段一/二核心守护进程与 PWA，以及阶段三全套分设准入门槛模块——Gate 1 只读日志适配器与纯状态通知、Gate 2 DSH 独立 Origin 转发与真实 OS 单窗口串流、Gate 3 跨平台内核沙箱外部插件宿主、以及独立密钥库鉴权的多节点原生客户端 `mlca-native`——均已编码并通过自动化端到端验收；各宿主平台与 AI 工具真机组合仍待按 [07-hardware-acceptance-runbook.md](docs/07-hardware-acceptance-runbook.md) 逐项实机签收）。它旨在让开发者通过手机或电脑，在受控权限边界内查看和操作运行于 **Windows + WSL2、本地电脑或远程 Linux 服务器** 上的原生 AI 编程工具（如 **OpenAI Codex**、**Claude Code**、**Google Antigravity (`agy`)**、**DeepSeek Harness (`dsh`)** 等）。

> [!IMPORTANT]
> **设计收敛原则**：**“只走私网、只开必要能力、按工作区授权并按设备即时撤销、MLCA 自身默认不额外保存终端正文。”**
> MLCA 不运营任何自有云端或中继服务（Tailnet 节点间无法点对点直连时，可能走 Tailscale 端到端加密的 [DERP 中继](https://tailscale.com/docs/reference/connection-types) 或用户自建 DERP）。守护进程与 WSL 内受控工具均强制以非特权普通账号运行，仅启动宿主机预先登记的目录与工具，不接受远程传入任意命令，也不根据终端文本生成一键审批按钮。

---

## 一、 相关项目与官方方案参考及差异定位

社区与厂商已有成熟的终端会话管理、远程访问与官方远程接续方案。MLCA 充分借鉴这些方案，并将自身定位收敛在一组**可逐项实测验收的私网默认约束**上：

| 参考项目 / 官方基线 | 既有能力与官方参考 | MLCA 的默认收敛取舍 |
| :--- | :--- | :--- |
| **[Herdr](https://github.com/herdrdev/herdr)** | 基于 Rust 的面向真实终端（Agent-Native）持久化会话管理与状态追踪设计。 | 借鉴真实 PTY 会话托管思路，但将终端文本特征严格限制为**非权威的“可能待查看”弱提示**，不生成快捷审批按钮；接力夺锁时强制先完成完整屏幕快照渲染再开放输入。 |
| **[T3 Code](https://github.com/pingdotgg/t3code/blob/main/docs/user/remote-access.md)** | 已支持基于 Tailscale HTTPS 的远程浏览器访问模式及 WSL 环境工作流，内置线程管理、Git 与 Diff 视图。 | 借鉴复用 Tailscale HTTPS 公信证书直连网页端的方式；首版剥离内置 Git/编辑器等扩展功能，强制**设备认证与按工作区 `view`/`write`/`manage` 授权分离**，无公信 HTTPS 证书时拒绝开放网页端。 |
| **[Paseo](https://github.com/getpaseo/paseo)** | 已具备守护进程 + 多端客户端形态、插件化扩展体系与可选的端到端加密中继能力。 | 不运营 MLCA 中继，**仅绑定宿主机 Tailnet 私网接口**；扩展模块全部默认关闭，首款插件限制为**无 PTY 回写权限的内置只读适配器**，在 OS 级沙箱实测隔离前不开放第三方外部插件。 |
| **[Orca](https://orca.dev/docs/mobile)** | 已支持手机端配对桌面及远程服务器，镜像监控多 Agent 终端会话并接收通知，内置并行 Git Worktree 编排。 | 借鉴手机与桌面接力场景，但明确**同一会话单写者排他**、**断线或部分写入绝不自动补发输入**（标为「是否已提交未知」），且状态通知默认不带项目路径与终端正文摘要。 |
| **[Antigravity Remote Control](https://antigravity.google/docs/remote-control/)** | Google 官方提供的远程控制功能，已支持在手机浏览器继续桌面会话或正在运行的 `agy` 会话。 | 可直接用非敏感项目体验该官方基线；其经由厂商服务通道，而 MLCA 面向**仅允许在自有 Tailnet 私网内托管预登记 CLI 会话**的场景，因此 MLCA 不开发私有的 Antigravity 桌面桥。 |

### MLCA 可直接验收的四项默认设置（Verifiable Defaults）

1. **只走私网且不降级 TLS**：仅绑定宿主机 Tailscale 私网接口（`100.64.0.0/10` / `fd7a:115c:a1e0::/48`）；首版网页端（PWA）强制要求可信 HTTPS 证书与标准 **WebAuthn** 绑定站点身份，明确覆盖从 WebAuthn 登录、票据交接、连接期到期失效到并发撤销的全链路，无有效可信证书即拒绝开放网页端。
2. **只开必要能力并把非特权要求穿透到 WSL 内部**：首版仅允许启动宿主机预先登记的 `(工作区, 工具)` 组合，拒绝客户端传任意 `launchCommand`；不仅守护进程自身拒绝以 `root`/管理员运行，**调用 WSL 时也强制绑定预登记普通 Linux 用户并在启动前实测校验 `UID != 0`**。同时诚实声明：`write` 权限仅应授予完全信任的设备，因为拥有 PTY 写入权的同账号进程可访问该宿主普通用户的家目录与配置文件，预登记目录并非进程沙箱。
3. **按工作区授权、按设备即时撤销与单写者接力栅栏**：首版以工作区为单位划分设备的 `view` / `write` / `manage` 权限，同一会话同一时刻仅允许一端写入；接力夺锁或清屏/改尺寸恢复时，**必须先下发完整屏幕快照并在客户端渲染确认后才开放输入**；宿主机按设备执行撤销时，当场切断其已打开连接并清空待写队列。
4. **MLCA 自身默认不额外保存或外发正文**：MLCA 守护进程仅在定长内存中保留当前终端状态与回滚缓冲，默认不写磁盘终端正文日志；MLCA 网页端不在浏览器持久化存储中写入终端正文；状态通知默认关闭且仅传抽象状态。**范围说明**：此承诺仅约束 MLCA 自身，不覆盖被控 AI 工具自己落盘的历史记录、操作系统休眠/交换文件或系统/浏览器多任务切换截图。

---

## 二、 核心能力与分阶段扩展边界

```mermaid
flowchart LR
    subgraph Core["首版核心默认边界 (MVP Core · 待阶段一实测)"]
        C1["宿主机预登记目录与工具 + WSL 非 root UID 强制预检"]
        C2["Tailnet 可信 HTTPS + WebAuthn 到 WebSocket 全链路票据生命周期"]
        C3["按工作区授权 (view / write / manage) + 按设备即时撤销断连"]
        C4["单写者排他锁 + 接力快照渲染完成栅栏 + PTY 边界原子写校验"]
        C5["按已发字节计数的无死锁流控 + 断线/部分写入标为‘未知’不补发"]
        C6["终端仅做‘可能待查看’弱提示 (用户回原生画面看清手动输入)"]
        C7["MLCA 自身定长内存缓冲 (默认不额外落盘终端正文)"]
    end

    subgraph Staged["分设准入门槛的后续独立模块 (全部默认关闭，分别独立验收)"]
        S1["内置只读会话日志适配器 (无 PTY 回写权限、无出站网络)"]
        S2["仅传抽象状态的通知模块 (不带路径、正文或审批摘要)"]
        S3["DSH 官方 Web 受控接入 (独立 Web Origin、保留上游鉴权、不替代桌面端验收)"]
        S4["单窗口画面预览 (本机授权只读起步；剪贴板与远程点击单独授权)"]
        S5["独立原生客户端 App (与 PWA WebAuthn 分开设计鉴权并独立验收)"]
        S6["第三方外部插件 (须待 OS 级文件/网络/子进程沙箱实测达标后再开放)"]
    end

    Core -.->|"逐项独立准入验收，互不替代"| Staged
```

---

## 三、 渐进式研发与验收路线图摘要

1. **阶段一（最小闭环 MVP：一个宿主 × 一个 CLI）**：
   - 先跑通 **Windows 宿主机 + 指定单个 WSL2 发行版指定普通用户下的 `Codex` CLI**（通过 `wsl.exe --distribution <D> --user <U>` 预检非 root 后直接托管，暂不引入通用 `mlca-wsl-helper`）。
   - 手机与电脑共用 Tailnet 内同一套可信 HTTPS + WebAuthn 网页端，仅做预登记会话查看、快照同步后的单写者手动输入、断线恢复和按设备即时撤销。
   - **首版验收聚焦四项硬指标**：① 未配对或到期/旧票据进不去业务通道（含 WSL 默认用户设为 `root` 时拒绝启动 `root` 工具）；② 手机撤销后已打开连接与并发握手立刻断开；③ 换网与两端接力不重复发指令、清屏/改尺寸后先恢复正确画面再开放输入、夺锁后旧队列零残留写入；④ MLCA 自身默认不额外存终端正文。
2. **阶段二（扩充平台与 CLI 待实测矩阵）**：
   - 补齐 Windows 原生与远程 Linux 服务器部署，逐个实测验证 `Claude Code`、`agy`、`dsh` CLI，每测通一项才按“实测版本 / 新建托管或接管已有 / 读写范围 / 所需授权”四要素更新兼容表。
3. **阶段三（高阶模块分项准入与独立验收）**：
   - 原生 App、DSH 官方 Web 独立 Origin 接入、单窗口只读预览及分步输入授权、仅传状态通知、内置只读适配器与 OS 沙箱化插件分别独立评估与验收。

---

## 四、 架构设计文档库导航

1. **[01 - 系统总体架构、会话托管边界与 WSL 非特权直连](docs/01-architecture-overview.md)**
   Tailnet（含加密 DERP 路径说明）网页拓扑、微内核模块边界、`vt100` 无头终端屏幕快照、非权威弱提示，以及显式固定并校验非 `root` Linux 用户的 `wsl.exe` 直连架构。
2. **[02 - WebAuthn 全链路鉴权、按工作区授权与隐私安全规范](docs/02-security-privacy-and-anti-risk.md)**
   宿主与 WSL 双层非特权铁律、同账号配置篡改风险警示、从首次配对/WebAuthn 登录到 WebSocket 票据交接与到期/并发撤销的完整闭环、按工作区授权与按设备撤销，以及 MLCA 无痕边界。
3. **[03 - 断线接力语义、快照渲染栅栏与二进制通信协议（Wire Protocol v1）](docs/03-wire-protocol-spec.md)**
   清屏/改尺寸 `screen_gen` 失效判定、接力夺锁“先快照渲染完成再开放输入”栅栏、底层 PTY 写入临界区锁核验与部分写入「未知」语义、按已发字节流控与二进制帧规范。
4. **[04 - 目标 AI 工具待实测矩阵、官方基线参考与桌面分级门槛](docs/04-ai-tool-integration-matrix.md)**
   全量标注“待实测”的四要素兼容表、DSH 官方 Web 部署与独立 Origin 隔离要求（明确不代替桌面端验收）、Antigravity 官方 Remote Control 与 ACP 参考定位、单窗口串流分级授权。
5. **[05 - 插件准入分级、内置只读适配器与 OS 沙箱门槛规范](docs/05-plugin-system-and-sdk-guide.md)**
   “独立进程 + 权限声明 ≠ OS 沙箱”定性、无回写权限的内置只读适配器、零路径/零正文状态通知，以及第三方插件开放前的内核级隔离实测标准。
6. **[06 - 渐进式路线图、推荐目录结构与预登记配置规范](docs/06-roadmap-and-project-structure.md)**
   “一个宿主 × 一个 CLI”阶段一详尽验收表（含 WSL 默认 `root` 拦截、票据到期与并发撤销、两端接力快照与队列截断实测）、工程目录规划与含 `wsl_user` 的 `config.toml` 范例。
7. **[07 - 真机部署预检与阶段一/二实机签收操作手册](docs/07-hardware-acceptance-runbook.md)**
   面向 Windows 11 + WSL2 + Tailnet MagicDNS HTTPS + iOS Safari / Android Chrome 的 `mlca config init`、`mlca doctor` 诊断预检与四大放行门禁真机实测步骤。
