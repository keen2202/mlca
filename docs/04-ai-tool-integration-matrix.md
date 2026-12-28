# 04 - 目标 AI 工具待实测矩阵、官方基线参考与桌面分级门槛

本文档定义 MLCA 对 **OpenAI Codex**、**Claude Code**、**Google Antigravity (`agy`)**、**DeepSeek Harness (`dsh`)** 等工具的接入边界、四要素待实测兼容表，以及对桌面端/Web 工作台与官方现成远程能力的定位区分。

> [!IMPORTANT]
> **当前验证状态诚实声明**：本项目阶段一与阶段二核心守护进程、双平台 PTY 驱动（Unix PTY / Windows ConPTY）、PWA 前端及自动化验收测试套件已编码完成（含本地 Linux 非 `root` 环境下 `agy` CLI 受控 PTY 启动自动化冒烟测试）；但 **Windows + WSL2、远程 Linux 平台在真实 Tailnet + 手机浏览器（iOS Safari / Android Chrome）下的端到端组合及表中四套工具完整交互目前仍为「待实测（Pending Verification）」状态**。在对应组合按 [07-hardware-acceptance-runbook.md](07-hardware-acceptance-runbook.md) 完成真机弱网、非特权身份、单写者接力与撤销闭环实测并填入具体版本号之前，任何一项均不得对外表述为“已支持”。

---

## 1. CLI 与桌面端接入的总体安全红线

1. **只启动宿主机预登记条目并校验非特权用户**：所有 CLI 会话必须由宿主机本地 `config.toml` 预先登记固定可执行路径、固定工作目录、固定参数（WSL2 工作区还须固定普通用户名 `wsl_user` 并在启动前实测 `UID != 0`），拒绝客户端传入任意命令行。
2. **终端输出仅做弱提示，绝不生成审批按钮**：守护进程不解析终端文本生成“允许 / 拒绝 / 始终允许”按钮；疑似交互停留仅置位非权威的「可能待查看」弱提示，用户必须在最新终端屏幕快照渲染完成后、持有单写者锁手动按键操作。
3. **诚实区分「启动新的托管会话」与「接管已打开会话」**：核心 PTY 托管模式仅管理由 `mlca-daemon` 拉起的受控进程，不劫持外部普通终端或桌面窗口中已经独立运行起来的进程。
4. **分清厂商官方远程通道、Web 部署与桌面本地会话**：不做未公开的私有内部服务桥接；官方 Web 模式接入必须使用独立浏览器来源（Separate Web Origin）并保留上游鉴权，且 **Web 模式验收不能代替桌面端（Desktop App）本地会话验收**。

---

## 2. 四要素标准化兼容矩阵（全部待实测）

每一项组合在后续研发中均须按 **① 实测平台与工具版本、② 会话建立模式、③ 读写能力范围、④ 所需前置授权** 逐格实测验收，未完成实测前状态固定保持为 **「待实测」**：

| 路线图阶段与当前状态 | 宿主平台与运行环境 | 目标工具与版本槽位 | 会话模式（新建托管 vs 接管已有） | 读写能力范围 | 所需前置授权 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **阶段一（首版 MVP）**<br>*状态：待实测* | Windows 11（非管理员） + 指定单个 WSL2 发行版（`wsl.exe` 指定普通用户直连） | **OpenAI Codex CLI**<br>*(实测版本：待填入)* | **启动新的托管会话**<br>（若预登记官方恢复参数，亦是由守护进程拉起新的托管 PTY 读取历史，非接管外部终端进程） | • `view`：只读观看终端画面与快照<br>• `write`：持有单写者锁且完成最新快照渲染确认后，手动键盘/粘贴输入与尺寸同步 | • Windows 非管理员 + WSL 预登记 `wsl_user` 实测 `UID != 0`<br>• `config.toml` 预登记工作区与工具<br>• Tailnet 可信 HTTPS + WebAuthn 配对与该工作区授权（新建/关闭需 `manage`） |
| **阶段二（扩覆盖）**<br>*状态：待实测* | Windows 11 原生 ConPTY / 远程 Linux 服务器（非 `root`） | **OpenAI Codex CLI**<br>*(各平台实测版本：待填入)* | **启动新的托管会话** | 同上 | 同上（Linux 宿主机强制 `euid != 0`） |
| **阶段二（扩覆盖）**<br>*状态：待实测* | Windows + WSL2 / Windows 原生 / 远程 Linux 服务器 | **Claude Code (`claude` CLI)**<br>*(各平台实测版本：待填入)* | **启动新的托管会话** | 同上；仅提供 `Esc`、`Tab`、`Shift+Tab`、方向键等物理等价按键栏，**无快捷审批按钮** | 同上 |
| **阶段二（扩覆盖）**<br>*状态：待实测* | Windows + WSL2 / Windows 原生 / 远程 Linux 服务器 | **Google Antigravity (`agy` CLI)**<br>*(各平台实测版本：待填入)* | **启动新的托管会话** | 同上；问答选项与确认均在原生终端画面看清后手动按键操作 | 同上 |
| **阶段二（扩覆盖）**<br>*状态：待实测* | Windows + WSL2 / Windows 原生 / 远程 Linux 服务器 | **DeepSeek Harness (`dsh` CLI / TUI)**<br>*(各平台实测版本：待填入)* | **启动新的托管会话** | 同上 | 同上 |
| **阶段三（独立验收）**<br>*状态：待实测* | 已通过对应 CLI 实测的宿主机 | **内置只读日志适配器**<br>*(按工具具体版本逐项验证日志格式)* | **附加只读文件观察** | **纯只读（Read-Only）**<br>（无任何写回 PTY 能力；输入必须切回核心单写者终端手动进行） | • 默认关闭，宿主机显式启用<br>• 设备具备该工作区 `view` 权限 |
| **阶段三（独立验收）**<br>*状态：待实测* | 本地电脑或远程服务器 | **DSH 官方 Web 模式**<br>*(按官方公开部署文档核验，**不可代替 DSH 桌面端会话验收**)* | **连接官方 Web 服务实例** | 由 DSH 官方 Web 工作台及上游鉴权决定 | • 分配**独立 Web Origin**（不与 MLCA 登录页同源）<br>• 完整保留 DSH 上游自身鉴权 |
| **阶段三（独立验收）**<br>*状态：待实测* | Windows / macOS / Linux 桌面宿主机 | **桌面单窗口画面串流**<br>（面向 DSH 桌面端等独立桌面 GUI 窗口） | **预览宿主机已打开的指定单个桌面窗口** | • **起步级**：纯只读画面预览<br>• **独立二次授权级**：剪贴板投递（单独开关）、窗口内远程点击（单独开关） | • 宿主机物理桌面用户**当面弹窗选定单窗口授权**<br>• 剪贴板与远程点击须在本机分别独立二次授权 |

---

## 3. CLI 预登记配置与 WSL 非特权绑定细节

在宿主机 `config.toml` 中，每条 CLI 工具与工作区均以静态字段声明。对于 WSL2 工作区，必须按微软 [WSL 基础命令文档](https://learn.microsoft.com/en-us/windows/wsl/basic-commands) 显式锁定非 `root` 普通用户 `wsl_user`：

```toml
# 示例：阶段一 Windows 宿主机托管指定 WSL2 发行版普通用户下的 Codex (待实测)
[[workspaces]]
id = "mlca-repo"
display_name = "MLCA 仓库 (WSL Ubuntu-24.04)"
kind = "wsl2"
distro = "Ubuntu-24.04"
wsl_user = "dev"                 # 必填：拒绝 "root" 或 "0"，启动前实测 id -u != 0 且 id -un == "dev"
cwd = "/home/dev/workspace/mlca"

[[tools]]
id = "codex-wsl"
display_name = "Codex CLI (WSL)"
family = "codex"
# 预检通过后以固定参数数组启动：
# wsl.exe --distribution Ubuntu-24.04 --user dev --cd /home/dev/workspace/mlca --exec /home/dev/.local/bin/codex
program = "/home/dev/.local/bin/codex"
args = []
allowed_workspaces = ["mlca-repo"]
```

---

## 4. 桌面端、官方 Web 模式与厂商官方方案的边界规范

### 4.1 DeepSeek Harness (`dsh`)：Web 模式与桌面端分开对待，强制独立 Origin

1. **DSH Web 验收不能代替 DSH 桌面端会话验收**：
   - DSH 桌面客户端（Desktop App）的本地窗口会话与独立部署的 `dsh` Web 服务在生命周期、存储上下文与鉴权入口上并不等价。测试通过 `dsh` Web 部署只代表 Web 工作台可用；若需远程查看已打开的 DSH 桌面端独立窗口，应按 §4.3 单窗口画面串流独立验收。
2. **遵循官方公开部署规范并完整保留上游鉴权**：
   - DSH Web 接入必须严格依据 **[DSH 官方公开部署指南 (Public Deployments)](https://deepseek-harness.github.io/deepseek-harness/en/guide/public-deployments)** 配置和验证上游自身的访问认证与安全设置，绝不关闭、剥离或代填上游鉴权，也不篡改注入上游前端 HTML/JS/CSS。
3. **强制独立浏览器来源（Separate Web Origin Isolation）**：
   - **严禁将 DSH Web 工作台反向代理在 MLCA 登录与控制页同一个 Origin（`https://<tailnet_fqdn>:<mlca_port>/...` 子路径）之下**！
   - 若共用同一 Origin，DSH 工作台内的前端脚本或扩展将处于与 MLCA 控制页相同的浏览器同源上下文中，可能影响会话 Cookie（如 `__Host-mlca_sid`）、WebAuthn 作用域或引发 CSP 策略冲突。
   - 正确做法：为 DSH Web 分配**完全独立的浏览器 Origin**（例如在 Tailnet 接口上使用独立 HTTPS 端口 `https://<tailnet_fqdn>:<dsh_port>` 或独立 Tailscale 服务子域名），由浏览器同源策略实现天然隔离。

### 4.2 Google Antigravity：善用官方现成基线，不做私有内部桌面桥

1. **为什么不做私有内部服务桥**：
   - 运行中的 Antigravity 语言服务器内部使用的 `ConversationService` 并非面向外部第三方控制器公开承诺的授权接口。MLCA 坚持不探测其他进程环境变量或窃取内部 CSRF 令牌去搭建私有桌面桥。
2. **现成官方远程基线参考（[Antigravity Remote Control](https://antigravity.google/docs/remote-control/)）**：
   - Google 官方提供的 **Remote Control** 功能**已经原生支持在手机浏览器上继续桌面会话或正在运行的 `agy` 会话**。
   - 开发者可以直接使用非敏感项目先行体验这一官方远程方案；但在架构选型上需明确区分边界：官方 Remote Control 经由 **Google 厂商服务通道**，而 MLCA 的定位是**严格限制在用户自有 Tailnet 私网内托管预登记 CLI 会话（不经过业务厂商远程控制通道）**，两者适用场景不同。
3. **未来结构化交互与审批的评估方向（[Antigravity ACP](https://antigravity.google/docs/ide/extensions/acp/)）**：
   - 在阶段一/二完成 `agy` CLI 标准托管 PTY 实测之后，若未来需要评估结构化消息流或与具体请求强绑定的结构化一次性审批事件，官方公开文档化的 **[ACP (Agent Client Protocol)](https://antigravity.google/docs/ide/extensions/acp/)** 是比终端文本匹配更规范的评估对象。
   - **能力边界说明**：ACP 是一种由客户端按标准协议拉起并与 Agent 进程通信的接口规范，**不能将其表述或设计成“可凭空接管外部任意已打开的 Antigravity 桌面 GUI 进程”**。

### 4.3 桌面单窗口画面串流分级授权门槛（阶段三独立验收）

针对无独立 Web 模式且确需在私网内远程查看的本地桌面窗口，严格执行三步递进本机授权：

```mermaid
flowchart LR
    Step1["门槛 1 (默认起步)：宿主机物理桌面当面选定单窗口 + 纯只读画面预览 (0 输入注入)"]
    Step2["门槛 2 (独立二次开关)：宿主机本机单独勾选‘允许受控剪贴板投递’"]
    Step3["门槛 3 (独立高危开关)：宿主机本机单独勾选‘允许目标窗口内相对坐标点击’"]

    Step1 -->|"默认阻断一切输入"| Step2 -->|"默认阻断点击"| Step3
```

- 禁止从远程手机静默开启屏幕或窗口捕获；仅允许通过宿主机本地 `mlca window list` / `mlca window grant --interactive` 当面选定单个非全屏窗口并完成物理确认（Windows 弹出原生 `MessageBoxW`，Linux 需 TTY 明确键入 `yes`）；剪贴板仅写入宿主系统剪贴板（绝不自动发送 `Ctrl+V`），点击须经目标窗口实时客户区坐标映射与防遮挡核验；只读预览、剪贴板投递与窗口内点击三项权限在宿主机本地分开开关、分别独立验收。
