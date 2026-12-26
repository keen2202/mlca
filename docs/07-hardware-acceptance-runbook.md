# 07 - 真机部署预检与阶段一/二实机签收操作手册

本手册面向已完成自动化测试构建的 `mlca` 守护进程（Windows `mlca.exe` 与 Linux `mlca`），提供在**真实 Tailnet 私网 + 可信 MagicDNS HTTPS 证书 + iOS Safari / Android Chrome / 桌面浏览器**环境下完成阶段一四大硬性放行门禁与阶段二兼容表签收的标准操作步骤。

---

## 1. 部署前环境准备与 `mlca doctor` 一键预检

### 1.1 前置条件检查
1. **宿主机账号**：确认当前登录账号为**普通非特权用户**（Linux 下 `id -u != 0`；Windows 下使用未提权的普通 PowerShell 终端，非“以管理员身份运行”）。
2. **Tailscale 与可信 HTTPS 证书**：
   - 在 Tailscale 管理后台启用 **MagicDNS** 与 **HTTPS Certificates**；
   - 在宿主机获取完整证书链与私钥（注意保留私钥仅当前用户可读）：
     ```bash
     mkdir -p ~/.config/mlca/certs && chmod 700 ~/.config/mlca ~/.config/mlca/certs
     tailscale cert \
       --cert-file ~/.config/mlca/certs/host.crt \
       --key-file  ~/.config/mlca/certs/host.key \
       "<your-machine>.<your-tailnet>.ts.net"
     chmod 600 ~/.config/mlca/certs/host.key
     ```

### 1.2 生成并校验预登记 `config.toml`
- **Windows + WSL2 宿主机（阶段一标准拓扑）**：
  ```powershell
  .\mlca.exe config init `
    --mode wsl2 `
    --fqdn "<your-machine>.<your-tailnet>.ts.net" `
    --distro "Ubuntu-24.04" `
    --wsl-user "dev" `
    --cwd "/home/dev/workspace/project" `
    --program "/home/dev/.local/bin/codex"
  .\mlca.exe config validate
  ```
- **远程 Linux 宿主机（阶段二扩展拓扑）**：
  ```bash
  ./mlca config init \
    --mode local \
    --fqdn "<your-machine>.<your-tailnet>.ts.net" \
    --cwd "/home/dev/workspace/project" \
    --program "/home/dev/.local/bin/agy"
  ./mlca config validate
  ```

### 1.3 运行 `mlca doctor` 全项预检
启动服务前执行宿主机自检，确认 8 类检查（非特权身份、配置 schema、TLS 完整信任链与 SAN、Tailscale 私网接口、`tailscaled` LocalAPI 与 Exit Node 状态、工作区与 WSL2 非 `root` 实测、预登记工具可执行性、密钥文件权限）全部无 `FAIL`：
```bash
./mlca doctor
# 如需导出结构化实测归档报告：
./mlca doctor --json
```

---

## 2. 阶段一四大放行门禁真机签收清单

仅当以下四组正向与负面/竞态用例在真实设备上全部通过后，方可签收阶段一并填入 [04-ai-tool-integration-matrix.md](04-ai-tool-integration-matrix.md)：

### 门禁一：身份、网络分层与 WSL 非 `root` 穿透门禁
1. **特权启动拒绝**：在 Linux `sudo ./mlca start` 或 Windows 管理员提权终端运行 `.\mlca.exe start`，确认进程立即拒绝启动并以 **Exit Code `77`** 退出。
2. **WSL 默认 `root` 负面拦截**：
   - 在 Windows 宿主机临时将测试发行版默认用户设为 `root`（如 `ubuntu2404.exe config --default-user root`）；
   - 验证 `config.toml` 缺失 `wsl_user` 或填 `"root"` / `"0"` 时，`mlca config validate` 与 `mlca start` 100% 拒绝加载；
   - 验证 `wsl_user = "dev"`（合法普通用户）时，`mlca doctor` 与 `session.create` 预检通过，且 WSL 内受控进程实测 `ps -o user=,uid=,comm=` 显示 `UID != 0`（测试完毕后将发行版默认用户恢复为 `dev`）。
3. **私网绑定与未配对隔离**：
   - 启动 `mlca start` 后，执行 `ss -tlnp`（Linux）或 `netstat -ano`（Windows），确认仅监听 `100.64.x.x` / `fd7a:115c:a1e0::` 地址，物理局域网 IP 与 `0.0.0.0` 零监听；
   - 使用同账号下**尚未配对**的手机访问 `https://<fqdn>:8443/`，确认仅能加载不含任何工作区/会话信息的静态配对登录壳，直接请求 `/v1/auth/ws-ticket` 或 `/v1/ws` 返回 `401`。
4. **连接期硬到期准时踢断（`4403`）**：
   - 临时在测试配置将 `session_idle_ttl_secs = 20`、`session_abs_ttl_secs = 30`，配对登录后保持 WebSocket 打开且不点续期；
   - 确认到点瞬间服务端主动推送 **`Close(4403, "session_expired")`** 断开连接、释放单写者锁并退回登录页，托管 CLI 进程继续存活。

### 门禁二：按设备即时撤销与并发握手竞态（`4401`）
1. 在宿主机执行配对命令并在 **iOS Safari** / **Android Chrome** 扫码完成 Passkey 注册：
   ```bash
   ./mlca pair --label "Mobile-Phone" --workspaces mlca-main --perms view,write,manage
   ./mlca devices list
   ```
2. 手机端创建或挂载会话、获取单写者锁并持续输入；同时在手机另一标签页触发重新连接/刷新，此时在宿主机执行：
   ```bash
   ./mlca devices revoke <DEVICE_ID>
   ```
3. **通过判据**：已打开的 WebSocket 立即收到 `Close(4401, "device_revoked")` 断连且不再自动重连，并发握手零漏网进入业务面，单写者锁立即释放供桌面端接管，后台 CLI 会话不中断。

### 门禁三：弱网切网、清屏/改尺寸接力栅栏与「未知」输入语义
1. **清屏/改尺寸接力栅栏**：
   - 桌面浏览器持有写锁执行 `clear` 或进入全屏 TUI 并改变窗口大小后保持静止；
   - 手机点击 **`[接管输入权]`**，确认界面先锁定在 **「正在同步最新画面…」**，收到完整 `0x03 SCREEN_SNAPSHOT` 并完成 `xterm.js` 渲染回发 `0x04 FLOW_ACK` 后才解锁键盘与按键栏，画面无折行错乱。
2. **切网不自动补发**：
   - 在手机草稿抽屉点击发送瞬间切换飞行模式/蜂窝网络，重连后确认未收到回执的输入**绝不自动重发**，顶部弹出黄色 **「上一条输入是否已完整提交未知」** 告警条且草稿框保留原文。
3. **高输出折叠背压恢复**：
   - 在弱网限速下运行高频输出命令，确认传输进入折叠态后点击辅助按键栏 `Ctrl+C` 仍可中断，输出停止后自动收到最新快照恢复实时画面。

### 门禁四：MLCA 自身零额外正文落盘核验
1. 关闭会话（`./mlca sessions close <ID>`）并正常停止守护进程（`Ctrl+C` / `SIGTERM`）；
2. 检查 `~/.config/mlca/`、`data_dir` 与 `/tmp` 目录：除 `config.toml`、TLS 证书与仅存设备公钥元数据的 `devices.json` 外，**零终端正文日志文件、零 Core Dump**；
3. 打开桌面与手机浏览器开发者工具检查 `Application` -> `Local Storage`、`Session Storage`、`IndexedDB`、`Cache Storage` 及 `Service Workers`：**全部为空**；切后台超过 `browser_idle_clear_secs`（默认 120 秒）后自动断连并清空终端 DOM。

---

## 3. 签收记录回填规范

每完成一组「宿主平台 × 目标 CLI」的上述全套实机测试后，按以下四要素更新 [04-ai-tool-integration-matrix.md](04-ai-tool-integration-matrix.md)：
1. **宿主机系统版本与内核/WSL 发行版版本**（例如 `Windows 11 24H2 + WSL2 Ubuntu 24.04.5`）；
2. **目标 CLI 精确版本号**（例如通过受控会话内 `--version` 实测确认的版本）；
3. **实测控制端浏览器及系统版本**（如 `iOS 18 Safari`、`Android 15 Chrome`、桌面 Chrome/Edge）；
4. **维持诚实边界描述**（仅标注「启动新的托管会话」，不扩大解释为接管外部独立进程）。
