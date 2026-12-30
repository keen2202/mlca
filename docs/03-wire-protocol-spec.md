# 03 - 断线接力语义、快照渲染栅栏与二进制通信协议（MLCA Wire Protocol v1）

在移动弱网切换与手机/电脑双端接力场景下，协议必须解决四个底层一致性问题：**① 清屏或改尺寸后旧字节偏移画面失真；② 接力瞬间在尚未看清最新画面前盲打误触；③ 夺锁或撤销后旧连接排队输入继续穿透写入 PTY；④ 高吞吐跳过字节导致流控窗口死锁**。

本文档按**“先定状态、接力栅栏与 PTY 写入边界语义，再定二进制帧与 RPC 接口，最后绑定协议层实测验收”**的顺序定义 **MLCA Wire Protocol v1**。

---

## 1. 核心状态、接力画面栅栏与 PTY 写入边界语义

所有服务端与客户端实现必须严格遵守以下五项协议不变量（Invariants）：

### 1.1 会话存续与单调不复用 ID 语义
- **断线或撤销不中断原会话**：客户端网络断开、票据到期（`4403`）或设备被撤销（`4401`），仅退订该连接的输出流、清空其待写输入队列并释放其持有的单写者锁，宿主机托管的 PTY 进程继续正常运行。
- **`session_id` 全局单调不复用**：守护进程运行期内 `session_id (u32)` 严格单调递增，已关闭会话的 ID 绝不分配给新建会话，防止断线端重连时误把新建会话当作旧会话做增量续传。

### 1.2 画面失效判定与“接力先恢复画面、渲染完再开放输入”栅栏

仅凭字节偏移 `pty_offset` 判断能否增量恢复在终端场景下是不充分的：当后台发生清屏（`\x1b[2J` / `\x1b[3J` / `\x1bc`）、进出 Alternate Screen（`\x1b[?1049h` / `\x1b[?1049l`）或另一端修改了终端行列尺寸（`resize`）时，**即便此后 `pty_offset` 几乎没有增长，客户端旧屏幕缓冲也已彻底失效**。

1. **屏幕结构纪元号 `screen_gen (u64)`**：
   - 服务端为每个会话维护单调递增的 `screen_gen`（会话创建时为 `1`；每次发生终端行列变更、清屏控制序列或 Alternate Screen 模式切换时，`screen_gen += 1`）。
   - 客户端重连调用 `session.attach` 时，**仅当同时满足**：① `lastSeenScreenGen == current_screen_gen`；② 客户端当前缓存尺寸 `== current_pty_size`；③ 断线缺口完整保留在内存 `RingBuffer` 内且 `<= 32 KiB` 时，才允许补发增量 `0x01` 帧。**凡发生过清屏、Alternate Screen 切换、尺寸改变或会话新建，一律强制先下发完整 `0x03 SCREEN_SNAPSHOT`**。
2. **接力夺锁的快照渲染完成栅栏（Snapshot Render Barrier）**：
   - 同一会话同一时刻最多只有 **1 条**连接持有单写者租约（`lease_epoch: u64`）。
   - 当客户端调用 `session.acquire_write { sessionId, cols, rows }` 接力夺锁时，**绝不允许立刻开放输入**：
     1. 服务端原子递增 `lease_epoch`、按新写者的 `(cols, rows)` 同步调整 PTY 与 `vt100` 尺寸（若尺寸改变则递增 `screen_gen`），并立即向该新写者下发一帧最新的完整 **`0x03 SCREEN_SNAPSHOT`**（记该帧的累计下发字节序号为 `sync_wire_seq`）；
     2. 服务端将该写锁置于 **`SyncPending { required_wire_seq: sync_wire_seq }`** 锁定子状态，并在 RPC 响应中返回 `{ leaseEpoch, syncWireSeq: sync_wire_seq }`；
     3. **客户端渲染栅栏**：前端在收到该 `0x03` 快照并完成 `xterm.js` 渲染完成回调（`xterm.write(data, callback)`）之前，必须保持**只读锁定态（「正在同步最新画面…」）**；渲染回调完成后才回发 `0x04 FLOW_ACK(acked_wire_bytes >= sync_wire_seq)` 并解锁本地键盘与输入框；
     4. **服务端硬拦截栅栏**：在收到该写者 `acked_wire_bytes >= sync_wire_seq` 的 `0x04 FLOW_ACK` 将状态切换为 **`Ready`** 之前，任何提前到达的 `0x02 PTY_STDIN` 一律被服务端拒绝（回发 `0x05 INPUT_ACK(RejectedSyncPending)`），从协议层杜绝在旧画面或折行重排半途中盲打落入字符。

### 1.3 底层 PTY 写入临界区核验、旧队列清空与部分写入「未知」语义

写锁与设备存活校验**绝不能只停留在 WebSocket 收包入口层**，必须一直贯通到底层操作系统 PTY 主设备写入系统调用（`pty_master.write()`）的临界区边界：

1. **夺锁、到期或撤销时立即清空旧待写队列**：
   - 每个会话仅设单一受会话写互斥锁保护的串行写入器，禁止各连接维护脱离写锁管控的异步后台刷盘队列。
   - 一旦发生另一端 `acquire_write` 夺锁、本端主动 `release_write`、权限被降级、会话票据到期（`4403`）或设备被撤销（`4401`），服务端在同一锁临界区内**立即丢弃旧 `lease_epoch` 队列中所有尚未进入底层 `pty_master.write()` 的排队输入帧**（若旧连接仍在线则逐帧返回 `RejectedNotWriter`），确保夺锁或撤销生效时刻之后 **0 字节** 旧排队数据能继续写入 PTY。
2. **即将写入 PTY 前的原子二次核验（Check-at-Sink）**：
   - 每一帧 `0x02 PTY_STDIN` 即将调用操作系统 `write()` 前，必须在持有会话写锁的状态下原子确认：① 关联 `AuthSession` 未到期且 `device_id` 未被撤销；② `conn_id` 仍是当前写者且 `frame.lease_epoch == current_lease_epoch`；③ 写者状态已通过快照栅栏处于 `Ready`。任一条件不满足立即放弃写入。
3. **完整写入才回执 `Delivered`，部分写入或断线一律标为「未知」且不补发**：
   - **完整写入（`0x00 Delivered`）**：仅当该帧的全部负载字节（含 `BracketedPaste` 起止序列）均已 100% 写入底层 OS PTY 描述符后，才回发 `0x05 INPUT_ACK(Delivered)`。
   - **部分写入或中途打断（`0x06 AmbiguousPartial`）**：若在写入多字节粘贴负载中途遭遇底层管道满超时、系统调用中断或并发撤销/夺锁抢占，导致仅有部分字节写入或写入结果无法确知（`0 < written < total` 或 I/O 异常），服务端立即停止继续写入残余半截字节（**绝不自动重试补写**），并回发 `0x05 INPUT_ACK(AmbiguousPartial)`。
   - **客户端禁止自动补发铁律**：无论是网络断线导致未收到 `INPUT_ACK`，还是收到 `0x06 AmbiguousPartial`，客户端**严禁自动重发该输入帧**，必须在界面显著标为 **「上一条输入是否已完整提交未知 — 请先核对当前最新终端画面再决定是否手动处置」** 并保留草稿原文。

### 1.4 背压流控窗口语义：严格按“实际已下发字节”计量，杜绝折叠死锁

为防止持续高输出压垮弱网客户端，同时避免因跳过字节导致流控窗口永久卡死，每个 `(Connection, Session)` 挂载实例严格分离两个计数器：

- **`pty_offset (u64)`**：会话 PTY 自启动以来产出的全局逻辑字节偏移（仅在 `screen_gen` 与终端尺寸均未改变时辅助判断短时闪断缺口）。
- **`wire_seq (u64)`**：当前连接自本次 `session.attach` 起，服务端**实际向该连接发出的** `0x01` 与 `0x03` 帧显示负载累计字节数（折叠期间跳过未发的 PTY 输出**绝不计入** `wire_seq`）。

流控状态转移规则：
1. 在途未确认字节量定义为：**`in_flight = sent_wire_bytes - acked_wire_bytes`**。
2. 当 `in_flight > HIGH_WATERMARK (256 KiB)` 时，连接进入 `Coalescing` 折叠态，暂停向该连接发 `0x01` 帧（`sent_wire_bytes` 停止增长；服务端本地 `vt100` 与 `pty_offset` 继续更新；客户端上行控制帧保持零阻塞）。
3. 当客户端消费完在途数据回发 `0x04 FLOW_ACK` 使 **`in_flight <= LOW_WATERMARK (64 KiB)`** 时，服务端立即导出一帧最新 `0x03 SCREEN_SNAPSHOT`（将其负载长度累加进 `sent_wire_bytes`，携带最新 `pty_offset` 与 `screen_gen`），退出折叠态并恢复实时流。

```mermaid
stateDiagram-v2
    [*] --> Streaming : session.attach (sent_wire_bytes = 0, acked_wire_bytes = 0)
    Streaming --> Streaming : 下发 0x01 帧 (sent_wire_bytes += len, in_flight <= 256 KiB)
    Streaming --> Coalescing : in_flight > 256 KiB (暂停发 0x01，sent_wire_bytes 冻结；本地 vt100 继续更新)
    Coalescing --> Coalescing : PTY 继续高速产出 (仅推进 pty_offset 与 screen_gen，不增加 sent_wire_bytes)
    Coalescing --> SendSnapshot : 收到 0x04 FLOW_ACK 使 (sent_wire_bytes - acked_wire_bytes) <= 64 KiB
    SendSnapshot --> Streaming : 下发最新 0x03 SCREEN_SNAPSHOT (sent_wire_bytes += snap_len) 并恢复实时流
```

---

## 2. WebSocket 准入握手与二进制混合帧定义

### 2.1 WebSocket 升级与连接期失效约定（衔接 `02 §3.2`）
- **升级端点**：`wss://<tailnet_fqdn>:<port>/v1/ws`
- **交票方式**：客户端先通过已认证的 `POST /v1/auth/ws-ticket` 获取 15 秒单次即焚 `ws_ticket`，再以 `Sec-WebSocket-Protocol: mlca.v1, ticket.<ws_ticket>`（同源自动携带 `__Host-mlca_sid` Cookie 与 `Origin` 头）发起升级；服务端锁内原子核验 `Origin`、`tailscaled WhoIs`、主会话未到期、单次销毁 `ws_ticket` 及设备未撤销后返回 `101 Switching Protocols`（选中子协议 `mlca.v1`）。
- **标准关闭状态码（WebSocket Close Codes）**：
  - `4401`（`device_revoked`）：设备已被撤销或不再拥有任何工作区权限，客户端不得自动重连；
  - `4403`（`session_expired`）：主会话票据已到期且未完成 WebAuthn `reassert` 续期，客户端退回登录页重新触发 WebAuthn 断言；
  - `4408`（`protocol_or_ticket_violation`）：票据无效或帧格式违规。

### 2.2 二进制混合帧精确结构（Big-Endian）

所有帧均通过 WebSocket Binary Message 传输，首字节为 `FrameType`。

#### (1) `0x01 PTY_STDOUT`（29 字节定长头 + 原始终端输出字节）

```text
Byte 0       : 0x01 (PTY_STDOUT)
Byte 1..4    : session_id (u32 BE)
Byte 5..12   : wire_seq (u64 BE)      -- 当前连接累计已下发的显示负载末尾字节数 (用于 FLOW_ACK 与快照栅栏)
Byte 13..20  : pty_offset (u64 BE)    -- 会话全局逻辑 PTY 字节偏移
Byte 21..28  : screen_gen (u64 BE)    -- 当前屏幕结构纪元号 (清屏 / Alternate Screen / 改尺寸时递增)
Byte 29..N   : raw_pty_bytes          -- 原始终端输出字节切片
```

#### (2) `0x02 PTY_STDIN`（18 字节定长头 + 手动输入负载）

```text
Byte 0       : 0x02 (PTY_STDIN)
Byte 1..4    : session_id (u32 BE)
Byte 5..12   : lease_epoch (u64 BE)   -- 客户端持有的单写者租约纪元号
Byte 13..16  : client_input_id (u32 BE)-- 当前连接内单调递增的输入请求 ID
Byte 17      : input_mode (u8)
                 0x00 = RawBytes       (用户手动敲击的键盘字节或修饰键序列)
                 0x01 = BracketedPaste (手动粘贴的纯文本，服务端包裹 \x1b[200~...\x1b[201~ 原子写入)
Byte 18..N   : input_bytes
```

> [!NOTE]
> 协议不包含任何自动审批动作帧。服务端仅在连接关联票据未到期、持有匹配的 `lease_epoch` 且已完成最新快照同步栅栏（`WriterState::Ready`）时，才在会话写互斥锁内向底层 PTY 写入。

#### (3) `0x03 SCREEN_SNAPSHOT`（34 字节定长头 + 完整屏幕快照负载）

```text
Byte 0       : 0x03 (SCREEN_SNAPSHOT)
Byte 1..4    : session_id (u32 BE)
Byte 5..12   : wire_seq (u64 BE)      -- 计入本快照负载长度后的连接累计已下发字节数 (用于 FLOW_ACK 渲染确认)
Byte 13..20  : pty_offset (u64 BE)    -- 生成本快照瞬间的会话全局逻辑 PTY 字节偏移
Byte 21..28  : screen_gen (u64 BE)    -- 生成本快照瞬间的屏幕结构纪元号
Byte 29..30  : cols (u16 BE)          -- 快照对应的终端列宽
Byte 31..32  : rows (u16 BE)          -- 快照对应的终端行高
Byte 33      : flags (u8)             -- Bit 0: 1=Zstd 压缩 (RFC 8878) / 0=未压缩; Bit 1: 1=处于 Alternate Screen
Byte 34..N   : snapshot_payload       -- vt100 导出的完整屏幕重置与重绘 ANSI 序列 + 可见回滚尾部 (当 Bit 0=1 时为标准 RFC 8878 Zstd 帧，客户端强制执行 <= 8 MiB 有界解压校验；wire_seq 严格按本帧线缆实际发送负载长度计量)
```

#### (4) `0x04 FLOW_ACK`（13 字节定长流控与快照渲染确认帧）

```text
Byte 0       : 0x04 (FLOW_ACK)
Byte 1..4    : session_id (u32 BE)
Byte 5..12   : acked_wire_bytes (u64 BE) -- 客户端 xterm.js 已实际完成渲染回调的最新 wire_seq 值
```

- 该帧同时承担两项职责：① 推进流控滑动窗口（释放 `in_flight` 额度）；② 当新写者处于 `SyncPending { required_wire_seq }` 时，客户端渲染完最新快照回发 `acked_wire_bytes >= required_wire_seq` 即正式解锁服务端 `WriterState::Ready`。

#### (5) `0x05 INPUT_ACK`（10 字节定长输入结果回执帧）

```text
Byte 0       : 0x05 (INPUT_ACK)
Byte 1..4    : session_id (u32 BE)
Byte 5..8    : client_input_id (u32 BE)
Byte 9       : status (u8)
                 0x00 = Delivered            (整帧字节已 100% 完整写入底层 OS PTY)
                 0x01 = RejectedViewOnly     (设备无该工作区 write 权限，0 字节写入)
                 0x02 = RejectedNotWriter    (未持有写锁，或写锁已被夺走导致排队帧被清空，0 字节写入)
                 0x03 = RejectedSessionDead  (目标会话已退出，0 字节写入)
                 0x04 = RejectedRateLimited  (触发高频限流，0 字节写入)
                 0x05 = RejectedSyncPending  (尚未完成接力后的最新快照渲染确认栅栏，0 字节写入)
                 0x06 = AmbiguousPartial     (写入中途遭遇 I/O 中断或抢占，可能已部分写入：前端必须标为‘未知’且禁止补发！)
```

#### (6) `0x20 PLUGIN_READONLY`（14 字节定长头 + 单向只读扩展负载，仅服务端 -> 客户端）

```text
Byte 0       : 0x20 (PLUGIN_READONLY)
Byte 1..4    : stream_id (u32 BE)     -- 关联当次 `transcript.read` RPC 请求的流编号
Byte 5..12   : byte_offset (u64 BE)   -- 当前只读切片在目标文件内的起始字节偏移
Byte 13      : flags (u8)             -- Bit 0: 1=已达文件末尾 (EOF) / 0=仍有后续内容
Byte 14..N   : readonly_bytes         -- 只读日志字节切片 (单帧上限 2 MiB；客户端若反向发送 0x20 将被 4408 断开)
```

#### (7) `0xFE PING` 与 `0xFF PONG`（9 字节定长应用层保活心跳帧）

```text
Byte 0       : 0xFE (PING) 或 0xFF (PONG)
Byte 1..8    : timestamp_ms (u64 BE)  -- 发送端毫秒时间戳，对端收到 0xFE 后原样回显 0xFF
```

---

## 3. 两端接力“先恢复画面、再开放输入”完整时序

```mermaid
sequenceDiagram
    participant Desktop as "电脑浏览器 (原写者 epoch=1, 120×40)"
    participant Daemon as "mlca-daemon (会话 #1 串行 PTY 控制器)"
    participant Mobile as "手机浏览器 (请求接力夺锁 88×34)"

    Note over Desktop,Daemon: 电脑端刚执行过清屏 (screen_gen 升至 4)，且排队发出了多帧输入
    Mobile->>Daemon: 1. RPC: session.acquire_write { sessionId: 1, cols: 88, rows: 34 }
    Note over Daemon: 锁内原子操作：① 切换写者至手机 (epoch=2) 并清空电脑未落盘排队帧；② Resize PTY 至 88×34 (screen_gen=5)；③ 生成完整快照 (wire_seq=9200) 并置手机为 SyncPending(9200)
    Daemon-->>Desktop: 2. RPC 通知: session.write_lease_changed { youAreWriter: false, leaseEpoch: 2 } + 清空帧返回 0x05(RejectedNotWriter)
    Daemon-->>Mobile: 3. RPC 响应: { leaseEpoch: 2, writerState: "sync_pending", syncWireSeq: 9200 }
    Daemon-->>Mobile: 4. 下发 0x03 SCREEN_SNAPSHOT (wire_seq=9200, screen_gen=5, cols=88, rows=34)

    Note over Mobile: 快照渲染完成前手机输入框保持只读锁定 (若抢跑发 0x02 会被服务端以 0x05 RejectedSyncPending 拦截)
    Mobile->>Mobile: 5. xterm.reset() + xterm.write(snapshot, onRendered) 渲染回调完成
    Mobile->>Daemon: 6. 发送 0x04 FLOW_ACK { sessionId: 1, acked_wire_bytes: 9200 }
    Note over Daemon: 确认 acked_wire_bytes >= 9200，手机写锁状态由 SyncPending 晋升为 Ready！
    Note over Mobile: 手机端看清最新 88×34 真实画面后解锁输入栏
    Mobile->>Daemon: 7. 发送 0x02 PTY_STDIN (lease_epoch=2, client_input_id=1, "ls\r")
    Daemon-->>Mobile: 8. 底层 PTY 完整写完 3 字节后回发 0x05 INPUT_ACK (status=0x00 Delivered)
```

---

## 4. 控制信道（`0x10 CONTROL_RPC`）JSON-RPC 2.0 规范

所有控制请求在执行前均同步核验关联 `AuthSession` 未过期、设备未被撤销，以及目标会话所属工作区在该设备的 `allowed_workspaces` 授权列表内。

### 4.1 核心数据结构（TypeScript Schema）

```typescript
export interface RegisteredWorkspace {
  workspaceId: string;
  displayName: string;
  environmentLabel: string;   // 如 "wsl2:Ubuntu-24.04 (user: dev)"
}

export interface RegisteredTool {
  toolId: string;
  displayName: string;
  family: "codex" | "claude-code" | "antigravity" | "dsh" | "custom";
  compatibleWorkspaces: string[];
}

export interface SessionSummary {
  sessionId: number;          // 全局单调递增，永不复用
  workspaceId: string;
  toolId: string;
  title: string;
  cols: number;
  rows: number;
  screenGen: number;          // 当前屏幕结构纪元号
  createdAtUnixMs: number;
  state: "starting" | "active" | "quiet" | "exited";
  exitCode: number | null;
  attentionHint: "none" | "maybe_waiting_input"; // 非权威弱提示，无正文摘录、无审批按钮
  writeLease: {
    leaseEpoch: number;
    hasActiveWriter: boolean;
    youAreWriter: boolean;
    writerReady: boolean;     // false 表示处于 SyncPending，需等最新快照渲染 ACK 后才可输入
    youCanAcquire: boolean;
  };
}
```

### 4.2 控制信道方法与工作区权限映射表

| 方法名（Method） | 方向 | 所需工作区角色 | 参数（Params） | 返回值或行为（Result） |
| :--- | :--- | :--- | :--- | :--- |
| `catalog.list` | Client -> Server | 任意已认证设备 | `{}` | 返回该设备获权可见的 `workspaces`、`tools`、当前设备角色映射、会话票据到期时间戳 `sessionExpiresAtMs` 及可选的 `exitNodeWarning` |
| `session.list` | Client -> Server | 目标工作区 `view` | `{}` | 仅返回该设备拥有 `view` 权限的工作区下的托管会话列表 |
| `session.create` | Client -> Server | 目标工作区 **`manage`** | `{ workspaceId, toolId, cols, rows }` | 查预登记表、动态复检 Tailscale Exit Node 状态并完成非特权（含 WSL `UID != 0`）预检后拉起托管会话，返回 `{ session, exitNodeWarning? }` |
| `session.attach` | Client -> Server | 目标工作区 `view` | `{ sessionId, lastSeenPtyOffset?, lastSeenScreenGen?, viewCols?, viewRows?, acceptZstd? }` | 默认以只读观察态订阅；若 `screenGen` 或尺寸有变则强制立即下发完整 `0x03 SCREEN_SNAPSHOT`（当 `acceptZstd: true` 且快照 `>= 512B` 具正压缩收益时下发 RFC 8878 Zstd 压缩帧） |
| `session.detach` | Client -> Server | 目标工作区 `view` | `{ sessionId }` | 退订输出流；若持有写锁则清空待写队列并释放写锁 |
| `session.acquire_write` | Client -> Server | 目标工作区 **`write`** | `{ sessionId, cols, rows, acceptZstd? }` | 原子夺锁、清空原写者未落盘队列、同步尺寸并强制下发最新 `0x03` 快照（支持 `acceptZstd` 自适应压缩），返回 `{ leaseEpoch, writerState, syncWireSeq }`（进入 `SyncPending` 栅栏） |
| `session.release_write` | Client -> Server | 目标工作区 `write` | `{ sessionId }` | 清空自身待写队列并退回只读观察模式 |
| `session.resize` | Client -> Server | **`write` + 当前写者** | `{ sessionId, leaseEpoch, cols, rows, pixelW?, pixelH? }` | 仅当 `leaseEpoch` 匹配时更新尺寸、推进 `screen_gen`、重新进入 `SyncPending` 下发最新快照并同步观察者，返回 `{ cols, rows, screenGen, writerState, syncWireSeq? }` |
| `session.close` | Client -> Server | 目标工作区 **`manage`** | `{ sessionId }` | 终止托管进程组并清零重置内存 `RingBuffer` 与 `vt100` 屏幕矩阵 |
| `transcript.list` | Client -> Server | 目标工作区 `view`（且需启用 `readonly_transcript_adapter`） | `{ workspaceId }` | 列出本地 `local` 或非 `root` `wsl2` 工作区内通过 `canonicalize()` / Linux `realpath` 与敏感凭证黑名单过滤的安全只读日志文件 |
| `transcript.read` | Client -> Server | 目标工作区 `view`（且需启用 `readonly_transcript_adapter`） | `{ workspaceId, relativePath, byteOffset?, maxBytes? }` | 校验非 `root` 身份（`wsl2`）、符号链接未越界且非敏感凭证文件后，通过 `0x20 PLUGIN_READONLY` 单向帧下发只读切片并返回 `{ streamId, byteOffset, byteLen, totalSizeBytes, eof }` |
| `window.status` | Client -> Server | 目标工作区 `view`（且需启用 `single_window_preview`） | `{ workspaceId }` | 查询宿主机本地 `mlca window grant` 当前是否对该工作区授予了单窗口预览（无远程开启接口） |
| `window.capture` | Client -> Server | 目标工作区 `view`（需本机激活单窗口授权） | `{ workspaceId }` | 通过真实 OS 单窗口后端（Win32 `PrintWindow` / Linux X11 `XGetImage`）捕获并等比压缩为有界 `image/png`，经 `0x20 PLUGIN_READONLY` 下发并返回预览尺寸与字节数 |
| `window.clipboard` | Client -> Server | 目标工作区 **`write`**（且本机单独开启 `--allow-clipboard`） | `{ workspaceId, text }` | 向宿主机系统剪贴板写入有界纯文本（绝不自动发送 `Ctrl+V`；默认关闭，未勾选本机二次开关时返回 `-32016`） |
| `window.click` | Client -> Server | 目标工作区 **`write`**（且本机单独开启 `--allow-click`） | `{ workspaceId, relX, relY, button? }` | 将归一化 `[0.0, 1.0]` 实时映射至目标窗口当前真实客户区像素，经防遮挡归属核验（Win32 `WindowFromPoint` / X11 顶层校验）后执行点击 |
| `plugin.list` | Client -> Server | 目标工作区 `view`（且需启用 `external_third_party_plugins`） | `{ workspaceId }` | 列出宿主机 `config.toml` 预登记且绑定至该 `local` 工作区的 Gate-3 沙箱外部插件摘要（含是否声明隔离前端视图 `hasView`） |
| `plugin.run` | Client -> Server | 目标工作区 `view`（且需启用 `external_third_party_plugins`） | `{ workspaceId, pluginId, action?, input? }` | 执行调用前二次 SHA-256 防 TOCTOU 核验与凭证黑名单检查，在 OS 内核沙箱内无状态单次运行插件并通过 `0x20 PLUGIN_READONLY` 下发只读输出（零 PTY 写回）；自定义前端视图另通过 Surface B `GET /v1/plugins/:id/view`（强制 `CSP: default-src 'none'; ...; sandbox allow-scripts`）加载 |
| `auth.expiring_soon` | Server -> Client | 服务端推送 | `{ expiresInSecs }` | 提醒前端在到期断连前引导用户调用 `POST /v1/auth/reassert` 续期 |
| `auth.session_updated` | Server -> Client | 服务端推送 | `{ sessionExpiresAtMs }` | 在活跃操作顺延 `idle_ttl` 或完成 `reassert` 后同步最新票据截止时间戳 |
| `catalog.updated` | Server -> Client | 服务端推送 | `CatalogListResult` | 在线更新设备工作区/权限（`mlca devices update`）或检测到 Exit Node 状态变更时即时推送最新可见目录与角色 |
| `session.updated` | Server -> Client | 目标工作区 `view` | `{ session: SessionSummary }` | 通知获权工作区内的会话新建、状态、尺寸、`screenGen` 或弱提示变化 |
| `session.detached` | Server -> Client | 目标工作区原订阅连接 | `{ sessionId, reason }` | 设备在线收窄工作区权限导致当前挂载会话被强制退订时推送通知 |
| `session.closed` | Server -> Client | 目标工作区 `view` | `{ sessionId, workspaceId }` | 通知获权工作区内的托管会话已被关闭销毁 |
| `session.write_lease_changed` | Server -> Client | 目标工作区 `view` | `{ sessionId, leaseEpoch, youAreWriter, writerReady, hasActiveWriter }` | 写锁归属或快照同步栅栏解锁变化通知 |

---

## 5. 协议、流控与两端接力边界专项验收标准

验收不能只看界面按钮是否置灰，必须在底层协议与受控测试进程 `stdin` 字节记录层面逐项实测通过以下四个场景：

1. **清屏 / Alternate Screen / 改尺寸后的接力画面栅栏实测**：
   - 电脑端执行清屏（`clear`）、进入全屏 TUI 或改变窗口尺寸后保持静止（使 `pty_offset` 不再增长），手机端重连或调用 `session.acquire_write`：
   - **通过判据**：① 服务端因 `screen_gen` 或尺寸变化强制下发完整 `0x03 SCREEN_SNAPSHOT`，不走旧偏移增量；② 在手机回发 `0x04 FLOW_ACK(>= syncWireSeq)` 之前，构造测试客户端抢跑发送 `0x02 PTY_STDIN`，服务端 100% 拒绝并返回 `0x05(RejectedSyncPending)`，受控进程 `stdin` 收到 **0 字节**；③ 渲染确认后手机画面与真实 `vt100` 矩阵完全一致并正常开放输入。
2. **夺锁与撤销在 PTY 写入边界的截断及部分写入实测**：
   - 连接 A 连续排队发送多帧输入（及构造底层管道满阻塞诱发大块粘贴分段写入）的同时，连接 B 并发调用 `session.acquire_write`（或宿主机并发执行 `mlca devices revoke A`）：
   - **通过判据**：① 夺锁或撤销生效时间戳之后，连接 A 原先排队的待写帧全部被清空丢弃，受控进程 `stdin` 收到 **0 字节** 残留旧数据；② 只有 100% 写完的帧收到 `Delivered`，被中途截断的未完成写入准确标记为 `AmbiguousPartial`（「未知」）且客户端 **0 次** 自动补发。
3. **弱网切网不重复提交实测**：
   - 在输入提交瞬间切断网络并切换 Wi-Fi / 蜂窝重连：未收到 `0x05 INPUT_ACK` 的输入零自动补发、界面准确标为「是否已提交未知」并保留草稿、原托管会话不中断。
4. **持续高吞吐输出背压折叠无死锁恢复实测**：
   - 限速弱网下持续输出数千万字节：达到 `256 KiB` 在途窗口进入折叠态后仍能响应 `Ctrl+C`，客户端消费完在途字节回发 `FLOW_ACK` 后 100% 退出折叠态并收到最新完整快照，绝不卡死在折叠状态。
