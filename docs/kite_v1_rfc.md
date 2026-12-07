# Kite v1.0 协议工程规范（Rust + `clash-rs` 终审签字定稿版）

> **版本状态**：Kite v1.0（已完整收口 Go → Rust 移植评审全部 **2 × P0 / 5 × P1 / 7 × P2 共 14 项意见**；附录 A 全部 26 项密码学 KAT 经四方独立复算逐字节一致，零变动冻结）  
> **版本与域隔离**：wire `Version = 0x01`（正式签字后任何线格式不兼容改动必须递增版本字节），中性 HTTP 路径 `/v1/sync/session` 与 `/v1/sync/channel`，Exporter 标签 `"EXPORTER-KITE1-BIND"`，KDF/签名域前缀 `"kite1-"`。  
> **零回退声明**：完整继承已签字冻结的 MMX/4.6 全部协议内核（12B 帧头、四步校验、三量守恒信用账本 + 统一原子预算门、唯一三态转移表、关闭序、双端低阶点拒绝、三键分离、`server_mac`、不剥离头 + 统一脱敏日志），绝不回退引入 `2 MiB` 初值 / 定时墓碑 / `TCP_INFO` 续传 / 未认证 E2E / 数据面 `DGRAM`。  
> **签字边界**：在冻结留出集（Split 3）跑完第 8 节 `T1–T8` 前，运行性能与抗检测指标均为设计目标（`🎯`）；第 6.1 节三张分布表的整数权重不在本次签字范围内（Split 1 仅替换权重、不改支撑点，冻结后入 Split 3 不再改表）。

---

## 移植评审 14 项收口索引（供定点复核签字）

| 级别 | 编号 | 收口要点 | 落盘章节 |
| :---: | :---: | :--- | :---: |
| **P0** | #1 | 状态 B 写死 `reserve_capacity(16_375)` → 循环 `poll_capacity` 直至 `capacity() ≥ 16_375` 才 `send_data(16_375B)`；不足禁提前提交；发控制帧后重检额度；T1 解密抓包覆盖小窗/零窗恢复/SETTINGS 变更/控制帧交错 | §6.1、§6.2、§8 |
| **P0** | #2 | 接收端将 H2 DATA 字节解析入帧缓冲（`received_pending`）或丢弃时**立即 `flow_control().release_capacity(n)`**；内存仅靠 Kite 信用约束不靠 H2 窗；关闭禁重复归还；每方向独立连接驱动持续轮询；T1/T8 测超连接窗双向传输与慢读 | §3、§5.4、§8 |
| **P1** | #1 | 删 `tonic`；组 A 锁为同 `Cargo.lock` 纯 `hyper 1.x` HTTP/2 双向流服务；Kite 逐项列出与组 A 完全一致的 H2 参数（含 `adaptive_window(false)`、`enable_push(false)`、`max_concurrent_streams` 等），`SETTINGS` 帧以组 A 抓包逐字节锁定 | §3、§8 |
| **P1** | #2 | 两端 `rustls` 显式 `with_protocol_versions(&[&rustls::version::TLS13])`（仅开 TLS 1.3） | §3、§4.1 |
| **P1** | #3 | 两端与组 A 一律 `builder_with_provider(rustls::crypto::ring::default_provider().into())`；CI 用 `cargo tree -e features` 断言 `rustls` 仅启用 `ring` | §3、§8 |
| **P1** | #4 | 废弃进程内 `rustls-acme`（TLS-ALPN-01 会暴露 `acme-tls/1`）；改由**进程外 DNS-01 签发并热重载证书**，服务端仅接受 `h2`；T1 增 `acme-tls/1` 探测对照 | §1.1、§3、§8 |
| **P1** | #5 | 10,000ms 零进展的“写进展”重定义为 **`h2` 实际消耗/释放的发送额度或连接驱动实际写入 `TlsStream` 的字节数**（非 `send_data` 入队） | §5.1 |
| **P2** | #1–#7 | 应用层 X25519 用 `x25519-dalek` `StaticSecret` + 显式常量时间全零检；`Cargo.lock` 锁 `jemalloc`/`mimalloc` 开后台回收；写明 `StreamID = 0xFFFF_FFFF` `OPEN` 步骤 1 致命；A.3 T-O1 注独立新连接初始态；T1 补 4 项网络级用例；删“恒留 250/s”断言；补 `clash-rs` 连接绑定与未逆解 Fake-IP 本地拒绝契约 | §1.2、§4.1、§4.2、§5.2、§7、§8、§9 |

---

## 一、 技术选型与 `clash-rs` 多协议集成架构

### 1.1 Rust + `ibigbug/clash-rs` 架构定位
1. **Apache-2.0 合规零传染**：`ibigbug/clash-rs` 采用 **Apache-2.0** 协议，允许以独立私密 crate 集成 `kite` 出站模块并与开源多协议并存分发，无 GPLv3 传染冲突。
2. **多协议互补纯 TCP**：Kite 自身保持 100% 纯 TCP；在 `clash-rs` 中用户通过规则将 TCP 走 Kite，将 UDP/QUIC/VoIP 分流至直连或其他 UDP 出站。
3. **进程外 DNS-01 证书管理（修复 P1-4）**：服务端**不使用**会暴露 `acme-tls/1` ALPN 的进程内 `rustls-acme` TLS-ALPN-01，改为由**进程外工具通过 ACME DNS-01 签发与续期证书**，服务端通过信号/文件监听热重载证书文件（因 `server_mac` 双向认证独立于 TLS 证书密钥，60 天轮换无断联风险），线上 TLS 仅接受 `b"h2"` ALPN。

### 1.2 Workspace 共享架构与 `clash-rs` 客户端契约（P2-7）
```text
kite-workspace/
├── kite-core/        # 纯 Rust 协议核心 (x25519-dalek KEM / 12B 帧 / 三量账本 / 三态调度 / KAT)
├── kite-server/      # 1C1G 单静态二进制服务端 (tokio + rustls 0.23 [ring] + h2 0.4 + 同进程 Cover)
└── clash-rs/         # 上游 ibigbug/clash-rs (Apache-2.0)
    └── clash_lib/src/proxy/kite/
        ├── mod.rs         # OutboundHandler (connect_stream -> TCP; connect_datagram -> Err(Unsupported))
        └── carrier.rs     # 私有 KiteCarrierPool
```
* **客户端集成硬契约（P2-7）**：
  1. **物理连接级池化**：`KiteCarrierPool` 严格按实际物理 `TlsStream` 连接分项管理，`GET /v1/sync/session` 与 `POST /v1/sync/channel` **绝不得分到不同物理连接**，且严禁与 `clash-rs` 其他组件共享连接；
  2. **Fake-IP 严格防泄漏**：`clash-rs` 入站优先由 Fake-IP DNS 还原真实域名发 `AddrType = 0x03 (FQDN)`；**凡命中 Fake-IP 网段但无法在本地反查还原出域名的地址，必须在本地直接拒绝，绝不得将 Fake-IP 占位地址直拨给服务端**；
  3. **密钥擦除**：`ek_priv`、`kem_ss`、`K_loc`、`K_auth`、`K_srv`、`SessionToken_43B` 全部封装 `zeroize::ZeroizeOnDrop`。

---

## 二、 中立五轴工程权衡矩阵与威胁模型边界

| 协议（配置/模式） | 1C1G 单文件零 DB | 身份与载体事实 | 抗全加密熵检测 | 零跨跳无分叉回落 | 嵌套 TLS 条件往返机制 | 传输协议与拥塞控制 | 密码学/防 SSRF/内存治理 | 公网可混入合法背景流量比例 |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **SOCKS (v5 接口族)** | ✓ | 明文代理接口 | ✗ | ✗ | ✗ | TCP/UDP | ✗ | 无 |
| **HTTP (CONNECT 接口族)** | ✓ | 明文代理接口 | ✗ | ✗ | ✗ | TCP | ✗ | 无 |
| **Shadowsocks (2022)** | ✓ | 无外层掩护 | ✗ | △（防重放） | ✗ | TCP/UDP | △ | 无 |
| **VMess (AEAD/WS+TLS)** | ✓ | WS Upgrade 或裸流 | △（套 TLS） | ✗ | ✗ | TCP | △ | 未知 |
| **Trojan (原生 TLS)** | ✓ | 裸 TLS 私有流 | ✓ | △（需外挂站） | ✗ | TCP | ✗（静态密码） | 未知 |
| **VLESS (Vision/REALITY)** | ✓ | 借外部大厂 TLS 封面 | ✓ | △（反代跨跳） | △（固定填充） | TCP | △ | 借第三方站点封面（ASN-SNI 可能不一致） |
| **Hysteria (v2 / Brutal)** | ✓ | QUIC H3 + Brutal | ✓ | ✓（H3 伪装） | ✗ | UDP/QUIC | △ | 未知 |
| **TUIC (v5 / BBR)** | ✓ | 纯 QUIC 非 Web H3 | ✓ | ✗ | ✗ | UDP/QUIC | △ | 未知 |
| **Naive (Chromium+Caddy)** | △（需配 Caddy） | Chrome 真网络栈 | ✓ | ✓ | △（均匀 `0..255`） | TCP/H2 | △ | 未知（依托 Chrome 桌面端大盘） |
| **Mieru (多端口)** | ✓ | 无外层掩护 + 多端口 | ✗ | ✗ | ✗ | TCP/UDP | △ | 无 |
| **AnyTLS (裸 TLS+Pad)** | ✓ | 裸 TLS 无 H2 帧 | ✓ | △ | △（单包区间） | TCP | △ | 未知 |
| **Kite v1.0（目标）** | **✓（单 Rust 二进制 ~8–14MB）** | **自定义 Rust `rustls+h2` 流式同步/RPC（`clash-rs`）** | **🎯 T1** | **🎯 T7（无凭证路由）** | **🎯 T3–T5（A 过线，B 披露）** | **纯 TCP（记录内核 CC，推荐 BBR）** | **🎯 T8（KEM+K_srv+zeroize+cgroup+SSRF）** | **未知（客户端装机量上线前为零，公网合法背景未知）** |

* **威胁模型**：仅针对**不终止 TLS 的被动/主动网络观测者**。
* **5 项公开短板**：(1) 纯 TCP，不支持通用 UDP/QUIC/HTTP3/自定义数据报；(2) 单 TCP 高丢包 HoL；(3) 自有域名 + 廉价 VPS IP 声誉；(4) 极小背景人群；(5) 强制解密企业 TLS 检查代理下因 `server_mac` 校验失败无法连通。

---

## 三、 唯一锁定 Rust 栈、`SETTINGS` 对齐与 H2 流控归还（P0-2 / P1-1 / P1-2 / P1-3）

### 3.1 锁定栈与代码级 TLS 强约束
* **唯一 `Cargo.lock` 锁定栈**：`tokio 1.x` + `rustls 0.23.x` + `tokio-rustls 0.26.x` + `h2 0.4.x` + `hyper 1.x`（仅组 A 与同构 `SETTINGS` 基准）。
* **代码级 TLS 1.3 与 `ring` Provider 硬锁定（P1-2 / P1-3）**：
  * Kite 客户端、Kite 服务端及组 A **一律显式调用**：
    ```rust
    rustls::ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13]) // 仅开 TLS 1.3，禁用 TLS 1.2
    ```
    （服务端 `ServerConfig` 同理），**严禁依赖进程默认 `CryptoProvider`**；
  * 强制 ALPN 仅 `vec![b"h2".to_vec()]`（拒绝 `http/1.1` 与 `acme-tls/1`）；
  * CI 强制执行 `cargo tree -e features` 断言 `rustls` 仅启用 `ring`，未混入 `aws-lc-rs`。

### 3.2 与组 A 逐字节对齐的 HTTP/2 参数清单（P1-1）
* **组 A 与 Kite 的 H2 分层说明**：组 A 为同一 `Cargo.lock` 下的**纯 `hyper 1.x` HTTP/2 双向流服务**（已删除 `tonic`）；Kite 两端直接驱动同一 `Cargo.lock` 的底层 **`h2 0.4.x` Builder**（之所以直接操控 `h2::SendStream`/`RecvStream` 而非经 `hyper::Body` 封装，是为确保 P0-1 的 `reserve_capacity + poll_capacity` 满帧不拆包与 P0-2 的即时 `release_capacity` 严格成立），但显式设置与组 A `hyper 1.x` `http2::Builder` **逐项完全一致**的参数表，并在 T1 中以组 A 抓包逐字节锁定 `SETTINGS` 帧：

| H2 参数 | 组 A（`hyper 1.x` `http2::Builder`） | Kite 两端（同 `Cargo.lock` `h2 0.4` Builder） | 说明 |
| :--- | :---: | :---: | :--- |
| `adaptive_window` | `false`（显式关闭） | 不启用自适应窗口 | 消除 BDP 动态窗偏移 |
| `enable_push`（客户端） | `false`（显式发 `ENABLE_PUSH=0`） | `.enable_push(false)` | 消除 `hyper` 客户端默认发 `ENABLE_PUSH=0` 与裸 `h2` 差异 |
| `initial_window_size` | `4_194_304`（4 MiB） | `.initial_window_size(4_194_304)` | `SETTINGS_INITIAL_WINDOW_SIZE = 4,194,304` |
| `initial_connection_window_size` | `8_388_608`（8 MiB） | `.initial_connection_window_size(8_388_608)` | 连接级 `WINDOW_UPDATE = 8,323,073` |
| `max_frame_size` | `16_384` | `.max_frame_size(16_384)` | 允许 `16,375B` 载荷单 DATA 帧 |
| `max_header_list_size` | `8_192` | `.max_header_list_size(8_192)` | 8 KiB 头上限 |
| `max_concurrent_streams` | `100` | `.max_concurrent_streams(100)` | 双端显式一致 |
| `enable_connect_protocol` | 关闭（不发送，缺席） | 不调用（缺席） | T1 抓包区分缺席与显式 `0` |

### 3.3 接收端 H2 流控即时归还与独立连接驱动（P0-2 硬规则）
`h2 0.4` 不会在读走 `DATA` 后自动归还流控窗口；为防止单条慢逻辑流把共享的 4 MiB H2 窗口耗尽并卡死反向 `STREAM_CREDIT` 触发 10 秒断连，硬性规定：
1. **即时归还**：接收端从 `h2::RecvStream::data()` 读出 `n` 字节并将其解析入 Kite 帧缓冲（计入 `received_pending`）或静默丢弃（墓碑 / Chaff / Padding）时，**必须立即调用 `recv_stream.flow_control().release_capacity(n)`**；
2. **内存职责解耦**：Kite 内存上限**完全由 Kite 三量信用账本与 `cgroup v2` 约束**，绝不靠扣留 H2 窗口来控内存；
3. **禁重复归还**：流或通道关闭/报错时不得对已归还字节再次调用 `release_capacity`；
4. **独立连接驱动**：客户端与服务端为每条物理连接在每个方向维持独立持续轮询的 `h2` 连接驱动任务（`tokio::spawn(conn)`），确保 `WINDOW_UPDATE` 与控制帧永不被业务读取阻塞。

### 3.4 伪首部规范化、通道认领与无分叉路由
* 重复 `:authority`（或任何重复 H2 伪首部）按 RFC 9113 §8.1.1 由 `h2` 层判 malformed，双侧回 `RST_STREAM(PROTOCOL_ERROR)`；冲突 `Host` 或重复 `Authorization` 双侧应用层回 `400 Bad Request`；合法 `:authority` ASCII 小写、保留 IPv6 方括号、仅剥离末尾 `:443` 作为全局唯一 `authority_norm`。
* 服务端连接私有状态（禁全局 Map）：`UNAUTH → AUTHED(UserID, Zeroizing<SessionToken_43B>) → CHANNEL_ACTIVE → CLOSED`。命中 `POST /v1/sync/channel` 后，在轮询 `recv_stream.data().await` 前立即 `respond.send_response(200, false)` 建立全双工流。
  * **实现注记（运维登记表边界）**：服务端在连接完成认证并进入 `CHANNEL_ACTIVE` 后，可在进程内登记活跃载体的只读统计信息（连接 ID、用户名、来源 IP、活跃流数）与主动关闭句柄（供本地回环管理面统计与踢人），并在载体结束时立即注销；该登记表**绝不参与任何认证或会话认领判定**，认证状态严格保持为物理连接私有，不违反上述“禁全局 session map”约束。
* 开/关两侧路由表完全相同；未命中 `GET`/`POST` **不剥离任何头**原样交同进程 `Cover`；统一日志组件双侧强制脱敏 `Authorization` 与 `Cookie`。

---

## 四、 密码学闭合、四级抗 DoS 限流与双向认证（Kite v1.0）

### 4.1 `rustls 0.23` 约束与四级准入流水线（P2-6）
1. **TLS 层禁 Early Data + 仅 `psk_dhe_ke`**：`ServerConfig::max_early_data_size = 0`（`rustls 0.23` 仅支持 `psk_dhe_ke`，不支持无 DHE 的 `psk_ke`；T1 做网络级实证）。
2. **四级准入流水线（部署参数不入线格式哈希，开关双侧同值）**：
   1. **廉价每 IP 限流（所有请求必经）**：每 IP 令牌桶（表上限 `65,536` 项，LRU 淘汰）+ 每连接失败上限（`3` 次）；超限直接回同 `Cover` 的 `429` 或断连，**0 KEM 运算、不分配鉴权会话**；
   2. **语法预检**：`Method == "GET"`、合法 `:authority`、精确 `:path == "/v1/sync/session"`、头总长 `≤ 8 KiB`、无重复 `Authorization`；
   3. **123 字符严格预检**：仅 `"Bearer "` + 精确 `123` 字符且通过严格无填充 Base64URL 解码得 `92` 字节时放行至重运算门；未通过交 `Cover` 回 `401`，不占重运算名额；
   4. **重运算资源门（仅计通过第 3 步的请求）**：**每 IP KEM 速率上限 `5 KEM ops/s`**（50 个洪泛源稳态上界为 `250 ops/s`，合法请求可用性由 T8 实测验证）+ 全局并发上限 **`32` 并发** + 全局重运算速率预算 **`500 KEM ops/s`**。超限回 `429` 或断连，**0 密码运算、不分配鉴权会话**。

### 4.2 独立三密钥 X25519 KEM + `server_mac`（P2-1）
* **应用层 X25519 选库（P2-1）**：因 `ring::agreement` 仅支持一次性临时私钥，应用层 KEM 统一采用 **`x25519-dalek`（`StaticSecret` + `EphemeralSecret`）**，并在双端执行**显式常量时间全零共享密钥检查**（`subtle::ConstantTimeEq` 对比 `[0u8; 32]`，不依赖库自动拒绝）。
* **固定参数**：`Version = 0x01`，`P = 0`（全网统一），RFC 5869 `HKDF-SHA-256(salt, IKM)`，RFC 8446 §7.5 `export_keying_material(&mut tls_binding, b"EXPORTER-KITE1-BIND", None)` → `32B tls_binding`。
* **二进制 AAD**：`AAD_common = uint16_be(3) || "GET" || uint16_be(len(authority_norm)) || authority_norm || uint16_be(len(path_raw)) || path_raw || uint16_be(32) || tls_binding`。
* **三把独立密钥**：
  ```text
  Step 1: kem_ss    = X25519(ek_priv, ServerStaticPubKey[uint8(KeyEpoch)])   // 双端显式常量时间拒绝全零!
          prk_loc   = HKDF-Extract(salt = tls_binding || ek_pub, ikm = kem_ss)
          K_loc     = HKDF-Expand(prk_loc, info = "kite1-loc-key"   || uint8(KeyEpoch), L = 32)
          Nonce_loc = HKDF-Expand(prk_loc, info = "kite1-loc-nonce" || uint8(KeyEpoch), L = 12)
          EncUserID = ChaCha20Poly1305_Seal(K_loc, Nonce_loc, UserID_8B, AAD_common || uint8(KeyEpoch))   // 24B

  Step 2: Nonce_auth= CSPRNG(12B)
          prk_auth  = HKDF-Extract(salt = tls_binding || ek_pub || UserID_8B, ikm = UserSecret_32B)
          K_auth    = HKDF-Expand(prk_auth, info = "kite1-auth-key" || uint8(KeyEpoch), L = 32)
          K_srv     = HKDF-Expand(prk_auth, info = "kite1-srv-mac"  || uint8(KeyEpoch), L = 32)           // 独立密钥
          Plaintext = [0x01 | 0x00 | Timestamp_uint32_be(±120s) | 0x00]                                   // 7B
          AuthBody  = ChaCha20Poly1305_Seal(K_auth, Nonce_auth, Plaintext,
                                            AAD_common || uint8(KeyEpoch) || EncUserID)                   // 23B

  RawToken (92B -> 123 字符规范无填充 Base64URL):
          uint8(KeyEpoch) || ek_pub(32B) || EncUserID(24B) || Nonce_auth(12B) || AuthBody(23B)
  ```
* **121 字节严格 `200 OK` JSON（UTF-8 无 BOM、无空格/换行、严格解码拒重键/未知键）**：
  * `SessionToken_43B = Base64URL_NoPad(CSPRNG(32B))`（`POST` 校验用 `subtle::ConstantTimeEq`）；
  * `server_mac = Base64URL_NoPad(HMAC-SHA256(K_srv, "kite1-srv-ack" || uint8(0x01) || AAD_common || SessionToken_43B))`（43 字符）；
  * 固定字节序响应体（121B）：`{"status":"ok","token":"<43B>","sig":"<43B>"}`。客户端验通 `server_mac` 后才允许发 `POST`。

---

## 五、 冻结级二进制线格式、有序写出器、四步校验与统一预算信用账本

### 5.1 12 字节基头、Flag 位图、全零 Padding 与写进展断连（P1-5）
所有多字节整数为大端序（Big-Endian）。显式公式：
* `OptLen = (Type == 0xF ? 1 : 0) + ((Flag & 0x01) != 0 ? 2 : 0)`
* `PadBytes = ((Flag & 0x01) != 0 ? ExtPadLen : PadLen)`
* 读完基头与可选头后、分配载荷内存前必须校验：`TotalFrameLen = 12 + OptLen + PayloadLen + PadBytes <= 65568`。
* **Padding**：发送端所有 Padding 字节**必须填全 `0x00`**，接收端丢弃不做校验。

```text
Byte 0 (uint8): [ bit7..4 = Type (4-bit) | bit3..0 = Flag (4-bit) ]
  • Flag bit 0 (0x01) = EXT_PAD     : 允许用于所有合法 Type；置 1 时 Byte 1 (PadLen) 必须为 0x00
  • Flag bit 1 (0x02) = BUNDLE_OPEN : 仅允许用于 Type == 0x1 (STREAM_OPEN)（空首包不由步骤 1 判，交步骤 4）
  • Flag bit 2 (0x04) = Reserved    : 必须为 0
  • Flag bit 3 (0x08) = Reserved    : 必须为 0

Offset  0..3 : Byte0(Type|Flag) | PadLen(8) | PayloadLen(16)     <- Word 0 (基头 Offset 0..11 = 12B)
Offset  4..7 : StreamID(32)                                      <- Word 1
Offset  8..11: StreamSeq(32)                                     <- Word 2
Offset 12..  : [ExtType(8) if Type==0xF] || [ExtPadLen(16) if bit0==1] || Payload || Padding(全 0x00)
```

* **单一有序帧写出器与 10,000ms 零进展断连（修复 P1-5）**：全部 Kite 帧经由同一个有序写出器，仅在完整帧边界择取下一帧；已开始写的帧须完整写完（部分写失败立即终止整条载体，不回收流号）。控制帧高优但守 3 条约束：(1) 不得越过本流 `OPEN`；(2) `FIN` 不得越过同向 `DATA`；(3) 发 `RST` 前撤掉该流所有未写出 `DATA`/`FIN`。
* **Rust `h2` 上的“写进展”精确定义（P1-5）**：`send_data()` 返回 `Ok(())` 仅表示入队，不代表实际写出。零进展计时器从控制帧入队起算，**仅以 `h2` 实际消耗/释放的发送额度（收到对端 `WINDOW_UPDATE` 或 `poll_capacity` 推进）或连接驱动实际向底层 `TlsStream` 成功写入非零字节**视为“有进展”；若控制帧待发期间连续 **`10,000 ms`** 无任何此类进展，立即断开 TLS 连接。

### 5.2 编号认领、末号边界、关闭、`END_STREAM` 与四步校验（P2-3）
* **连接级致命“0 新输出字节”**：不再新生成任何 Kite 帧或 H2 `RST_STREAM`；允许发 TLS `close_notify` 后关闭；已交 TLS 字节不追回。
* **流号不可撤销认领与末号边界（P2-3）**：初始化 `max_seen = 0`, `expected_next_odd = 1`。有序写出器**不可撤销认领完整 `OPEN`、开始编码帧头前**分配 `StreamID := expected_next_odd` 并推进 **`max_seen := StreamID; expected_next_odd := StreamID + 2`**（写出前被拒或超时仅本端失败，不编号不发帧）。服务端接受 `StreamID == expected_next_odd` 的 `OPEN` 时同式推进。末号 **`0xFFFF_FFFD`** 用尽后发 `CARRIER_DRAIN` 换新连接，严禁回绕；**若收到 `StreamID = 0xFFFF_FFFF` 的 `STREAM_OPEN`，按四步校验步骤 1 连接级致命处理**。
* **双方向 `StreamSeq`**：每流每向独立 `uint32` 从 `0` 起，`OPEN`/`DATA`/`FIN` 各占 1 号（`C→S`: `OPEN=0, DATA/直接FIN=1...`；`S→C`: 首 `DATA` 或无 `DATA` 直接 `FIN=0...`）；最大合法号 `0xFFFF_FFFE`；控制与噪声帧恒为 `0`。
* **关闭态、数据显现顺序、拨号超时与载体 `END_STREAM`**：收到首个合法 `STREAM_FIN` 标该方向已关闭，且必排在 `received_pending` 全部交付上层后再报 EOF（双侧 `FIN` 后不得丢弃未交付数据）。双侧 `FIN`、收合法 `RST`、或本端发 `RST` 流即标非活跃；收合法 `RST` 不回第二条并撤销该流所有未写出帧（含 `CREDIT`）。服务端拨号超 `T_connect_max = 10,000 ms` 发 `STREAM_RST(Timeout=0x02)`。任一方向 H2 `END_STREAM` 只能在全部流非活跃后发出，否则收端一律判截断关 TLS。`CARRIER_DRAIN` 发出即计时、收到只提前、唯一排空关闭序：`所有流非活跃 → 双方各自发 H2 END_STREAM → 关闭 TLS`。
* **接收端唯一四步校验顺序（步骤 1 不因流态豁免！）**：
  1. **步骤 1（结构与连接级致命 → 关 TLS，0 新输出字节）**：基头/可选头/`Type`/`Flag`（不含 `BUNDLE_OPEN=1 & 0B`）/`TotalFrameLen ≤ 65568`；服务端发 `OPEN` 或客户端发 `PROFILE_PUSH`；定长与枚举；`PROFILE_PUSH` 先主后备验签/版本 `<`/未知 `TierID`/`IssuedAt` 越界；`StreamID` 奇偶与零值；`STREAM_OPEN` `Seq != 0` 与控制/噪声帧 `Seq != 0`；`STREAM_OPEN` `StreamID != expected_next_odd` 或 `StreamID == 0xFFFF_FFFF`。
  2. **步骤 2（墓碑）**：奇数 ∧ `StreamID ≤ max_seen` ∧ 非活跃的非 `OPEN` 流级帧 → 静默丢弃。
  3. **步骤 3（未来 ID）**：奇数 ∧ `StreamID > max_seen` 的非 `OPEN` 流级帧 → 连接级致命（关 TLS，0 新输出字节，`max_seen` 不变）。
  4. **步骤 4（活跃流 → 流级 `STREAM_RST(ErrCode)` 并标非活跃）**：`STREAM_OPEN` 地址/FQDN/`Port==0`/`BUNDLE_OPEN=1 & 0B`/`BUNDLE_OPEN=0` 余字节/`SSRFBlocked`/`DRAIN` 已生效/`T_connect_max` 超时；`DATA`/`FIN` 序号缺口/乱序/`DATA==0B`/重复 `FIN`/`FIN` 后 `DATA`/`n > granted_unconsumed`/超 `0xFFFF_FFFE`；`CREDIT` `Delta==0` 或 `send_credit + Delta > 4,194,304`。

### 5.3 冻结载荷表

| Hex | 名称 | 精确冻结定义 |
| :---: | :--- | :--- |
| `0x1` | `STREAM_OPEN` | `0x01`: `IPv4(4B)+Port(2B)`；`0x03`（默认）: `DomainLen(1B,1..255)+ASCII/Punycode+Port(2B)`；`0x04`: `IPv6(16B)+Port(2B)`；`Port==0` 流级 `ProtoErr`；`BUNDLE_OPEN=1` 含 `≥1B InitialPayload`（扣信用）；`BUNDLE_OPEN=0` 禁余字节 |
| `0x2` | `STREAM_DATA` | `PayloadLen ≥ 1`，扣发送信用 |
| `0x3` | `STREAM_FIN` | `PayloadLen == 0` |
| `0x4` | `STREAM_RST` | `PayloadLen == 1`：`ErrCode ∈ {0x01 Refused, 0x02 Timeout, 0x03 MemEvict, 0x04 DrainExpired, 0x05 ProtoErr, 0x06 SSRFBlocked, 0x07 SeqExhausted}` |
| `0x5`–`0x6` | *Reserved* | 永久保留（纯 TCP，禁数据面通用 UDP/DGRAM） |
| `0x7` | `STREAM_CREDIT` | `PayloadLen == 4`：`CreditDelta(uint32_be)`（见 5.4） |
| `0x8` | `CARRIER_DRAIN` | `PayloadLen == 4`：`DrainDeadlineMs(uint32_be) ∈ [1_000, 60_000]`（默认 `15_000`） |
| `0x9` | `PROFILE_PUSH` | 仅 `S → C`，`PayloadLen == 76`、`BodyLen == 0x0002`：`[ProfileVer(4B) \| IssuedAt(4B) \| 0x0002(2B) \| TierID(2B) \| PureEd25519_Sig(64B)]`；RFC 8032 Pure Ed25519；定长 92B 签名输入：`"kite1-profile-v1"(16B) \|\| uint32_be(ProfileVer) \|\| uint32_be(IssuedAt) \|\| 0x0002(2B) \|\| uint16_be(TierID) \|\| SHA-256(authority_norm)(32B) \|\| TierManifestHash(32B)`；先主后备验签；`< persisted_ver` 致命、`==` 验签通过静默接受不变更、`>` 应用并按 `authority_norm` 持久化；`IssuedAt ∈ [now-30d, now+300s]`；Manifest 可信哈希与生效边界引用阶段 1 文档 `§S1-Manifest-Trust`；Split 3 禁用 |
| `0xA` | `CHAFF_NOISE` | 消耗 0 信用，接收端丢弃 |
| `0xF` | `EXTENDED_TYPE` | 紧跟 `ExtType(1B)` |

### 5.4 三量守恒信用账本、统一原子预算门与 H2 归还耦合（P0-2）
* **唯一 wire 上限**：`MaxStreamCredit = 4,194,304 B`（4 MiB）；统一初值 **`InitStreamCredit = 262,144 B`（256 KiB）**；仅 `STREAM_DATA.PayloadLen` 与 `BUNDLE_OPEN.InitialPayload` 扣信用。
* **接收端三量守恒恒等式**：`granted_unconsumed + received_pending + consumed_unreported ≡ 累计已授信`（`current_live_ceiling ≤ 4,194,304`）：
  * 收到 `n` 字节数据时：断言 `n ≤ granted_unconsumed`（否则回流级 `ProtoErr`），执行 `granted_unconsumed -= n; received_pending += n`，**并同步遵守 §3.3 立即调用 `h2` `release_capacity(n)`**；
  * 交付 `n` 字节给上层时：断言 `n ≤ received_pending`，执行 `received_pending -= n; consumed_unreported += n`。
* **统一原子预算门**：计算 `Delta`、预算门检查、提交有序写出器、更新账本（`granted_unconsumed += Delta; consumed_unreported = 0`）在每连接同一信用锁内原子完成（写失败即断通道，额度不增加）：
  1. 常态按 `4,194,304` 试算 `Delta = 4,194,304 - granted_unconsumed - received_pending`；
  2. 检查 **`memory.current + Σ_all_streams(granted_unconsumed) + Delta < 550 MiB`**；
  3. 不满足或正处高水位退回 `262,144` 重算 `Delta = 262,144 - granted_unconsumed - received_pending`；
  4. **仅 `Delta > 0` 才发送**。
* **触发**：`C→S` 首轮在接受 `OPEN` 后首个可写时机；`S→C` 首轮在客户端交付首条 `S→C DATA` 后首个可写时机；稳态返还由 `consumed_unreported ≥ floor(r × current_live_ceiling)`（`r ∈ [0.35, 0.65]`）或纯单向兜底（`consumed_unreported > 0 ∧ 距 max(上次授信, 本流建立) ≥ 200ms ∧ granted_unconsumed < 0.5 × EffectiveWindow`）触发。发送端仅 `Delta == 0` 或 `send_credit + Delta > 4,194,304` 判流级 `ProtoErr`。

---

## 六、 唯一三态转移表与 H2 层 `16,384 B` 满帧不变量（P0-1 完整修复）

### 6.1 RFC 8785 JCS 规范化 `TierManifest v1`（整数权重总和 `10000`）
> `record_size_bytes = 16384` 定义状态 B 下单个 `h2` `DATA` 帧总长（`9 B` H2 帧头 + **`16,375 B`** 载荷）。
```json
{"batch_coalesce_ms":20,"downlink_slots":[{"bytes":1024,"dt_ms":25,"w":2000},{"bytes":2048,"dt_ms":55,"w":3000},{"bytes":4096,"dt_ms":95,"w":2500},{"bytes":5120,"dt_ms":150,"w":1500},{"bytes":6144,"dt_ms":210,"w":1000}],"high_thresh_bytes":32768,"hysteresis_ms":200,"low_thresh_bytes":4096,"max_admission_wait_ms":1500,"max_batch_bytes":65568,"max_batch_streams":32,"max_pending_admission":64,"record_size_bytes":16384,"t_rtcd_max_ms":1200,"t_slot_max_ms":220,"tail_dist":[{"cnt":1,"dt_ms":45,"w":3000},{"cnt":2,"dt_ms":70,"w":3500},{"cnt":3,"dt_ms":95,"w":2500},{"cnt":4,"dt_ms":130,"w":1000}],"tier_id":1,"uplink_slots":[{"bytes":160,"dt_ms":18,"w":2500},{"bytes":288,"dt_ms":35,"w":3500},{"bytes":448,"dt_ms":65,"w":2500},{"bytes":608,"dt_ms":105,"w":1500}]}
```

### 6.2 唯一三态转移规则与状态 B 严格 `poll_capacity` 满帧循环（P0-1）
* **状态 C 唯一转移顺序**：(1) 有新开流意图（客户端）或收到并验证通过首条 `OPEN`（服务端）→ **状态 A**；(2) 否则非控制待发队列 `≥ 32,768 B` → **状态 B**；(3) 否则留在 **状态 C**（稳态非控制字节到达即按原生 `h2` 写出）。
* **状态 A（合批耦合 RTCD 态）**：`t0` 客户端取首个开流意图进 A 时刻，服务端取收到并验证通过首条 `OPEN` 时刻（仅约束服务端响应字节）；待准入队列与写出前本端失败仅限客户端；先 FIFO 收待准入队列再收 `[t0, t0+20ms)` 内新意图，受 `32 条` 与 `65,568 B` 约束；迟到/超限入 `64` 条待准入队列，超 `64` 或满 `1,500 ms` 仅本端失败（不编号不发帧，计 T8 失败与 p99 `+∞`）；`T_rtcd_max = 1,200 ms` 仅退 A 回 C 不杀流（拖尾越界截断不补槽）；退出 A 若待准入非空立刻开下一轮 A（绝不直通）；控制帧走高优通道不进槽。
* **状态 B（H2 层 `16,384 B` 满帧不变量 — 修复 P0-1）**：
  * 退出条件：非控制待发队列 `< 4,096 B` 持续 `200 ms`；
  * **强制 `poll_capacity` 循环（杜绝 `h2` 拆帧）**：状态 B 下凡承载 `STREAM_OPEN`、`STREAM_DATA`、`CHAFF_NOISE` 的提交，有序写出器必须严格按以下顺序执行：
    1. 凑满恰好 `16,375 B` 载荷（不足 `16,375 B` 绝不提前提交）；
    2. 调用 `send_stream.reserve_capacity(16_375)`，随后**循环 `poll_capacity`**，**直到 `send_stream.capacity() ≥ 16_375` 才调用 `send_stream.send_data(chunk_16375, false)`**；额度不足 `16,375` 时严禁提前提交；
    3. 任一控制帧（`CREDIT`/`RST`/`DRAIN`/`PROFILE_PUSH`）仍按 §5.1 优先独立写出（同样消耗该 H2 流的发送额度），**写出任何控制帧之后，必须重新检查 `send_stream.capacity() ≥ 16_375`（不足则重新 `reserve_capacity(16_375)` + `poll_capacity`）**，然后才可提交下一条 `16,375 B` 数据帧；控制帧不计入且不用于凑满 `16,375 B`。
  * 状态 B 吸收握手不变量：客户端新开流意图入待准入队列，若“即使不含这条握手的字节，该 `16,375 B` 载荷 H2 帧也会因为队列里已有字节，在同一个调度时刻发出”则被吸收，否则待 `B → C` 后成为下一轮 A 的 FIFO 首条（`1,500 ms` 不重置）。

---

## 七、 1C1G Rust 资源预算、内存分配器锁定与防 SSRF（P2-2）

1. **Rust 1C1G 估计预算（均标 `🎯`，以 T8 实测为准）**：静态 Linux 二进制约 `8–14 MB`，空载基础 RSS 估计 `8–15 MB`，单空闲 `tokio_rustls + h2` 连接估计 `20–45 KiB`，共享 1 vCPU 持续吞吐估计 `150–350 Mbps`。
2. **锁定全局内存分配器（P2-2）**：为避免静态 musl 默认分配器不向操作系统归还空闲页导致 `memory.current` 卡在 `480 MiB` 以上无法退出高水位，`Cargo.lock` 显式锁定 **`tikv-jemallocator`（jemalloc）或 `mimalloc`** 作为全局分配器并开启后台页面回收（decay/purge），T8 实测报告须记录所用分配器与回收配置。
3. **`cgroup v2`**：严禁 `setsockopt(SO_SNDBUF)`；`MemoryMax = 850 MiB` OOM-kill 判 T8 失败；`MemoryHigh = 680 MiB`。`memory.current > 550 MiB` 进入高水位（`EffectiveWindow = 262,144`、停 `CHAFF_NOISE`、停新 RTCD 槽，按 `G + P` 降序驱逐流发 `STREAM_RST(MemEvict)` 直至 `memory.current + ΣG < 550 MiB`）；`memory.current < 480 MiB` 退出高水位，按 §5.4 统一原子预算门逐条重估扩窗。
4. **四步防 SSRF**：单次异步 DNS 解析 → `::ffff:0:0/96` 与 RFC 6052 `64:ff9b::/96` 抽低 32 位按 IPv4 黑名单校验，RFC 8215 `64:ff9b:1::/48` 整段拒绝 → 全量黑名单校验（`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `100.100.100.200/32`, `0.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`）→ 多 A/AAAA 仅直拨已通过原始 `SocketAddr`（禁二次按名解析）；非标转换前缀与内部路由入宿主机 egress 策略并预注册用例。

---

## 八、 预注册验收规范（`T1–T8`，P0-1 / P0-2 / P1-1 / P1-4 / P2-5 全部补齐）

* **组 A 与双 OFF（P1-1）**：组 A 锁定为同一 `Cargo.lock`（`tokio + rustls 0.23 [ring, TLS 1.3 only] + tokio-rustls 0.26 + h2 0.4 + hyper 1.x`）下的**纯 `hyper 1.x` HTTP/2 双向流服务**（已删 `tonic`），使用 §3.2 所列完全相同的 H2 参数配置。`Ablation-OFF` = 授权关整形；`T7-OFF` = 关中间件由 `Cover` 回统一 `401`。

| ID | 验收项 | 精确评测方法 | 预注册门槛（Split 3 一次性留出集） |
| :---: | :--- | :--- | :--- |
| **T1** | Rust 栈指纹 + `SETTINGS` 逐字节 + 满帧 + 流控 + 0-RTT + ALPN + MITM | • CI 执行 `cargo tree -e features` 断言 `rustls` 仅启用 `ring`；<br>• 对照组 A `hyper 1.x` 抓包**逐字节锁定 `SETTINGS` 帧**（含 `SETTINGS_INITIAL_WINDOW_SIZE = 4,194,304`、连接级 `WINDOW_UPDATE = 8,323,073`、客户端 `ENABLE_PUSH = 0`、`ENABLE_CONNECT_PROTOCOL` 缺席）；<br>• **P0-1 解密抓包夹具**：断言状态 B 所有 DATA 帧载荷均为 `16,375 B`，覆盖小窗口、零窗口恢复、对端 `SETTINGS` 变更及与控制帧交错场景；<br>• **P0-2 双向超窗测试**：双向每方向累计传输超 `8 MiB` 连接窗（含一端慢读场景）不断连；<br>• **P1-4 `acme-tls/1` 探测**：发 `acme-tls/1` ALPN，断言表现与组 A 完全相同；<br>• **P2-5 四个网络级 TLS 用例**：(1) 正常握手与恢复握手两端导出 Exporter 相等；(2) 不同连接导出不同；(3) 仅提供 `psk_ke` 恢复不成立；(4) 真实 Early Data 注入应用层 `0` 字节交付；<br>• 终止型假证书 MITM 断言 `0 POST HEADERS + 0 POST DATA + 0 业务字节` + 透明转发成功对照 | 白名单外 **0 差异**；`SETTINGS` 与组 A 逐字节一致；状态 B 100% 为 `16,375B` DATA 载荷；超连接窗双向持续传输通过；`acme-tls/1` 与组 A 一致；4 项网络级 TLS 用例全过；终止 MITM 0 POST，透明对照 100% 成功 |
| **T2–T5** | 联合 + 序列 + 分层 + 条件往返 | 共用池 A + 组 A vs `Ablation-OFF` vs `Kite-ON` 消融；LightGBM + DF/1D-CNN/Transformer 取最差；**T5：状态 A 握手过 T2 门槛；状态 B 两类握手及线上实际 TLS 记录长度仅实测披露，不设通过线** | 声称负载每格：`Ablation-OFF` CI 下限 `≥ 0.60`；`Kite-ON`（及状态 A 握手）`TPR@1%FPR` CI 上限 `≤ 0.15` 且 `AUC` CI 上限 `≤ 0.70`（不足标“未判定”） |
| **T6** | 外部宏观 + 跨连接边界 | 仅 TLS 外部可见宏观特征（内层流直方图归端点诊断）；披露 `K=10/20` 聚合与忙连接时长 | 外部宏观达 T2；`K=10/20` 列为单协议范围外边界 |
| **T7** | 预实验冻结 IUT 非参数 TOST（`T7-OFF`） | 同机同路由同限速；缺头/无效头/已有会话三态；重复 `:authority` 双侧 H2 `RST_STREAM(PROTOCOL_ERROR)`，重复 `Authorization` 双侧 `400`；规范化响应 + 终止/流控事件；预实验冻结噪声底与功效 `≥ 0.80` 样本量（过高判“不可判”）；IUT（单项 $\alpha=0.05$，报探针数与族错误率）+ 分类器 | 无凭证路径等价；日志 0 泄露；IUT TOST 过冻结容差；分类器 `AUC` CI 上限 `≤ 0.55` |
| **T8** | 1C1G 三工况 + 6 类故障 IUT + 洪泛 + 慢读超窗 | 真实 1C1G + 200ms 链路，记录全局内存分配器（jemalloc/mimalloc），按 `VPS × 时段` 簇算 **`DEFF`**，分位数锁死 **Hyndman & Fan Type 7**（含 `+∞` 离散 p99 用 `⌈0.99N⌉`）：<br>• **三工况**：常态单流（另报高水位退化与双向超连接窗+慢读场景）、千级轻载并发（20% 活跃、每活连 2 流、30 分钟）、200ms 窗口上限 + **固定洪泛**（`50` 源 IP、每 IP KEM `5/s`、全局 `500/s`、`5,000 req/s` 垃圾头 + `1,000 req/s` 123 字符无效令牌持续 `10 min`，并存 `200` 合法会话）；<br>• **三项独立报告**：准入延迟、目标握手完成延迟、洪泛下合法建连成功率（`≤ 1,500 ms`）；<br>• **6 类独立故障**：三非强断类每类 `n = 5,000` 按 IUT 目标错误率 `0.1%`，以 **`(错误数, floor(5,000 / DEFF))`** 算单侧 95% Clopper-Pearson 上界；三强断/背压类分报；<br>• **四项硬计数**：(1) 正常类非预期中断、(2) 预期故障信号正确率、(3) 交付前缀 SHA-256 静默损坏、(4) 关闭后错误交付 | **0 次 cgroup OOM-kill**；千级在线 `≥ 1,000`、常态单流 200ms goodput `≥ 80 Mbps`、状态 C 64B 附加中位延迟 `< 15 ms`、**准入延迟 `p99 ≤ 1,200 ms`**（超时 `+∞`）、洪泛合法成功率 `≥ 99%`；三非强断类各自有效 Clopper-Pearson 上界 **`< 0.1%`**；预期故障信号正确率 `= 100%`；关闭后错误交付 `= 0`；静默损坏 `= 0`；预注册 SSRF 用例 100% 通过 |

---

## 九、 附录 A：Kite v1.0 冻结级完整十六进制 KAT 向量（四方独立复算全部通过，零变动冻结）

> **冻结复算声明**：A.1、A.2 与 A.2.1 全部密码学向量已由 GPT / Claude / GA / 金胖胖四方独立复算逐字节 **100% 一致**并正式冻结；A.2 的 `TierManifestHash`、`SigInput` 与 Ed25519 签名仅对应 §6.1 当前基准表（Split 1 替换权重后须重算）。

### A.1 固定输入种子与 `GET /v1/sync/session` 完整双向认证 KAT
* **固定输入种子**：`Version=0x01`、`KeyEpoch(uint8)=0x01`、`UserID=0102030405060708`、`Timestamp=1765000000 (0x6933c340)`、`P=0`、`authority_norm="sync.example.com"`、`path_raw="/v1/sync/session"`；
  * `ServerStaticPrivKey = 101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f`
  * `ek_priv             = 303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f`
  * `UserSecret          = 505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f`
  * `Nonce_auth          = 707172737475767778797a7b`
  * `Ed25519Seed         = 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f`
  * `tls_binding         = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
* **派生公钥与中间密钥（四方独立复算 100% 一致）**：
  * `ServerStaticPubKey  = d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66`
  * `ek_pub              = 34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847`
  * `kem_ss              = 6e3c33b4c96fcb38dfa7862eae5bb902fe66cc2a41ca553280ded9dc363c852f`
  * `prk_loc             = d9641c6595808a048d0c3be8718fe7113932c0cd514bbbf484e7f0d5bfc47975`
  * `K_loc               = 90df807b4cbe2bd482e5ddbeb1f7090a04a88440c13e6af01d509a8005892a45`
  * `Nonce_loc           = d2139a50e2906709c0fd0175`
  * `EncUserID (24B)     = 40ce784fc8b07046a19a6d74ba389d46854112bb80d643a4`
  * `prk_auth            = 881cfed3c96426db4f74ddc6db317042e52d1a3ccf715f61f77bc6838dcb41fb`
  * `K_auth              = aa1bc737f4c7415d912c73e50d61758a3d16fcc3c20ea499506eed78e553ebf6`
  * `K_srv               = 2141b4fb443a6023b710005ae46fde76552474b9d28684289013ea1efdf6d22e`
* **`AAD_common`（75B）**：`0003474554001073796e632e6578616d706c652e636f6d00102f76312f73796e632f73657373696f6e0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
* **`AuthPlaintext`（7B）**：`01 00 6933c340 00`；**`AuthBody`（23B）**：`e66fe819c75e676c215e607b640a86d42ed5bdba414613`
* **`RawToken`（92B）**：`0134e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e584740ce784fc8b07046a19a6d74ba389d46854112bb80d643a4707172737475767778797a7be66fe819c75e676c215e607b640a86d42ed5bdba414613`
* **`AuthToken`（123 字符）**：`ATTkLUr175SgejqEIBuInUzRp0PLJ7EbahBDio_rjlhHQM54T8iwcEahmm10ujidRoVBEruA1kOkcHFyc3R1dnd4eXp75m_oGcdeZ2whXmB7ZAqG1C7VvbpBRhM`
* **`server_mac` 预像（132B，`SessionToken_43B` = `0x41×43` 仅为测试值）**：`6b697465312d7372762d61636b 01 <AAD_common 75B> <0x41×43>`
* **`server_mac`**：Raw `d805f048c8a923f60b44ef0284207c5b22b4bd8c4b43be2d3c25e476784a856d`；Base64URL `2AXwSMipI_YLRO8ChCB8WyK0vYxLQ74tPCXkdnhKhW0`
* **`200 OK` 规范 JSON（121B）**：`{"status":"ok","token":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","sig":"2AXwSMipI_YLRO8ChCB8WyK0vYxLQ74tPCXkdnhKhW0"}`
* **X25519 低阶点负向（RFC 7748 §6.1）**：X1 全零点 `00×32`、X2 **8 阶低阶点** `e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800` → `kem_ss = 00×32` → 显式常量时间检查拒绝走 `Cover 401`。

### A.2 `PROFILE_PUSH` 定长 92B Pure Ed25519 KAT（仅对应 §6.1 当前基准表，Split 1 替换权重后须重算）
* `SHA-256("sync.example.com")`：`b4384b0789535ee953075af33fc577997c039a85b984da19029bccb5b525ede2`
* `TierManifestHash`（仅对应 §6.1 基准表）：`a9650318d07179e0504d30ff0a9aa4473f059750b58fbbec7b2cf7a5e60fc3d6`
* `SigInput`（92B）：`6b697465312d70726f66696c652d7631000000016933c34000020001b4384b0789535ee953075af33fc577997c039a85b984da19029bccb5b525ede2a9650318d07179e0504d30ff0a9aa4473f059750b58fbbec7b2cf7a5e60fc3d6`
* `Ed25519PubKey`（32B）：`cd14b37f956e953194ff7fb73b3d81dcc561d61a7538094b7c3e1a643ee5f3aa`
* `PureEd25519_Sig`（64B）：`c811dcade2cf3558fed2b70659e898e18d92487e63e2430552e5133a880ffdbdd4dba12247c9dfd7022ce649b987947f7f49d764d5c58c832447a29c8f570f03`
* 完整 76B Payload：`000000016933c34000020001c811dcade2cf3558fed2b70659e898e18d92487e63e2430552e5133a880ffdbdd4dba12247c9dfd7022ce649b987947f7f49d764d5c58c832447a29c8f570f03`
* **4 条负向向量（于 KAT / T1 阶段执行，均步骤 1 致命）**：P1 `authority` 错、P2 `TierManifestHash` 错、P3 完整 90B Hex（`BodyLen=4`, 64B 全 `0x00` 签名）：`9000004e0000000000000000000000016933c34000040001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`、P4 版本回滚（已持久化 `ProfileVer=2` 时收到 `ProfileVer=1`；若已持久化 `1` 收到合法 `1` 则静默接受）。

### A.2.1 RFC 8446 §7.5 TLS 1.3 Exporter 跨栈 KAT（`SHA-256`，`context` 为空串 / `rustls` `None`）
* `exporter_master_secret = a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`
* `label = "EXPORTER-KITE1-BIND"`，`context` 为空串，`length = 32` → **导出 `tls_binding`**：`d85accd0cc7ede02718c626cf758bac85066b81f22863d76c538252d2ac73681`

### A.3 双端线格式、三量账本与状态轨迹（逐字节核验 Hex）
1. **帧 1（C → S，`OPEN(BUNDLE_OPEN=1)`，`example.com:443`，5B `InitialPayload`，32B）**：`12 00 0014  00000001  00000000  03 0b 6578616d706c652e636f6d 01bb  1603010005`（`max_seen:=1, expected_next_odd:=3`；服务端 `(G,P,C)=(262139, 5, 0)`）。
2. **帧 2a / 帧 2b（互斥分支，首轮 `CREDIT` 只发其一）**：
   * 分支 2b（未交付 `(262139, 5, 0)`）：`70 00 0004  00000001  00000000  003c0000`（`Delta = 3,932,160`）；
   * 分支 2a（已交付 `(262139, 0, 5)`）：`70 00 0004  00000001  00000000  003c0005`（`Delta = 3,932,165`，发后服务端 `(4194304, 0, 0)`、客户端 `send_credit = 4,194,304`）。
3. **帧 1b（C → S，位于帧 2a 后，`Seq=1`，4B `"ping"`，16B）**：`20 00 0004  00000001  00000001  70696e67`（收到前 `(4194304,0,0)` → 收到后 `(4194300,4,0)` → 交付后 `(4194300,0,4)`）。
4. **帧 2c-pre（S → C，`Seq=0`，10B `00010203040506070809`，22B）**：`20 00 000a  00000001  00000000  00010203040506070809`（客户端收后 `(262134,10,0)` → 交付后 `(262134,0,10)`）。
5. **帧 2c（C → S，客户端首轮扩窗，16B）**：`70 00 0004  00000001  00000000  003c000a`（`Delta = 3,932,170`，发后 `(4194304,0,0)`）。
6. **帧 3 & 帧 4（墓碑静默丢弃）**：帧 3 `C→S` `RST(Refused)` `40 00 0001  00000001  00000000  01`；帧 4 `S→C` 在途 `DATA`（`Seq=1`）`20 00 0004  00000001  00000001  74657374` → 命中墓碑静默丢弃。
7. **占号与部分写失败轨迹（独立新连接初始态，P2-4）**：
   * **T-O1（从一条独立新连接的初始状态 `max_seen=0, expected_next_odd=1` 开始，与帧 1 的 `StreamID=1` 互不冲突）**：非法 `Port=0` `OPEN(1)` `10 00 0007 00000001 00000000 015db8d8220000` → 推进 `max_seen:=1, expected:=3` 回 `40 00 0001 00000001 00000000 05` → 合法 `OPEN(3)` `10 00 0007 00000003 00000000 015db8d82201bb` 激活流 `3`；
   * **T-O2（部分写失败）**：不可撤销认领 `OPEN(5)` 后写前 10B 报错 → 立即终止整条载体，不回收 `StreamID=5`。
8. **独立负向轨迹（均各自从帧 3 后的独立状态 `max_seen=1, expected_next_odd=3, StreamID=1 非活跃` 开始）**：
   * 负向 1（未来奇数 `StreamID=3`）：`20 00 0004  00000003  00000000  74657374` → 步骤 3 致命，关 TLS，0 新输出字节，`max_seen` 仍为 `1`；
   * 负向 2（控制帧 `Seq!=0`）：`70 00 0004  00000001  00000001  00000100` → 步骤 1 致命，关 TLS，0 新输出字节；
   * 负向 3（`StreamID=0`）：`20 00 0004  00000000  00000000  74657374` → 步骤 1 致命，关 TLS，0 新输出字节。

---

## 十、 附录 B：`clash-rs` 客户端部署与多协议协同建议（非协议核心）

`clash-rs` TUN 模式下，开启内置 Fake-IP DNS 确保 `KiteOutbound` 始终收到域名并发送 `AddrType = 0x03 (FQDN)`（未命中反查表的 Fake-IP 本地直接拒绝）；对于 UDP/QUIC 业务，可直接通过 `clash-rs` 规则分流至 `DIRECT` 或其他支持 UDP 的出站（或在不需要 UDP 的规则组中对 UDP 443 回 ICMP Port Unreachable 引导回退 TCP，但 ICMP 不保证全部 QUIC 应用回退）。
