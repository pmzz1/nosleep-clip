![nosleep-clip](./assets/banner.svg)

简体中文 | [English](./README_EN.md)

[![Version](https://img.shields.io/badge/version-2.2.0-111115?style=flat-square&labelColor=ffd000)](https://github.com/pmzz1/nosleep-clip)
[![Node.js](https://img.shields.io/badge/node-%3E%3D22-339933?style=flat-square&logo=nodedotjs&logoColor=white)](./package.json)
[![Cryptography](https://img.shields.io/badge/E2EE-Argon2id_%2B_CPace_%2B_AES--256--GCM-007ec6?style=flat-square)](./src/crypto_entry.mjs)
[![Container](https://img.shields.io/badge/docker-read--only_%2B_non--root-2496ed?style=flat-square&logo=docker&logoColor=white)](./docker-compose.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f?style=flat-square)](./LICENSE)

自托管零知识端到端加密（Zero-Knowledge E2EE）跨设备实时剪贴板与大文件分片快传服务。任意现代浏览器即开即用，无需安装客户端，支持**自定义口令、离线二维码直连、60 秒单次 4 位数字闪连码**三种进房方式，具备**一键锁房**与 **TTL 到期整房物理销毁**机制；服务端与反向代理全程仅转发密文，不持有任何派生密钥、原始口令、明文文本或原始文件名。

---

## 项目背景与核心能力

在多设备（桌面主力机、笔记本、手机、临时借用终端）之间传递敏感配置片段、图片或 GB 级大文件时，传统云剪贴板往往在服务端落盘明文或依赖长期账号登录。`nosleep-clip` 采用**盲中继（Blind Relay）**设计，在极简零依赖客户端体验与严格密码学边界之间取得平衡：

- **真正的服务端零知识盲中继**：服务端显式拒绝任何包含明文 `text`、`filename` 或 `mimeType` 字段的请求（返回 `400 PLAINTEXT_REJECTED`）。服务端磁盘上仅存在随机 UUID 命名的 `.part` / `.blob` 密文块，下载响应头固定返回 `encrypted.bin`，日志仅输出脱敏操作摘要（不含客户端 IP、口令或密文）。
- **三种零客户端配对进房模式**：
  - **口令模式（`Argon2id` + `HKDF-SHA256`）**：浏览器本地通过 WebAssembly 执行内存硬化 `Argon2id`（`64 MiB` 内存、`iterations = 3`、`parallelism = 1`）抵御离线 GPU 暴力破解，再用 `HKDF-SHA256` 域分离派生出用于盲寻址的 `authToken` 与仅驻留浏览器内存的 `AES-256-GCM` 不可导出 `roomKey`。
  - **随机房 + 离线二维码 / `#k=` 锚点直连**：本地生成 256-bit CSPRNG 随机种子，纯前端渲染 `<canvas>` 二维码（零外部 API 调用）。种子置于 URL `#k=<base64url>` Fragment 中（标准规定浏览器绝不向服务端发送 `#` 后内容），进房后立即通过 `history.replaceState` 清除地址栏痕迹。
  - **60 秒单次 4 位闪连码（`CPace-Ristretto255` PAKE）**：基于 RFC 9380 `hashToCurve` 的平衡口令认证密钥交换协议。4 位闪连码在房主浏览器本地生成，**从不发送或哈希至服务端**；新设备与在线房主通过 WebSocket 完成 1 轮 `CPace` 盲握手并以 `AES-256-GCM` 安全包裹传递房间种子。单槽最多允许 3 次校验且成功后立即原子销毁，配合 IP 级失败冷却（连续 5 次失败封禁 120 秒），同时防御被动窃听与服务端主动中间人攻击。
- **2 GiB 分片并发加密上传与 Service Worker 原生流式下载（v2.2.0）**：
  - **上传链路**：每个文件独立生成 256-bit `fileKey` 与 64-bit `noncePrefix`，文件名、MIME 类型与大小加密封装于 `encMeta`。文件体按大小自适应切块（`512 KiB` 至 `4 MiB`），通过 **8 路并发 `PUT` 流**上传，并将 `roomId`、分片序号、总片数与末片标志写入 `AES-256-GCM` 附加认证数据（`AAD`），彻底阻止分片乱序篡改或截断攻击；合并完成时由服务端校验整文件密文 `SHA-256`。
  - **下载链路**：前端注册 `Service Worker`（`/sw.js`）拦截同源虚拟路径 `/sw-dl/<dlId>/<filename>`，在 Worker 内部以 **4 并发滑动窗口**发起 HTTP `206 Range` 拉取密文分片、逐片校验解密后通过 `ReadableStream` 直接喂给浏览器原生下载管理器，支持原生暂停/断点续传（`Range` + `If-Range` / `ETag`），传输 2 GiB 大文件亦不会撑爆浏览器 JS 堆内存；若处于禁用 Service Worker 的受限隐私窗口，则自动回退至 6 并发（`>= 256 MiB` 时 4 并发）分片 `Blob` 下载。`<= 30 MiB` 的常见光栅图片支持自动解密内联预览与一键复制 PNG 至系统剪贴板。
- **多层防 DoS 配额与零残留生命周期**：
  - 零数据库依赖，房间元数据与加密文本均存于内存，启动时自动清空 `STORAGE_DIR` 历史孤儿文件。
  - 完备的四级配额保护：全局活跃房间上限、单 IP 房间上限、单房间/全局加密文本内存池上限（防容器 OOM）、单文件/单房间/全局临时磁盘池上限（满额返回 `507 Insufficient Storage`）。
  - 支持房间内实时切换 `15m / 1h / 6h / 24h` 倒计时、`+1h` 续期、一键锁房（锁房后拒绝一切新会话与闪连，返回 `423 ROOM_LOCKED`）以及手动/到期整房物理销毁（清零前端内存密钥、通知 Service Worker 擦除下载句柄、中断在途流、关闭全部 WebSocket 并同步 `unlink` 磁盘密文）。

---

## 系统架构与密码学数据流

### 1. 整体端到端加密传输架构

```mermaid
flowchart LR
  subgraph Sender["发送端浏览器 (Web Crypto)"]
    S1["口令 Argon2id (64MiB) / 随机 256-bit 种子"] --> S2["HKDF-SHA256 域分离派生"]
    S2 -->|"nosleep-clip:e2ee:v2:room-auth"| S3["64位 Hex authToken (盲房间寻址)"]
    S2 -->|"nosleep-clip:e2ee:v2:room-enc"| S4["AES-256-GCM roomKey (仅驻留浏览器内存)"]
    S4 --> S5["文本加密 + 文件元数据 encMeta 加密"]
    S4 --> S6["单文件随机 fileKey + 8路并发分片加密 (含 AAD)"]
  end

  subgraph Relay["盲中继服务端 (server.mjs)"]
    R1["SHA-256 派生 roomId + 内存房间状态表"]
    R2["加密文本 RAM 池 (上限 256 MiB)"]
    R3["临时密文磁盘池 (/data/blobs/*.part -> *.blob)"]
    R4["WebSocket (/ws) 实时广播与 PAKE 信令转发"]
  end

  subgraph Receiver["接收端浏览器 (Web Crypto + Service Worker)"]
    C1["解密文本 / 解密 encMeta 还原文件名与 fileKey"]
    C2["Service Worker (/sw-dl/) 4并发 HTTP 206 Range 拉取"]
    C3["逐片 AES-256-GCM 校验解密 -> ReadableStream 原生落盘"]
  end

  S3 -->|"POST /api/rooms/*"| R1
  S5 -->|"POST /items/text 或 /upload/init"| R2
  S6 -->|"8x PUT /upload/:id/:idx + SHA-256 校验"| R3
  R4 <-->|"item_added / item_deleted / room_destroyed"| C1
  R3 -->|"HTTP 206 Partial Content (encrypted.bin)"| C2
  C1 -->|"MessageChannel 注册下载密钥句柄"| C2
  C2 --> C3
```

### 2. 4 位闪连码 `CPace-Ristretto255` 零知识配对时序

```mermaid
sequenceDiagram
  participant Host as 房主浏览器 (持有 masterSeed)
  participant Server as 盲中继服务端 (server.mjs)
  participant Peer as 新设备浏览器 (输入 4 位闪连码)

  Host->>Host: 生成 4 位闪连码 code4 + 随机 sessionNonce
  Host->>Host: G = hashToCurve(nonce || code4), Ya = scalarA * G
  Host->>Server: POST /api/rooms/:roomId/flash-pake/init (仅上传 sessionNonce, ya)
  Server-->>Host: 201 Created (slotId, 60s 有效期, 服务端不知晓 code4)

  Peer->>Server: GET /api/flash-pake/slots (获取活跃盲公钥槽列表)
  Server-->>Peer: 返回 [{ slotId, sessionNonce, ya }]
  Peer->>Peer: 基于用户输入的 code4 计算 G, Yb = scalarB * G, K = scalarB * Ya
  Peer->>Peer: HKDF 派生候选认证标签 clientKc 与包裹密钥 wrapKey
  Peer->>Server: POST /api/flash-pake/exchange (提交 candidates: [{ slotId, yb, clientKc }])
  Server->>Host: WebSocket 转发 pake_exchange_req (reqId, slotId, yb, clientKc)
  Host->>Host: 计算 K = scalarA * Yb, 常量时间比对 clientKc (最多允许 3 次尝试)
  Host->>Host: 匹配成功则用 wrapKey (AES-256-GCM) 加密 masterSeed 生成 wrappedSeed
  Host->>Server: WebSocket 返回 pake_exchange_res (match: true, iv, wrappedSeed)
  Server->>Server: 原子销毁单次 slotId 并签发 HttpOnly 会话 Cookie (clip_sid)
  Server-->>Peer: 200 OK (matchedSlotId, iv, wrappedSeed, room, items)
  Peer->>Peer: 用本地 wrapKey 解密 wrappedSeed -> HKDF 派生 roomKey 解密全房数据
```

---

## 项目目录结构

```text
nosleep-clip/
+-- assets/
|   +-- banner.svg            # 项目矢量横幅
+-- public/                   # 前端静态资源目录 (零外部 CDN 依赖)
|   +-- index.html            # 单页应用入口视图与房间工作台
|   +-- style.css             # 高对比工程风响应式样式表
|   +-- app.js                # 房间状态机、8并发分片上传、WS 同步与 SW 下载调度
|   +-- sw.js                 # Service Worker 原生流式解密下载与 HTTP Range 断点续传引擎
|   +-- crypto.min.js         # 预打包前端密码学内核 (Argon2id WASM + Ristretto255 + WebCrypto)
|   +-- qrcode.min.js         # 纯本地 Canvas 离线二维码渲染器
+-- src/
|   +-- crypto_entry.mjs      # 密码学原语源码 (供 esbuild 打包前端及 Node 测试直接引用)
+-- tests/
|   +-- verify_e2ee.mjs       # 全链路零知识 E2EE / CPace PAKE / 并发分片篡改防护自动化验证套件
+-- server.mjs                # Node.js 零知识盲中继 HTTP + WebSocket 服务端主程序
+-- Dockerfile                # 基于 node:22-alpine 的生产镜像构建定义 (非 root 1000:1000)
+-- docker-compose.yml        # 生产级安全加固编排 (read_only + cap_drop ALL + no-new-privileges)
+-- .dockerignore             # 容器构建上下文排除列表
+-- .gitignore                # Git 忽略规则
+-- package.json              # 项目元数据与脚本 (唯一生产依赖: ws)
+-- LICENSE                   # MIT 开源许可证
+-- README.md                 # 简体中文主文档
+-- README_EN.md              # 英文文档
```

---

## 快速开始与生产部署

### 1. Docker Compose 部署（推荐）

容器默认以非特权用户 `1000:1000`、只读根文件系统（`read_only: true`）及 `cap_drop: [ALL]` 运行，宿主机仅监听 `127.0.0.1:3008`：

```bash
# 1. 创建宿主机临时密文挂载目录并赋权给容器 UID 1000
mkdir -p data/blobs
sudo chown -R 1000:1000 data

# 2. 构建并后台启动容器
docker compose up -d --build

# 3. 检查服务健康状态与资源池水位
curl -s http://127.0.0.1:3008/api/health
```

> [!IMPORTANT]
> 浏览器的 **Web Crypto API**（`crypto.subtle`）与 **Service Worker** 均强制要求安全上下文（`https://` 域名或本地 `http://localhost` / `http://127.0.0.1`）。公网或局域网跨设备使用时，请务必置于 HTTPS 反向代理之后。

### 2. Nginx HTTPS 反向代理配置示例

配置反向代理时请注意以下三项关键要求：
1. `Content-Security-Policy` 的 `script-src` 必须包含 `'wasm-unsafe-eval'`（允许浏览器编译内置的本地 `Argon2id` WebAssembly 模块），且包含 `worker-src 'self'; frame-src 'self'`（供 Service Worker 流式下载使用）。
2. 关闭 `proxy_request_buffering` 与 `proxy_buffering`，并开启上游 HTTP/1.1 `keepalive`，发挥多路并发分片流式读写吞吐性能。
3. 正确透传 `/ws` 的 WebSocket `Upgrade` 与 `Connection` 头，并将 `client_max_body_size` 设为 `20m`（单次 `PUT` 分片密文上限为 `10 MiB + 64 B`）。

```nginx
upstream clip_backend {
    zone clip_backend 64k;
    server 127.0.0.1:3008;
    keepalive 16;
    keepalive_timeout 60s;
}

map $http_upgrade $clip_conn_hdr {
    default upgrade;
    ''      "";
}

server {
    listen 443 ssl;
    http2 on;
    server_name clip.example.com;

    ssl_certificate     /etc/nginx/certs/example.com.pem;
    ssl_certificate_key /etc/nginx/certs/example.com.key;

    client_max_body_size 20m;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header X-Frame-Options "DENY" always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; frame-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" always;

    location / {
        proxy_pass http://clip_backend;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $clip_conn_hdr;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

### 3. 本地开发与自动化安全核验

本地运行需安装 **Node.js >= 22**：

```bash
# 安装依赖
npm install

# （可选）修改 src/crypto_entry.mjs 后重新打包前端密码学模块 public/crypto.min.js
npm run build:crypto

# 运行端到端加密、CPace 握手、锁房、AAD 分片防篡改及 TTL 物理销毁全套测试
npm test

# （可选）针对已部署的线上实例执行远程端到端验证
node tests/verify_e2ee.mjs --base-url https://clip.example.com
```

本地启动开发服务端：

```bash
# Linux / macOS
STORAGE_DIR=./data/blobs npm start
```

```powershell
# Windows PowerShell
$env:STORAGE_DIR = ".\data\blobs"; npm start
```

启动后浏览器访问 `http://127.0.0.1:3008` 即可使用。

---

## 环境变量与配额参数说明

以下全部 17 项环境变量均由 `server.mjs` 直接读取并提供安全默认值：

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `PORT` | `3008` | HTTP 与 WebSocket 监听端口 |
| `HOST` | `0.0.0.0` | 服务端绑定监听地址 |
| `STORAGE_DIR` | `/data/blobs` | 临时加密文件分片存储目录（服务启动及房间销毁时自动清理） |
| `PUBLIC_DIR` | `./public` | 前端静态资源托管目录 |
| `MAX_ROOMS` | `50` | 全局最大活跃房间数（优先自动回收无连接且无内容的空房间，绝不驱逐在用房间） |
| `MAX_ROOMS_PER_IP` | `20` | 单个客户端 IP 允许同时持有的活跃房间上限（超限返回 `429 IP_ROOMS_LIMIT`） |
| `JOIN_RATE_LIMIT_MAX` | `20` | 单 IP 每分钟创建房间 / 进房 / PAKE 握手请求速率上限 |
| `MAX_ITEMS_PER_ROOM` | `200` | 单房间保留的最大条目数（超出后自动淘汰最早条目并释放对应内存/磁盘块） |
| `MAX_FILE_BYTES` | `2147483648` | 单文件最大明文体积（默认 `2 GiB`，服务端自动预留每分片 16 字节 GCM Tag 密文余量） |
| `MAX_ROOM_FILE_BYTES` | `4294967296` | 单房间累计加密文件磁盘配额（默认 `4 GiB`，超限返回 `413 ROOM_STORAGE_FULL`） |
| `MAX_TOTAL_STORAGE_BYTES` | `12884901888` | 全局临时密文磁盘池硬上限（默认 `12 GiB`，满额返回 `507 STORAGE_POOL_FULL`） |
| `MAX_TEXT_BYTES` | `1048576` | 单条文本最大明文体积（默认 `1 MiB`） |
| `MAX_ROOM_TEXT_BYTES` | `16777216` | 单房间累计文本配额（默认 `16 MiB`，超限时按 FIFO 自动淘汰该房间最早的旧文本） |
| `MAX_TOTAL_TEXT_BYTES` | `268435456` | 全局加密文本内存池硬上限（默认 `256 MiB`，防止内存耗尽，满额返回 `507 TEXT_POOL_FULL`） |
| `DEFAULT_TTL_SECONDS` | `3600` | 新建房间的默认自动销毁倒计时（默认 `1 小时`） |
| `MIN_TTL_SECONDS` | `2` | 允许设置的最小房间 TTL 秒数（供短周期自动化销毁测试与快速阅后即焚使用） |
| `MAX_TTL_SECONDS` | `86400` | 允许设置的最大房间 TTL 秒数（默认 `24 小时`） |

---

## 界面操作与 API 接口参考

### Web 界面使用流程

1. **创建或进入房间**：
   - **口令进房**：在首页输入自定义口令点击**进入**；相同口令派生相同 `authToken` 与 `roomKey`，多台设备输入同一口令即可汇聚到同一加密房间。
   - **随机房 + 扫码 / 闪连**：在一台设备上点击**新建随机房**，再点击顶栏**加设备**打开配对弹窗——另一台设备可直接用相机扫描离线二维码（或打开复制的 `#k=` 链接），也可在首页输入弹窗显示的 **4 位闪连码**（60 秒有效，用完即焚）。
2. **传输剪贴板与大文件**：
   - 在文本框输入或按 `Ctrl+V` / 点击**粘贴**（自动读取系统剪贴板文本或截图图像），按 `Ctrl+Enter` 或点击**发送**即可实时加密同步至房内所有在线设备。
   - 点击**传文件**（或粘贴/拖入多文件）启动 8 路并发分片加密上传；接收端点击**下载**即通过 Service Worker 流式解密落盘。
3. **安全管控**：
   - 全员到齐后可点击**锁房**阻止任何外部设备继续加入；任务结束后点击**销毁**立即从内存与磁盘彻底抹除整房数据。

### HTTP REST 与 WebSocket 接口速查

所有状态变更类请求均强制校验同源 `Origin` 防御 CSRF；进入房间后通过 `HttpOnly; SameSite=Lax` 的 `clip_sid` Cookie（或 `Authorization: Bearer <token>`）鉴权：

| 方法与路径 | 鉴权 | 功能说明 |
|---|---|---|
| `GET /api/health` | 公开 | 返回服务运行状态、加密套件标识、活跃房间数及内存/磁盘池实时占用指标 |
| `GET /api/session` | 会话 | 恢复当前房间元数据、设备 ID 与房内现有密文条目列表 |
| `GET /api/flash-pake/slots` | 公开 | 获取当前未锁房的活跃盲 `CPace` 公钥槽（仅含 `slotId`、`sessionNonce`、`ya`） |
| `POST /api/flash-pake/exchange` | 公开 | 提交 `CPace` 候选握手列表，验证通过后返回 `wrappedSeed` 并签发房间会话 |
| `POST /api/rooms/random` | 公开 | 凭客户端派生的 64 位 Hex `authToken` 创建高熵随机房间 |
| `POST /api/rooms/join` | 公开 | 凭 `authToken` 加入已有房间（`mode: "key"`）或创建/加入口令房间（`mode: "passphrase"`） |
| `POST /api/rooms/:roomId/leave` | 会话 | 注销当前设备会话并清除 `clip_sid` Cookie（不影响房内其他设备） |
| `POST /api/rooms/:roomId/lock` | 会话 | 切换房间锁定状态（`{ "locked": true \| false }`）并向全房广播 |
| `POST /api/rooms/:roomId/ttl` | 会话 | 重置房间倒计时（`ttlSeconds`）或延长存活时间（`extendSeconds`） |
| `POST /api/rooms/:roomId/flash-pake/init` | 会话 | 房主注册 60 秒单次盲 `CPace` 公钥槽（服务端绝不接触 4 位数字码） |
| `DELETE /api/rooms/:roomId` | 会话 | 立即物理销毁整个房间、中断所有传输流并删除全部磁盘密文块 |
| `POST /api/rooms/:roomId/items/text` | 会话 | 上传 `AES-256-GCM` 文本密文（`{ "iv", "ciphertext" }`）并实时推送全房 |
| `POST /api/rooms/:roomId/upload/init` | 会话 | 以加密元数据 `encMeta` 初始化分片文件上传会话并预分配 `.part` 空间 |
| `PUT /api/rooms/:roomId/upload/:uploadId/:chunkIndex` | 会话 | 流式写入指定序号的加密文件分片（支持乱序并发写入与重试） |
| `POST /api/rooms/:roomId/upload/:uploadId/complete` | 会话 | 校验全分片完整性与整文件 `SHA-256`，原子重命名为 `.blob` 并广播新文件 |
| `GET /api/rooms/:roomId/files/:fileId` | 会话 | 流式下载加密文件密文块（支持标准 HTTP `Range` / `206 Partial Content`） |
| `DELETE /api/rooms/:roomId/items/:itemId` | 会话 | 删除单条剪贴板记录或文件，立即释放内存配额或 `unlink` 磁盘密文文件 |
| `WS /ws` | 会话 | 实时同步通道（推送 `hello`、`peer_count`、`item_added`、`item_deleted`、`room_meta_updated`、`room_destroyed` 及 `pake_exchange_req/res`） |

---

## 开源许可

本项目基于 [MIT License](./LICENSE) 开源。
