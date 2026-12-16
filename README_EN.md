![nosleep-clip](./assets/banner.svg)

[简体中文](./README.md) | English

[![Version](https://img.shields.io/badge/version-2.2.0-111115?style=flat-square&labelColor=ffd000)](https://github.com/pmzz1/nosleep-clip)
[![Node.js](https://img.shields.io/badge/node-%3E%3D22-339933?style=flat-square&logo=nodedotjs&logoColor=white)](./package.json)
[![Cryptography](https://img.shields.io/badge/E2EE-Argon2id_%2B_CPace_%2B_AES--256--GCM-007ec6?style=flat-square)](./src/crypto_entry.mjs)
[![Container](https://img.shields.io/badge/docker-read--only_%2B_non--root-2496ed?style=flat-square&logo=docker&logoColor=white)](./docker-compose.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f?style=flat-square)](./LICENSE)

Self-hosted zero-knowledge end-to-end encrypted (E2EE) multi-device web clipboard and parallel chunked file transfer service. Open in any modern browser with zero client installation, pair devices via **custom passphrase**, **offline QR code**, or a **60-second single-use 4-digit flash code**, lock rooms with one click, and physically purge all ciphertexts upon TTL expiry. Neither the server nor any reverse proxy ever sees derived encryption keys, passphrases, plaintext text, or original filenames.

---

## Overview & Key Capabilities

Moving sensitive snippets, screenshots, or multi-gigabyte archives across desktop workstations, laptops, mobile phones, and untrusted temporary terminals typically forces a trade-off between convenience and privacy. `nosleep-clip` eliminates that trade-off with a **strict blind-relay architecture**:

- **Verifiable Zero-Knowledge Blind Relay**: The server explicitly rejects requests carrying plaintext `text`, `filename`, or `mimeType` fields (`400 PLAINTEXT_REJECTED`). Disk storage holds only random UUID `.part` / `.blob` ciphertext files, file downloads always serve `Content-Disposition: attachment; filename="encrypted.bin"`, and structured operational logs omit client IPs, passphrases, auth tokens, and ciphertext payloads.
- **Three Zero-Install Pairing Modes**:
  - **Passphrase Mode (`Argon2id` + `HKDF-SHA256`)**: Runs memory-hard `Argon2id` (`64 MiB` RAM, `iterations = 3`, `parallelism = 1`) locally via WebAssembly to resist offline GPU brute-forcing, then applies domain-separated `HKDF-SHA256` to derive an `authToken` (for blind room lookup) and a non-extractable Web Crypto `AES-256-GCM` `roomKey` (held strictly in browser memory).
  - **Random Room + Offline QR / `#k=` Fragment Link**: Generates a 256-bit CSPRNG seed in the browser and renders the QR code locally onto `<canvas>` with zero external API requests. The seed travels in the URL `#k=<base64url>` fragment—which browsers never transmit in HTTP requests—and is immediately scrubbed from the address bar via `history.replaceState` upon entry.
  - **60-Second 4-Digit Flash Code (`CPace-Ristretto255` PAKE)**: Implements balanced Password-Authenticated Key Exchange over Ristretto255 (RFC 9380 `hashToCurve`). The 4-digit code is generated locally by the host browser and **never sent or hashed to the server**. Joining devices complete a 1-round `CPace` handshake with the host over WebSocket to unwrap the 256-bit room seed under `AES-256-GCM`. Each ephemeral slot permits at most 3 verification checks, self-destructs on first match, and enforces per-IP strike cooldowns (5 failures trigger a 120-second block), defeating both passive eavesdropping and active server MITM attacks.
- **2 GiB Parallel Encrypted Uploads & Service Worker Streaming Downloads (v2.2.0)**:
  - **Upload Pipeline**: Every file uses a fresh 256-bit `fileKey` and 64-bit `noncePrefix`, encrypting the filename, MIME type, size, and key material inside `encMeta`. File bodies split dynamically (`512 KiB` up to `4 MiB` chunks) across **8 concurrent `PUT` upload workers** with exponential backoff. Each chunk binds `roomId`, `chunkIndex`, `totalChunks`, and an `isLast` flag into `AES-256-GCM` `AAD` to prevent chunk swapping or truncation, verified end-to-end by whole-blob `SHA-256` on completion.
  - **Download Pipeline**: A dedicated Service Worker (`/sw.js`) intercepts `/sw-dl/<dlId>/<filename>`, fetches encrypted slices over HTTP `206 Range` using a **4-chunk sliding prefetch window**, authenticates and decrypts each chunk on the fly, and pipes plaintext bytes directly through a `ReadableStream` to the browser's native download manager—supporting native Pause/Resume (`Range` + `If-Range` / `ETag`) without buffering 2 GiB files in JavaScript heap memory. When Service Workers are unavailable (e.g., restricted private browsing), the client seamlessly falls back to parallel Range `Blob` assembly (6 workers, or 4 for files `>= 256 MiB`). Raster images (`<= 30 MiB`) support inline decrypted preview and one-click PNG copy to the system clipboard.
- **Multi-Tier Anti-DoS Quotas & Ephemeral Lifecycle**:
  - Zero database persistence: room metadata and encrypted text live solely in RAM, and `STORAGE_DIR` is swept clean of orphan blobs on startup.
  - Four-dimensional quota enforcement: global active rooms, per-IP active rooms, per-room and global encrypted text RAM pools (preventing container OOM), plus per-file, per-room, and global temporary disk pools (returning `507 Insufficient Storage` when full).
  - Live TTL switching (`15m / 1h / 6h / 24h` and `+1h` extension), one-click Room Lock (`423 ROOM_LOCKED`), and instant manual or TTL room destruction (zeroing browser seed buffers, wiping Service Worker download descriptors, aborting in-flight streams, closing WebSockets, and `unlink`ing disk ciphertexts).

---

## Architecture & Cryptographic Dataflow

### 1. End-to-End Encrypted Transfer Pipeline

```mermaid
flowchart LR
  subgraph Sender["Sender Browser (Web Crypto)"]
    S1["Passphrase Argon2id (64MiB) / 256-bit CSPRNG Seed"] --> S2["HKDF-SHA256 Domain Separation"]
    S2 -->|"nosleep-clip:e2ee:v2:room-auth"| S3["64-char Hex authToken (Blind Room Lookup)"]
    S2 -->|"nosleep-clip:e2ee:v2:room-enc"| S4["AES-256-GCM roomKey (Browser RAM Only)"]
    S4 --> S5["Text Ciphertext + Encrypted File Metadata (encMeta)"]
    S4 --> S6["Per-File fileKey + 8x Parallel Chunk AEAD (Bound AAD)"]
  end

  subgraph Relay["Blind Relay Server (server.mjs)"]
    R1["SHA-256 Derived roomId + In-Memory Room Table"]
    R2["Encrypted Text RAM Pool (256 MiB Cap)"]
    R3["Ephemeral Ciphertext Disk Pool (/data/blobs/*.part -> *.blob)"]
    R4["WebSocket (/ws) Live Broadcast & PAKE Relay"]
  end

  subgraph Receiver["Receiver Browser (Web Crypto + Service Worker)"]
    C1["Decrypt Text / Decrypt encMeta for Filename & fileKey"]
    C2["Service Worker (/sw-dl/) 4x Sliding HTTP 206 Range Fetch"]
    C3["Chunk AES-256-GCM Verify & Decrypt -> Native ReadableStream"]
  end

  S3 -->|"POST /api/rooms/*"| R1
  S5 -->|"POST /items/text or /upload/init"| R2
  S6 -->|"8x PUT /upload/:id/:idx + SHA-256 Check"| R3
  R4 <-->|"item_added / item_deleted / room_destroyed"| C1
  R3 -->|"HTTP 206 Partial Content (encrypted.bin)"| C2
  C1 -->|"MessageChannel Register Download Key"| C2
  C2 --> C3
```

### 2. Zero-Knowledge 4-Digit Flash Code `CPace-Ristretto255` Handshake

```mermaid
sequenceDiagram
  participant Host as Host Browser (Holds masterSeed)
  participant Server as Blind Relay Server (server.mjs)
  participant Peer as Joining Browser (Enters 4-Digit Code)

  Host->>Host: Generate 4-digit code4 + random sessionNonce
  Host->>Host: G = hashToCurve(nonce || code4), Ya = scalarA * G
  Host->>Server: POST /api/rooms/:roomId/flash-pake/init (sessionNonce, ya only)
  Server-->>Host: 201 Created (slotId, 60s TTL; server never sees code4)

  Peer->>Server: GET /api/flash-pake/slots (fetch active blind public offers)
  Server-->>Peer: Return [{ slotId, sessionNonce, ya }]
  Peer->>Peer: Derive G from entered code4, Yb = scalarB * G, K = scalarB * Ya
  Peer->>Peer: HKDF derive candidate tag clientKc and AES-256-GCM wrapKey
  Peer->>Server: POST /api/flash-pake/exchange (candidates: [{ slotId, yb, clientKc }])
  Server->>Host: WebSocket pake_exchange_req (reqId, slotId, yb, clientKc)
  Host->>Host: Compute K = scalarA * Yb, constant-time verify clientKc (max 3 checks)
  Host->>Host: Encrypt masterSeed under wrapKey (AES-256-GCM) -> wrappedSeed
  Host->>Server: WebSocket pake_exchange_res (match: true, iv, wrappedSeed)
  Server->>Server: Atomically burn single-use slotId & issue HttpOnly clip_sid cookie
  Server-->>Peer: 200 OK (matchedSlotId, iv, wrappedSeed, room, items)
  Peer->>Peer: Unwrap masterSeed with local wrapKey -> HKDF derive roomKey
```

---

## Directory Structure

```text
nosleep-clip/
+-- assets/
|   +-- banner.svg            # Editable vector project banner
+-- public/                   # Static frontend assets (zero external CDN calls)
|   +-- index.html            # Single-page entry view and room workspace UI
|   +-- style.css             # High-contrast neo-brutalist responsive stylesheet
|   +-- app.js                # Room state, 8-way chunked upload, WS sync & SW download client
|   +-- sw.js                 # Service Worker native streaming decryption & Range resume engine
|   +-- crypto.min.js         # Pre-bundled browser crypto core (Argon2id WASM + Ristretto255)
|   +-- qrcode.min.js         # Local offline Canvas QR code renderer
+-- src/
|   +-- crypto_entry.mjs      # Cryptographic primitives source (bundled via esbuild & tested in Node)
+-- tests/
|   +-- verify_e2ee.mjs       # Full zero-knowledge E2EE, CPace PAKE, AAD tamper & TTL burn test suite
+-- server.mjs                # Node.js blind-relay HTTP & WebSocket server
+-- Dockerfile                # Production image on node:22-alpine (non-root UID/GID 1000:1000)
+-- docker-compose.yml        # Hardened container definition (read_only, cap_drop ALL, no-new-privileges)
+-- .dockerignore             # Docker build context exclusions
+-- .gitignore                # Git ignore patterns
+-- package.json              # Package manifest & scripts (single runtime dependency: ws)
+-- LICENSE                   # MIT License
+-- README.md                 # Simplified Chinese documentation
+-- README_EN.md              # English documentation
```

---

## Quick Start & Production Deployment

### 1. Docker Compose Deployment (Recommended)

The container runs as unprivileged user `1000:1000` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and binds to `127.0.0.1:3008` on the host by default:

```bash
# 1. Create the temporary encrypted blob directory owned by UID/GID 1000
mkdir -p data/blobs
sudo chown -R 1000:1000 data

# 2. Build and start the container in detached mode
docker compose up -d --build

# 3. Verify operational health and quota metrics
curl -s http://127.0.0.1:3008/api/health
```

> [!IMPORTANT]
> Both the browser **Web Crypto API** (`crypto.subtle`) and **Service Workers** require a secure context (`https://` or local `http://localhost` / `http://127.0.0.1`). Always terminate TLS in front of the service when accessing across devices on a LAN or over the internet.

### 2. Nginx HTTPS Reverse Proxy Example

When placing Nginx in front of `nosleep-clip`:
1. Include `'wasm-unsafe-eval'` in `Content-Security-Policy` `script-src` so browsers permit compiling the local `Argon2id` WebAssembly module, plus `worker-src 'self'; frame-src 'self'` for Service Worker streaming downloads.
2. Disable `proxy_request_buffering` and `proxy_buffering`, and enable upstream HTTP/1.1 `keepalive` for high-throughput parallel chunk transfers.
3. Forward WebSocket `Upgrade` / `Connection` headers on `/ws`, and set `client_max_body_size 20m` (individual encrypted `PUT` chunks cap at `10 MiB + 64 B`).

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

### 3. Local Development & Automated E2EE Verification

Requires **Node.js >= 22**:

```bash
# Install dependencies
npm install

# (Optional) Rebuild public/crypto.min.js after editing src/crypto_entry.mjs
npm run build:crypto

# Run full zero-knowledge E2EE, CPace PAKE, Room Lock, AAD tamper & TTL destruction suite
npm test

# (Optional) Verify a live deployed endpoint end-to-end
node tests/verify_e2ee.mjs --base-url https://clip.example.com
```

Start the local development server:

```bash
# Linux / macOS
STORAGE_DIR=./data/blobs npm start
```

```powershell
# Windows PowerShell
$env:STORAGE_DIR = ".\data\blobs"; npm start
```

Open `http://127.0.0.1:3008` in your browser.

---

## Environment Variables & Resource Quotas

All 17 environment variables read by `server.mjs`:

| Variable | Default | Description |
|---|---|---|
| `PORT` | `3008` | HTTP and WebSocket listening port |
| `HOST` | `0.0.0.0` | Bind address for the Node.js HTTP server |
| `STORAGE_DIR` | `/data/blobs` | Temporary encrypted file blob directory (wiped clean on startup and room destruction) |
| `PUBLIC_DIR` | `./public` | Directory serving static frontend assets |
| `MAX_ROOMS` | `50` | Global maximum active rooms (unoccupied empty rooms auto-recycle; occupied rooms are never evicted) |
| `MAX_ROOMS_PER_IP` | `20` | Maximum active rooms created by a single client IP (`429 IP_ROOMS_LIMIT` when exceeded) |
| `JOIN_RATE_LIMIT_MAX` | `20` | Maximum room create / join / PAKE exchange requests per IP per minute |
| `MAX_ITEMS_PER_ROOM` | `200` | Maximum items retained per room (oldest items auto-evict and release RAM/disk resources) |
| `MAX_FILE_BYTES` | `2147483648` | Nominal maximum single-file plaintext size (`2 GiB`; server accounts for 16-byte per-chunk GCM tags) |
| `MAX_ROOM_FILE_BYTES` | `4294967296` | Maximum cumulative encrypted file storage per room (`4 GiB`; returns `413 ROOM_STORAGE_FULL`) |
| `MAX_TOTAL_STORAGE_BYTES` | `12884901888` | Hard global temporary disk pool cap (`12 GiB`; returns `507 STORAGE_POOL_FULL` when full) |
| `MAX_TEXT_BYTES` | `1048576` | Maximum single text item plaintext size (`1 MiB`) |
| `MAX_ROOM_TEXT_BYTES` | `16777216` | Maximum cumulative text quota per room (`16 MiB`; oldest text items in room auto-evict FIFO) |
| `MAX_TOTAL_TEXT_BYTES` | `268435456` | Hard global encrypted text RAM pool cap (`256 MiB` to prevent OOM; returns `507 TEXT_POOL_FULL`) |
| `DEFAULT_TTL_SECONDS` | `3600` | Default room auto-destruction TTL (`1 hour`) |
| `MIN_TTL_SECONDS` | `2` | Minimum allowed room TTL in seconds |
| `MAX_TTL_SECONDS` | `86400` | Maximum allowed room TTL in seconds (`24 hours`) |

---

## UI Workflow & API Reference

### Browser Workflow

1. **Create or Join a Room**:
   - **Passphrase**: Enter a shared passphrase on the entry screen; devices entering the same passphrase derive identical `authToken` and `roomKey` values to join the same encrypted room.
   - **Random Room + QR / Flash Code**: Click **New Random Room** on one device, then open **Add Device**—scan the local offline QR code (or open the `#k=` link) on your second device, or enter the displayed **4-digit flash code** within 60 seconds.
2. **Sync Text, Images & Large Files**:
   - Type or paste text/screenshots (`Ctrl+V` or **Paste**) and press `Ctrl+Enter` / **Send** for instant encrypted WebSocket sync.
   - Select one or more files up to `2 GiB` to upload across 8 parallel encrypted streams, and click **Download** on any peer for Service Worker streaming decryption.
3. **Lock & Burn**:
   - Toggle **Lock** once all personal devices have joined to block new entrants (`423`), or click **Destroy** to wipe all memory keys and disk ciphertexts immediately.

### HTTP REST & WebSocket Endpoints

Mutating requests enforce same-origin `Origin` CSRF validation. Authenticated endpoints accept either the `HttpOnly; SameSite=Lax` `clip_sid` session cookie or `Authorization: Bearer <token>`:

| Method & Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/health` | Public | Operational status, cipher suite string, active room count, and RAM/disk pool usage |
| `GET /api/session` | Session | Restore current room metadata, `deviceId`, and encrypted items list |
| `GET /api/flash-pake/slots` | Public | List active unlocked blind `CPace` public slots (`slotId`, `sessionNonce`, `ya`) |
| `POST /api/flash-pake/exchange` | Public | Submit `CPace` candidate probes; returns `wrappedSeed` and issues a room session on match |
| `POST /api/rooms/random` | Public | Create a random room indexed by a client-derived 64-char hex `authToken` |
| `POST /api/rooms/join` | Public | Join by `authToken` (`mode: "key"`) or create/join a passphrase room (`mode: "passphrase"`) |
| `POST /api/rooms/:roomId/leave` | Session | Invalidate the caller's session and clear `clip_sid` without affecting other peers |
| `POST /api/rooms/:roomId/lock` | Session | Lock or unlock the room (`{ "locked": true \| false }`) and broadcast metadata |
| `POST /api/rooms/:roomId/ttl` | Session | Set room TTL (`ttlSeconds`) or extend expiry (`extendSeconds`, capped at `MAX_TTL_SECONDS`) |
| `POST /api/rooms/:roomId/flash-pake/init` | Session | Register a 60-second single-use blind `CPace` offer from the host device |
| `DELETE /api/rooms/:roomId` | Session | Physically destroy the room, abort active streams, close sockets, and unlink all blobs |
| `POST /api/rooms/:roomId/items/text` | Session | Store an `AES-256-GCM` text item (`{ "iv", "ciphertext" }`) and broadcast `item_added` |
| `POST /api/rooms/:roomId/upload/init` | Session | Initialize a chunked file upload with encrypted `encMeta` and reserve `.part` disk quota |
| `PUT /api/rooms/:roomId/upload/:uploadId/:chunkIndex` | Session | Stream an encrypted chunk to its offset inside the reserved `.part` file |
| `POST /api/rooms/:roomId/upload/:uploadId/complete` | Session | Verify chunk completeness and whole-file `SHA-256`, promote `.part` to `.blob`, and broadcast |
| `GET /api/rooms/:roomId/files/:fileId` | Session | Stream encrypted `.blob` bytes (supports HTTP `Range` / `206 Partial Content`) |
| `DELETE /api/rooms/:roomId/items/:itemId` | Session | Delete a single text or file item, immediately freeing RAM or unlinking `.blob` |
| `WS /ws` | Session | Real-time channel (`hello`, `peer_count`, `item_added`, `item_deleted`, `room_meta_updated`, `room_destroyed`, `pake_exchange_req/res`) |

---

## License

Released under the [MIT License](./LICENSE).
