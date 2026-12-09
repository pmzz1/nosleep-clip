# nosleep-clip

Zero-knowledge end-to-end encrypted (E2EE) multi-device web clipboard and chunked file transfer service. Open in any modern browser with zero client installation, pair devices via custom passphrase, offline QR code, or a 60-second 4-digit flash code, and auto-destroy entire rooms on TTL expiry.

自托管零知识端到端加密（E2EE）跨设备实时剪贴板与大文件快传服务。无需安装客户端，支持**自定义口令、离线二维码、60 秒单次 4 位数字闪连码**三种进房方式、**一键锁房**与**到期整房物理销毁**；服务端与 CDN 边缘全程仅接触密文（包括文本、图片、文件名与文件分片）。

---

## Core Architecture & Cryptography

| Layer | Primitive / Mechanism | Security & Performance Guarantee |
|---|---|---|
| Passphrase Key Derivation | `Argon2id` (`64 MiB` RAM, `t = 3`, `p = 1`) + `HKDF-SHA256` | Memory-hard resistance against offline GPU brute-forcing of short human passphrases. Raw passphrases never leave the browser; `HKDF` derives strictly isolated `authToken` (for blind server room lookup) and `roomKey` (`AES-256-GCM`, browser RAM only). |
| QR Code / Direct Link | 256-bit CSPRNG Seed in URL `#k=<base64url>` Fragment | Rendered locally on `<canvas>` with zero external QR API calls. Browser standards guarantee URL fragments (`#...`) are never transmitted in HTTP requests, and `history.replaceState` clears the address bar immediately upon entry. |
| 4-Digit Flash Code Pairing | Balanced `CPace-Ristretto255` PAKE (RFC 9380 `hashToCurve`) | The 4-digit code is generated locally in the host browser and **never sent or hashed to the server**. Devices complete a 1-round `CPace` handshake over WebSocket to wrap the 256-bit room seed under `AES-256-GCM`; wrong guesses burn the ephemeral slot to defeat both passive eavesdropping and active server MITM attacks. |
| Clipboard & Chunked File E2EE | Browser Native `AES-256-GCM` (`STREAM` AEAD) | Each file uses a fresh 256-bit `fileKey` and 64-bit `noncePrefix`. Filenames, MIME types, and sizes are encrypted inside `encMeta` (`server` sees only `encrypted.bin`). File bodies split dynamically (`512 KB` to `4 MB`) across **8 concurrent upload streams** and **6 concurrent HTTP `206 Range` download streams**, binding chunk index and final-chunk markers into GCM `AAD` to prevent reordering or truncation. |
| Ephemeral Lifecycle & Hardening | In-Memory Metadata + Disk Blob Unlink (`15m / 1h / 6h / 24h`) | Zero database persistence. Room TTL expiry or clicking Destroy immediately wipes browser keys, broadcasts `room_destroyed`, closes WebSockets, aborts in-flight streams, and `unlink`s all `.blob` / `.part` ciphertexts on disk. Runs as non-root (`1000:1000`) with `read_only: true` and `cap_drop: [ALL]`. |

---

## Quick Start (Docker Compose)

```bash
mkdir -p data/blobs && sudo chown -R 1000:1000 data
docker compose up -d --build
```

The service listens on `127.0.0.1:3008` by default (`GET /api/health` returns operational status). Place it behind an HTTPS reverse proxy (Web Crypto API requires a secure `https://` or `http://localhost` context).

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `3008` | HTTP & WebSocket listening port |
| `HOST` | `0.0.0.0` | Bind address inside container |
| `STORAGE_DIR` | `/data/blobs` | Temporary encrypted file blob directory (wiped clean on startup and room destruction) |
| `MAX_ROOMS` | `50` | Global maximum active rooms (unoccupied empty rooms auto-recycle; occupied rooms never evicted) |
| `MAX_ROOMS_PER_IP` | `20` | Maximum active rooms created by a single client IP |
| `JOIN_RATE_LIMIT_MAX` | `20` | Max room create / join / PAKE attempts per IP per minute |
| `MAX_FILE_BYTES` | `2147483648` | Nominal maximum single-file plaintext size (`2 GiB`) |
| `MAX_ROOM_FILE_BYTES` | `4294967296` | Maximum cumulative encrypted file storage per room (`4 GiB`) |
| `MAX_TOTAL_STORAGE_BYTES` | `12884901888` | Hard global temporary disk pool cap (`12 GiB`, returns `507` when full) |
| `MAX_TEXT_BYTES` | `1048576` | Maximum single text item plaintext size (`1 MiB`) |
| `MAX_ROOM_TEXT_BYTES` | `16777216` | Maximum cumulative text quota per room (`16 MiB`, auto-evicts oldest text items in room) |
| `MAX_TOTAL_TEXT_BYTES` | `268435456` | Hard global encrypted text RAM pool cap (`256 MiB`, prevents container OOM) |
| `DEFAULT_TTL_SECONDS` | `3600` | Default room auto-destruction TTL (`1 hour`, switchable `15m / 1h / 6h / 24h` in UI) |

---

## Reverse Proxy Example (Nginx)

Include `'wasm-unsafe-eval'` in `Content-Security-Policy` `script-src` so browsers permit compiling the embedded local `Argon2id` WebAssembly module, and enable upstream HTTP/1.1 `keepalive` for high-throughput parallel chunk uploads:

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

---

## Local Development & Verification

Requires **Node.js >= 22**:

```bash
npm install

# (Optional) Rebuild public/crypto.min.js from src/crypto_entry.mjs
npm run build:crypto

# Run full zero-knowledge E2EE + CPace PAKE + parallel chunked file test suite
npm test

# Start local server on http://127.0.0.1:3008
STORAGE_DIR=./data/blobs npm start
```

---

## License

[MIT](./LICENSE)
