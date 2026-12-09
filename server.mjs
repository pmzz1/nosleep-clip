import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ---------------------------------------------------------------------------
// Configuration (Zero-Knowledge E2EE Blind Relay v2)
// ---------------------------------------------------------------------------
function envInt(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

const PORT = envInt('PORT', 3008);
const HOST = process.env.HOST || '0.0.0.0';
const STORAGE_DIR = path.resolve(process.env.STORAGE_DIR || '/data/blobs');
const PUBLIC_DIR = path.resolve(process.env.PUBLIC_DIR || path.join(__dirname, 'public'));

// Allow slight ciphertext overhead (16-byte AES-GCM tag per chunk) above nominal plain file limits
const MAX_PLAIN_FILE_BYTES = envInt('MAX_FILE_BYTES', 2147483648); // 2 GiB
const MAX_FILE_BYTES = MAX_PLAIN_FILE_BYTES + 8192 * 16;
const MAX_ROOM_PLAIN_FILE_BYTES = envInt('MAX_ROOM_FILE_BYTES', 4294967296); // 4 GiB per room
const MAX_ROOM_FILE_BYTES = MAX_ROOM_PLAIN_FILE_BYTES + 16384 * 16;
const MAX_TOTAL_STORAGE_BYTES = envInt('MAX_TOTAL_STORAGE_BYTES', 12884901888); // 12 GiB global disk pool
const MAX_TEXT_PLAIN_BYTES = envInt('MAX_TEXT_BYTES', 1048576); // 1 MiB per text item
const MAX_TEXT_CIPHERTEXT_B64_LEN = Math.ceil(((MAX_TEXT_PLAIN_BYTES + 256) * 4) / 3);
const MAX_ROOM_TEXT_BYTES = envInt('MAX_ROOM_TEXT_BYTES', 16777216); // 16 MiB plain text equivalent per room
const MAX_TOTAL_TEXT_BYTES = envInt('MAX_TOTAL_TEXT_BYTES', 268435456); // 256 MiB encrypted text RAM pool
const MAX_META_CIPHERTEXT_B64_LEN = 16384;
const MAX_ITEMS_PER_ROOM = envInt('MAX_ITEMS_PER_ROOM', 200);
const MAX_ROOMS = envInt('MAX_ROOMS', 50);
const MAX_ROOMS_PER_IP = envInt('MAX_ROOMS_PER_IP', 20);
const DEFAULT_TTL_SECONDS = envInt('DEFAULT_TTL_SECONDS', 3600);
const MIN_TTL_SECONDS = envInt('MIN_TTL_SECONDS', 2);
const MAX_TTL_SECONDS = envInt('MAX_TTL_SECONDS', 86400);
const JOIN_RATE_LIMIT_MAX = envInt('JOIN_RATE_LIMIT_MAX', 20);

const MAX_CHUNK_BYTES = 10485760 + 64; // 10 MB + AES-GCM tag ceiling per PUT chunk
const MAX_JSON_BODY_BYTES = 2097152; // 2 MiB JSON body limit (covers base64 encrypted 1 MiB text)
const FLASH_TTL_MS = 60_000;
const MAX_FLASH_SLOTS = 32;
const PAKE_EXCHANGE_TIMEOUT_MS = 4500;
const RATE_WINDOW_MS = 60_000;
const FLASH_FAIL_MAX = 5;
const FLASH_BLOCK_MS = 120_000;
const STALE_UPLOAD_MS = 15 * 60 * 1000;
const SWEEPER_INTERVAL_MS = 60_000;
const WS_HEARTBEAT_MS = 25_000;

const CSP_POLICY =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; frame-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

const STATIC_MIMES = new Map([
  ['.html', 'text/html; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.js', 'application/javascript; charset=utf-8'],
  ['.mjs', 'application/javascript; charset=utf-8'],
  ['.wasm', 'application/wasm'],
  ['.json', 'application/json; charset=utf-8'],
  ['.svg', 'image/svg+xml'],
  ['.png', 'image/png'],
  ['.ico', 'image/x-icon'],
  ['.txt', 'text/plain; charset=utf-8']
]);

// ---------------------------------------------------------------------------
// In-Memory State (Zero plaintext, zero keys, zero persistence)
// ---------------------------------------------------------------------------
/** @type {Map<string, any>} */
const rooms = new Map();
/** @type {Map<string, any>} */
const sessions = new Map();
/** @type {Map<string, any>} */
const flashPakeSlots = new Map();
/** @type {Map<string, { slotId: string, hostToken: string, resolve: (val: any) => void }>} */
const pendingPakeRequests = new Map();
/** @type {Map<string, { count: number, resetAt: number }>} */
const joinRateBuckets = new Map();
/** @type {Map<string, { fails: number, windowResetAt: number, blockedUntil: number }>} */
const flashFailBuckets = new Map();

let storageUsedBytes = 0;
let pendingReservedBytes = 0;
let textMemoryUsedBytes = 0;

// ---------------------------------------------------------------------------
// Startup Orphan Disk Cleanup
// ---------------------------------------------------------------------------
function initStorageDirSync() {
  fs.mkdirSync(STORAGE_DIR, { recursive: true });
  const entries = fs.readdirSync(STORAGE_DIR, { withFileTypes: true });
  let removed = 0;
  for (const entry of entries) {
    const fullPath = path.join(STORAGE_DIR, entry.name);
    fs.rmSync(fullPath, { recursive: true, force: true });
    removed++;
  }
  return removed;
}

const startupOrphansRemoved = initStorageDirSync();

// ---------------------------------------------------------------------------
// Logging (operational summaries only, never secrets/ciphertexts/IPs)
// ---------------------------------------------------------------------------
function logEvent(fields) {
  process.stdout.write(JSON.stringify({ ts: new Date().toISOString(), ...fields }) + '\n');
}

// ---------------------------------------------------------------------------
// Crypto & Validation Helpers
// ---------------------------------------------------------------------------
function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function deriveRoomIdFromAuthToken(authTokenHex) {
  return sha256Hex('nosleep-clip:e2ee:v2:server-room:' + authTokenHex.toLowerCase()).slice(0, 32);
}

function isValidHex64(val) {
  return typeof val === 'string' && /^[0-9a-f]{64}$/i.test(val);
}

function isValidBase64(val, minDecodedBytes, maxB64Len) {
  if (typeof val !== 'string' || val.length === 0 || val.length > maxB64Len) return false;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(val) || val.length % 4 !== 0) return false;
  const buf = Buffer.from(val, 'base64');
  return buf.length >= minDecodedBytes;
}

function isValidIvBase64(val) {
  if (typeof val !== 'string' || val.length !== 16) return false;
  if (!/^[A-Za-z0-9+/]{14,16}={0,2}$/.test(val)) return false;
  return Buffer.from(val, 'base64').length === 12;
}

// ---------------------------------------------------------------------------
// DTOs & WebSocket Broadcasting
// ---------------------------------------------------------------------------
function toRoomDTO(room) {
  return {
    roomId: room.roomId,
    mode: room.mode,
    label: room.label,
    e2ee: true,
    locked: room.locked,
    ttlSeconds: room.ttlSeconds,
    expiresAt: room.expiresAt,
    now: Date.now(),
    peerCount: room.sockets.size
  };
}

function toItemDTO(item) {
  if (item.type === 'text') {
    return {
      id: item.id,
      type: 'text',
      iv: item.iv,
      ciphertext: item.ciphertext,
      sizeBytes: item.sizeBytes,
      createdAt: item.createdAt
    };
  }
  return {
    id: item.id,
    type: 'file',
    metaIv: item.metaIv,
    encMeta: item.encMeta,
    sizeBytes: item.sizeBytes,
    sha256: item.sha256,
    createdAt: item.createdAt
  };
}

function sendWsJson(ws, payload) {
  if (ws.readyState === 1) {
    ws.send(JSON.stringify(payload));
  }
}

function broadcastRoom(room, payload) {
  const encoded = JSON.stringify(payload);
  for (const ws of room.sockets) {
    if (ws.readyState === 1) {
      ws.send(encoded);
    }
  }
}

// ---------------------------------------------------------------------------
// Storage & Room / Upload / PAKE Slot Lifecycle
// ---------------------------------------------------------------------------
function unlinkSafe(filePath) {
  fsPromises.unlink(filePath).catch(() => {});
}

function deleteFlashSlot(slotId) {
  const entry = flashPakeSlots.get(slotId);
  if (!entry) return;
  if (entry.timer) clearTimeout(entry.timer);
  flashPakeSlots.delete(slotId);
}

function abortUpload(room, upload) {
  if (!upload || upload.state === 'aborted' || upload.state === 'done') return;
  upload.state = 'aborted';
  if (upload._reserved) {
    upload._reserved = false;
    pendingReservedBytes = Math.max(0, pendingReservedBytes - upload.totalBytes);
    if (room) {
      room.pendingFileBytes = Math.max(0, room.pendingFileBytes - upload.totalBytes);
    }
  }
  for (const stream of upload.activeStreams) {
    try {
      stream.destroy();
    } catch {
      // ignore
    }
  }
  upload.activeStreams.clear();
  if (room) {
    room.uploads.delete(upload.uploadId);
  }
  try {
    fs.unlinkSync(upload.partPath);
  } catch {
    // ignore ENOENT
  }
}

function releaseItemResourcesSync(room, item) {
  if (!item || item._released) return;
  item._released = true;
  if (item.type === 'file') {
    if (item.blobId) {
      const blobPath = path.join(STORAGE_DIR, `${item.blobId}.blob`);
      try {
        fs.unlinkSync(blobPath);
      } catch {
        // ignore ENOENT
      }
    }
    storageUsedBytes = Math.max(0, storageUsedBytes - item.sizeBytes);
    if (room) {
      room.fileBytes = Math.max(0, room.fileBytes - item.sizeBytes);
    }
  } else if (item.type === 'text') {
    const mem = item.memBytes || 0;
    const plain = item.sizeBytes || 0;
    textMemoryUsedBytes = Math.max(0, textMemoryUsedBytes - mem);
    if (room) {
      room.textBytes = Math.max(0, room.textBytes - plain);
    }
  }
}

function addItemToRoom(room, item) {
  if (item.type === 'file') {
    storageUsedBytes += item.sizeBytes;
    room.fileBytes += item.sizeBytes;
  } else if (item.type === 'text') {
    textMemoryUsedBytes += item.memBytes || 0;
    room.textBytes += item.sizeBytes || 0;
  }
  room.items.unshift(item);
  while (room.items.length > MAX_ITEMS_PER_ROOM) {
    const evicted = room.items.pop();
    if (evicted) {
      releaseItemResourcesSync(room, evicted);
      broadcastRoom(room, { type: 'item_deleted', itemId: evicted.id });
    }
  }
  broadcastRoom(room, { type: 'item_added', item: toItemDTO(item) });
}

function destroyRoom(roomId, reason = 'manual') {
  const room = rooms.get(roomId);
  if (!room || room.destroying) return false;
  room.destroying = true;

  if (room.timer) {
    clearTimeout(room.timer);
    room.timer = null;
  }

  for (const [slotId, entry] of flashPakeSlots) {
    if (entry.roomId === roomId) {
      deleteFlashSlot(slotId);
    }
  }

  const socketsToClose = Array.from(room.sockets);
  const destroyMsg = JSON.stringify({ type: 'room_destroyed', reason });
  room.sockets.clear();
  for (const ws of socketsToClose) {
    try {
      if (ws.readyState === 1) {
        ws.send(destroyMsg);
        ws.close(1000, reason);
      } else if (ws.readyState === 0) {
        ws.terminate();
      }
    } catch {
      // ignore
    }
  }

  for (const [token, sess] of sessions) {
    if (sess.roomId === roomId) {
      sess.sockets.clear();
      sessions.delete(token);
    }
  }

  for (const upload of Array.from(room.uploads.values())) {
    abortUpload(room, upload);
  }
  room.uploads.clear();

  for (const item of room.items) {
    releaseItemResourcesSync(room, item);
  }
  room.items.length = 0;

  rooms.delete(roomId);
  logEvent({ event: 'room_destroyed', reason, activeRooms: rooms.size });
  return true;
}

function scheduleRoomTimer(room) {
  if (room.timer) {
    clearTimeout(room.timer);
    room.timer = null;
  }
  const delayMs = Math.max(0, room.expiresAt - Date.now());
  room.timer = setTimeout(() => {
    destroyRoom(room.roomId, 'ttl_expired');
  }, delayMs);
  room.timer.unref();
}

function isDisposableEmptyRoom(room) {
  return (
    Boolean(room) &&
    !room.destroying &&
    room.sockets.size === 0 &&
    room.items.length === 0 &&
    room.uploads.size === 0
  );
}

function ensureRoomCapacityForIp(creatorIp) {
  const now = Date.now();
  const ipKey = creatorIp || 'unknown';

  // 1. Purge any already-expired rooms first
  for (const [rid, r] of Array.from(rooms.entries())) {
    if (!r.destroying && now >= r.expiresAt) {
      destroyRoom(rid, 'ttl_expired');
    }
  }

  // 2. Enforce per-IP active room limit (recycle only this IP's own unoccupied empty rooms)
  const countIpRooms = () => {
    let n = 0;
    for (const r of rooms.values()) {
      if (!r.destroying && r.creatorIp === ipKey) n++;
    }
    return n;
  };

  while (countIpRooms() >= MAX_ROOMS_PER_IP) {
    let candidate = null;
    for (const r of rooms.values()) {
      if (r.creatorIp === ipKey && isDisposableEmptyRoom(r) && now - r.createdAt >= 3000) {
        candidate = r;
        break;
      }
    }
    if (!candidate) {
      for (const r of rooms.values()) {
        if (r.creatorIp === ipKey && isDisposableEmptyRoom(r)) {
          candidate = r;
          break;
        }
      }
    }
    if (!candidate) {
      return {
        ok: false,
        status: 429,
        code: 'IP_ROOMS_LIMIT',
        message: 'Too many active rooms for this IP'
      };
    }
    destroyRoom(candidate.roomId, 'evicted_empty');
  }

  // 3. Enforce global active room limit (recycle only unoccupied empty rooms; never evict rooms with content/peers)
  while (rooms.size >= MAX_ROOMS) {
    let candidate = null;
    for (const r of rooms.values()) {
      if (isDisposableEmptyRoom(r) && now - r.createdAt >= 3000) {
        candidate = r;
        break;
      }
    }
    if (!candidate) {
      for (const r of rooms.values()) {
        if (isDisposableEmptyRoom(r)) {
          candidate = r;
          break;
        }
      }
    }
    if (!candidate) {
      return {
        ok: false,
        status: 503,
        code: 'ROOMS_FULL',
        message: 'Maximum active rooms reached'
      };
    }
    destroyRoom(candidate.roomId, 'evicted_empty');
  }

  return { ok: true };
}

function createRoom({ roomId, mode, ttlSeconds, creatorIp }) {
  const now = Date.now();
  const room = {
    roomId,
    mode,
    creatorIp: creatorIp || 'unknown',
    label: '#' + roomId.slice(0, 6),
    locked: false,
    ttlSeconds,
    createdAt: now,
    expiresAt: now + ttlSeconds * 1000,
    timer: null,
    destroying: false,
    textBytes: 0,
    fileBytes: 0,
    pendingFileBytes: 0,
    items: [],
    sockets: new Set(),
    uploads: new Map()
  };
  rooms.set(roomId, room);
  scheduleRoomTimer(room);
  return room;
}

function invalidateSession(token) {
  if (!token) return;
  const sess = sessions.get(token);
  if (!sess) return;
  sessions.delete(token);
  for (const [slotId, entry] of flashPakeSlots) {
    if (entry.hostToken === token) {
      deleteFlashSlot(slotId);
    }
  }
  const room = rooms.get(sess.roomId);
  const sockets = Array.from(sess.sockets);
  sess.sockets.clear();
  for (const ws of sockets) {
    if (room) {
      room.sockets.delete(ws);
    }
    try {
      if (ws.readyState === 1 || ws.readyState === 0) {
        ws.close(1000, 'session_replaced');
      }
    } catch {
      // ignore
    }
  }
  if (room && !room.destroying && sockets.length > 0) {
    broadcastRoom(room, { type: 'peer_count', peerCount: room.sockets.size });
  }
}

function createSession(roomId) {
  const token = crypto.randomBytes(24).toString('base64url');
  const deviceId = crypto.randomBytes(6).toString('hex');
  const session = {
    token,
    roomId,
    deviceId,
    createdAt: Date.now(),
    sockets: new Set()
  };
  sessions.set(token, session);
  return session;
}

// ---------------------------------------------------------------------------
// Auth, Security Headers, Origin, IP & Rate Limiting
// ---------------------------------------------------------------------------
function isHttps(req) {
  const xfp = String(req.headers['x-forwarded-proto'] || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  return xfp === 'https' || Boolean(req.socket?.encrypted);
}

function buildCookieHeader(req, token, clear = false) {
  const secure = isHttps(req) ? '; Secure' : '';
  if (clear) {
    return `clip_sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`;
  }
  return `clip_sid=${token}; Path=/; HttpOnly; SameSite=Lax${secure}`;
}

function parseCookies(cookieHeader) {
  const out = Object.create(null);
  if (typeof cookieHeader !== 'string' || !cookieHeader) return out;
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = val;
  }
  return out;
}

function extractToken(req) {
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    const token = auth.slice(7).trim();
    if (token) return token;
  }
  const cookies = parseCookies(req.headers.cookie);
  if (typeof cookies.clip_sid === 'string' && cookies.clip_sid) {
    return cookies.clip_sid;
  }
  return null;
}

function resolveAuth(req) {
  const token = extractToken(req);
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  const room = rooms.get(session.roomId);
  if (!room || room.destroying || Date.now() >= room.expiresAt) {
    if (room && Date.now() >= room.expiresAt) {
      destroyRoom(room.roomId, 'ttl_expired');
    } else {
      sessions.delete(token);
    }
    return null;
  }
  return { session, room, token };
}

function checkOrigin(req) {
  const origin = req.headers.origin;
  if (origin === undefined) return true;
  if (typeof origin !== 'string' || !req.headers.host) return false;
  try {
    const parsed = new URL(origin);
    return parsed.host === req.headers.host;
  } catch {
    return false;
  }
}

function getClientIp(req) {
  const cfIp = typeof req.headers['cf-connecting-ip'] === 'string' ? req.headers['cf-connecting-ip'].trim() : '';
  if (cfIp && net.isIP(cfIp) !== 0) return cfIp;
  const realIp = typeof req.headers['x-real-ip'] === 'string' ? req.headers['x-real-ip'].trim() : '';
  if (realIp && net.isIP(realIp) !== 0) return realIp;
  return req.socket?.remoteAddress || 'unknown';
}

function checkJoinRateLimit(ip) {
  const now = Date.now();
  let bucket = joinRateBuckets.get(ip);
  if (!bucket || now >= bucket.resetAt) {
    bucket = { count: 0, resetAt: now + RATE_WINDOW_MS };
    joinRateBuckets.set(ip, bucket);
  }
  bucket.count++;
  return bucket.count <= JOIN_RATE_LIMIT_MAX;
}

function isFlashBlocked(ip) {
  const bucket = flashFailBuckets.get(ip);
  if (!bucket) return false;
  const now = Date.now();
  if (bucket.blockedUntil > now) return true;
  if (bucket.blockedUntil > 0 && now >= bucket.blockedUntil) {
    flashFailBuckets.delete(ip);
  }
  return false;
}

function recordFlashFailure(ip) {
  const now = Date.now();
  let bucket = flashFailBuckets.get(ip);
  if (!bucket || now >= bucket.windowResetAt) {
    bucket = { fails: 0, windowResetAt: now + RATE_WINDOW_MS, blockedUntil: 0 };
    flashFailBuckets.set(ip, bucket);
  }
  bucket.fails++;
  if (bucket.fails >= FLASH_FAIL_MAX) {
    bucket.blockedUntil = now + FLASH_BLOCK_MS;
    bucket.fails = 0;
  }
}

function applySecurityHeaders(res, isApiOrDownload = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', CSP_POLICY);
  if (isApiOrDownload) {
    res.setHeader('Cache-Control', 'no-store');
  }
}

function sendJson(res, status, data, reqMeta) {
  applySecurityHeaders(res, true);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(data));
  if (reqMeta) reqMeta.errorCode = data?.code || null;
}

function sendError(res, status, code, message, reqMeta) {
  sendJson(res, status, { error: message, code }, reqMeta);
}

// ---------------------------------------------------------------------------
// Body Parsing & Streaming Helpers
// ---------------------------------------------------------------------------
class HttpBodyError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function readJsonBody(req, maxBytes = MAX_JSON_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const contentLength = Number(req.headers['content-length']);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      reject(new HttpBodyError(413, 'PAYLOAD_TOO_LARGE', 'Payload too large'));
      req.resume();
      return;
    }

    const chunks = [];
    let total = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        reject(new HttpBodyError(413, 'PAYLOAD_TOO_LARGE', 'Payload too large'));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      if (total === 0) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks, total).toString('utf8'));
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new HttpBodyError(400, 'INVALID_INPUT', 'JSON object expected'));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new HttpBodyError(400, 'INVALID_JSON', 'Invalid JSON body'));
      }
    });

    req.on('error', () => {
      if (settled) return;
      settled = true;
      reject(new HttpBodyError(400, 'REQUEST_ERROR', 'Request stream error'));
    });

    req.on('aborted', () => {
      if (settled) return;
      settled = true;
      reject(new HttpBodyError(400, 'REQUEST_ABORTED', 'Request aborted'));
    });

    req.on('close', () => {
      if (settled) return;
      settled = true;
      reject(new HttpBodyError(400, 'REQUEST_ABORTED', 'Request closed before completion'));
    });
  });
}

function streamChunkToUpload(req, room, upload, chunkIndex, expectedBytes) {
  return new Promise((resolve, reject) => {
    const offset = chunkIndex * upload.chunkSize;
    const ws = fs.createWriteStream(upload.partPath, {
      flags: 'r+',
      start: offset,
      autoClose: true
    });
    upload.activeStreams.add(ws);

    let receivedBytes = 0;
    let settled = false;
    let reqEnded = false;
    let rejectedDuringStream = false;

    const cleanupStreamTracking = () => {
      upload.activeStreams.delete(ws);
    };

    const fail = (status, code, message) => {
      if (settled) return;
      settled = true;
      rejectedDuringStream = true;
      cleanupStreamTracking();
      try {
        ws.destroy();
      } catch {
        // ignore
      }
      req.resume();
      reject(new HttpBodyError(status, code, message));
    };

    ws.on('close', () => {
      cleanupStreamTracking();
      if (!settled) {
        fail(409, 'UPLOAD_ABORTED', 'Upload stream closed before completion');
      }
    });
    ws.on('error', () => {
      fail(500, 'STORAGE_WRITE_ERROR', 'Failed to write chunk');
    });

    ws.on('finish', () => {
      cleanupStreamTracking();
      if (settled || rejectedDuringStream) return;
      if (!reqEnded || receivedBytes !== expectedBytes) {
        settled = true;
        reject(new HttpBodyError(400, 'CHUNK_SIZE_MISMATCH', 'Chunk byte length mismatch'));
        return;
      }
      settled = true;
      resolve();
    });

    req.on('data', (buf) => {
      if (settled || rejectedDuringStream) return;
      if (upload.state !== 'active' || room.destroying || !rooms.has(room.roomId)) {
        fail(409, 'UPLOAD_ABORTED', 'Upload is no longer active');
        return;
      }
      receivedBytes += buf.length;
      if (receivedBytes > MAX_CHUNK_BYTES) {
        fail(413, 'CHUNK_TOO_LARGE', 'Chunk exceeds maximum allowed size');
        return;
      }
      if (receivedBytes > expectedBytes) {
        fail(400, 'CHUNK_SIZE_MISMATCH', 'Chunk exceeds expected byte length');
        return;
      }
      const ok = ws.write(buf);
      if (!ok) {
        req.pause();
        ws.once('drain', () => {
          if (!settled && !rejectedDuringStream) req.resume();
        });
      }
    });

    req.on('end', () => {
      if (settled || rejectedDuringStream) return;
      reqEnded = true;
      if (receivedBytes !== expectedBytes) {
        fail(400, 'CHUNK_SIZE_MISMATCH', 'Chunk byte length mismatch');
        return;
      }
      ws.end();
    });

    req.on('aborted', () => {
      fail(400, 'REQUEST_ABORTED', 'Upload chunk aborted');
    });

    req.on('close', () => {
      if (!reqEnded && !settled) {
        fail(400, 'REQUEST_ABORTED', 'Upload chunk connection closed');
      }
    });

    req.on('error', () => {
      fail(400, 'REQUEST_ERROR', 'Upload chunk stream error');
    });
  });
}

function computeFileSha256(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const rs = fs.createReadStream(filePath);
    rs.on('data', (chunk) => hash.update(chunk));
    rs.on('end', () => resolve(hash.digest('hex')));
    rs.on('error', (err) => reject(err));
  });
}

function validateTtlSeconds(value) {
  if (value === undefined) return DEFAULT_TTL_SECONDS;
  if (typeof value !== 'number' || !Number.isInteger(value)) return null;
  if (value < MIN_TTL_SECONDS || value > MAX_TTL_SECONDS) return null;
  return value;
}

function getLiveFlashSlot(slotId, now = Date.now()) {
  const slot = flashPakeSlots.get(slotId);
  if (!slot) return null;
  if (slot.consumed || now >= slot.expiresAt) {
    deleteFlashSlot(slotId);
    return null;
  }
  const room = rooms.get(slot.roomId);
  if (!room || room.destroying || now >= room.expiresAt) {
    deleteFlashSlot(slotId);
    if (room && now >= room.expiresAt) destroyRoom(room.roomId, 'ttl_expired');
    return null;
  }
  const hostSession = sessions.get(slot.hostToken);
  if (!hostSession || hostSession.sockets.size === 0) {
    return null;
  }
  return { slot, room, hostSession };
}

function queryHostPakeOverWs(hostSession, slotId, yb, clientKc) {
  return new Promise((resolve) => {
    const reqId = crypto.randomUUID();
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      pendingPakeRequests.delete(reqId);
      resolve({ match: false, timeout: true });
    }, PAKE_EXCHANGE_TIMEOUT_MS);
    timer.unref();

    pendingPakeRequests.set(reqId, {
      slotId,
      hostToken: hostSession.token,
      resolve: (payload) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        pendingPakeRequests.delete(reqId);
        resolve(payload);
      }
    });

    const frame = JSON.stringify({
      type: 'pake_exchange_req',
      reqId,
      slotId,
      yb,
      clientKc
    });
    let sentCount = 0;
    for (const ws of hostSession.sockets) {
      if (ws.readyState === 1) {
        ws.send(frame);
        sentCount++;
      }
    }
    if (sentCount === 0) {
      settled = true;
      clearTimeout(timer);
      pendingPakeRequests.delete(reqId);
      resolve({ match: false, offline: true });
    }
  });
}

// ---------------------------------------------------------------------------
// Static File Server
// ---------------------------------------------------------------------------
async function serveStatic(req, res, pathname, reqMeta) {
  reqMeta.route = pathname === '/' ? '/' : '/static';
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    sendError(res, 405, 'METHOD_NOT_ALLOWED', 'Method not allowed', reqMeta);
    return;
  }

  let relPath = pathname === '/' ? '/index.html' : pathname;
  try {
    relPath = decodeURIComponent(relPath);
  } catch {
    sendError(res, 400, 'INVALID_PATH', 'Invalid path', reqMeta);
    return;
  }

  if (relPath.includes('\0') || relPath.includes('\\')) {
    sendError(res, 403, 'FORBIDDEN', 'Forbidden', reqMeta);
    return;
  }

  const resolved = path.resolve(PUBLIC_DIR, '.' + relPath);
  if (resolved !== PUBLIC_DIR && !resolved.startsWith(PUBLIC_DIR + path.sep)) {
    sendError(res, 403, 'FORBIDDEN', 'Forbidden', reqMeta);
    return;
  }

  let stat;
  try {
    stat = await fsPromises.stat(resolved);
  } catch {
    if (pathname === '/favicon.ico') {
      reqMeta.route = '/favicon.ico';
      applySecurityHeaders(res, false);
      res.statusCode = 204;
      res.setHeader('Cache-Control', 'no-cache');
      res.end();
      return;
    }
    sendError(res, 404, 'NOT_FOUND', 'Not found', reqMeta);
    return;
  }

  if (!stat.isFile()) {
    sendError(res, 404, 'NOT_FOUND', 'Not found', reqMeta);
    return;
  }

  const ext = path.extname(resolved).toLowerCase();
  const contentType = STATIC_MIMES.get(ext) || 'application/octet-stream';

  applySecurityHeaders(res, false);
  res.statusCode = 200;
  res.setHeader('Content-Type', contentType);
  res.setHeader('Content-Length', String(stat.size));
  res.setHeader('Cache-Control', 'no-cache');

  if (req.method === 'HEAD') {
    res.end();
    return;
  }

  const rs = fs.createReadStream(resolved);
  rs.on('error', () => {
    if (!res.headersSent) {
      sendError(res, 500, 'STATIC_READ_ERROR', 'Failed to read static asset', reqMeta);
    } else {
      res.destroy();
    }
  });
  req.on('close', () => rs.destroy());
  rs.pipe(res);
}

// ---------------------------------------------------------------------------
// HTTP Request Router
// ---------------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  const startMs = Date.now();
  const reqMeta = { route: 'unknown', errorCode: null };

  let logged = false;
  const logOnce = () => {
    if (logged) return;
    logged = true;
    logEvent({
      method: req.method,
      route: reqMeta.route,
      status: res.statusCode,
      durationMs: Date.now() - startMs,
      err: reqMeta.errorCode || undefined
    });
  };
  res.on('finish', logOnce);
  res.on('close', logOnce);

  try {
    const urlObj = new URL(req.url || '/', 'http://localhost');
    const pathname = urlObj.pathname;
    const method = req.method || 'GET';

    // Origin CSRF check for mutating requests
    if (method === 'POST' || method === 'PUT' || method === 'DELETE' || method === 'PATCH') {
      if (!checkOrigin(req)) {
        reqMeta.route = pathname.startsWith('/api/') ? '/api/*' : pathname;
        sendError(res, 403, 'INVALID_ORIGIN', 'Origin mismatch', reqMeta);
        return;
      }
    }

    // 1. GET /api/health
    if (method === 'GET' && pathname === '/api/health') {
      reqMeta.route = '/api/health';
      sendJson(
        res,
        200,
        {
          ok: true,
          e2ee: 'argon2id+cpace-r255+aes-256-gcm',
          rooms: rooms.size,
          maxRooms: MAX_ROOMS,
          maxRoomsPerIp: MAX_ROOMS_PER_IP,
          storageUsedBytes,
          storageMaxBytes: MAX_TOTAL_STORAGE_BYTES,
          textMemoryUsedBytes,
          textMemoryMaxBytes: MAX_TOTAL_TEXT_BYTES,
          maxFileBytes: MAX_PLAIN_FILE_BYTES,
          maxRoomFileBytes: MAX_ROOM_PLAIN_FILE_BYTES,
          maxRoomTextBytes: MAX_ROOM_TEXT_BYTES,
          uptimeSec: Math.floor(process.uptime())
        },
        reqMeta
      );
      return;
    }

    // 2. GET /api/session
    if (method === 'GET' && pathname === '/api/session') {
      reqMeta.route = '/api/session';
      const auth = resolveAuth(req);
      if (!auth) {
        sendError(res, 401, 'UNAUTHORIZED', 'Authentication required', reqMeta);
        return;
      }
      sendJson(
        res,
        200,
        {
          authenticated: true,
          deviceId: auth.session.deviceId,
          room: toRoomDTO(auth.room),
          items: auth.room.items.map(toItemDTO)
        },
        reqMeta
      );
      return;
    }

    // 3. GET /api/flash-pake/slots (Public blind CPace offers, zero roomId or PIN leaked)
    if (method === 'GET' && pathname === '/api/flash-pake/slots') {
      reqMeta.route = '/api/flash-pake/slots';
      const ip = getClientIp(req);
      if (isFlashBlocked(ip)) {
        res.setHeader('Retry-After', '120');
        sendError(res, 429, 'RATE_LIMITED', 'Too many failed flash code attempts', reqMeta);
        return;
      }
      const now = Date.now();
      const slots = [];
      let lockedCount = 0;
      for (const slotId of Array.from(flashPakeSlots.keys())) {
        const live = getLiveFlashSlot(slotId, now);
        if (!live) continue;
        if (live.room.locked) {
          lockedCount++;
          continue;
        }
        slots.push({
          slotId: live.slot.slotId,
          sessionNonce: live.slot.sessionNonce,
          ya: live.slot.ya
        });
      }
      sendJson(res, 200, { slots, lockedCount }, reqMeta);
      return;
    }

    // 4. POST /api/flash-pake/exchange (Zero-knowledge CPace 4-digit code handshake)
    if (method === 'POST' && pathname === '/api/flash-pake/exchange') {
      reqMeta.route = '/api/flash-pake/exchange';
      const ip = getClientIp(req);
      if (!checkJoinRateLimit(ip)) {
        res.setHeader('Retry-After', '60');
        sendError(res, 429, 'RATE_LIMITED', 'Too many requests', reqMeta);
        return;
      }
      if (isFlashBlocked(ip)) {
        res.setHeader('Retry-After', '120');
        sendError(res, 429, 'RATE_LIMITED', 'Too many failed flash code attempts', reqMeta);
        return;
      }

      const body = await readJsonBody(req);
      if (!Array.isArray(body.candidates) || body.candidates.length === 0 || body.candidates.length > MAX_FLASH_SLOTS) {
        sendError(res, 400, 'INVALID_INPUT', 'candidates array required', reqMeta);
        return;
      }

      const validProbes = [];
      let sawLockedRoom = false;
      const seenSlots = new Set();

      for (const cand of body.candidates) {
        if (!cand || typeof cand !== 'object') {
          sendError(res, 400, 'INVALID_INPUT', 'Invalid candidate entry', reqMeta);
          return;
        }
        const slotId = String(cand.slotId || '');
        if (!/^[0-9a-f-]{36}$/i.test(slotId) || !isValidHex64(cand.yb) || !isValidHex64(cand.clientKc)) {
          sendError(res, 400, 'INVALID_INPUT', 'Invalid CPace parameters', reqMeta);
          return;
        }
        if (seenSlots.has(slotId)) continue;
        seenSlots.add(slotId);

        const live = getLiveFlashSlot(slotId);
        if (!live) continue;
        if (live.room.locked) {
          sawLockedRoom = true;
          continue;
        }
        validProbes.push({ cand, live });
      }

      if (validProbes.length === 0) {
        if (sawLockedRoom) {
          sendError(res, 423, 'ROOM_LOCKED', 'Room is locked', reqMeta);
          return;
        }
        recordFlashFailure(ip);
        sendError(res, 404, 'INVALID_FLASH_CODE', 'Invalid or expired flash code', reqMeta);
        return;
      }

      const results = await Promise.all(
        validProbes.map(async ({ cand, live }) => {
          const resp = await queryHostPakeOverWs(
            live.hostSession,
            live.slot.slotId,
            cand.yb.toLowerCase(),
            cand.clientKc.toLowerCase()
          );
          return { live, resp };
        })
      );

      for (const { live, resp } of results) {
        if (
          resp &&
          resp.match === true &&
          isValidIvBase64(resp.iv) &&
          isValidBase64(resp.wrappedSeed, 48, 256)
        ) {
          const { slot } = live;
          const room = rooms.get(slot.roomId);
          if (!room || room.destroying || Date.now() >= room.expiresAt || slot.consumed || !flashPakeSlots.has(slot.slotId)) {
            continue;
          }
          if (room.locked) {
            sendError(res, 423, 'ROOM_LOCKED', 'Room is locked', reqMeta);
            return;
          }

          // Atomically consume single-use PAKE slot
          slot.consumed = true;
          deleteFlashSlot(slot.slotId);

          const priorToken = extractToken(req);
          if (priorToken) invalidateSession(priorToken);

          const session = createSession(room.roomId);
          res.setHeader('Set-Cookie', buildCookieHeader(req, session.token, false));
          sendJson(
            res,
            200,
            {
              matchedSlotId: slot.slotId,
              iv: resp.iv,
              wrappedSeed: resp.wrappedSeed,
              roomId: room.roomId,
              sessionToken: session.token,
              deviceId: session.deviceId,
              room: toRoomDTO(room),
              items: room.items.map(toItemDTO)
            },
            reqMeta
          );
          return;
        }
      }

      // No slot matched: enforce strict per-slot strike limit & per-IP strike limit
      for (const { live, resp } of results) {
        live.slot.failCount = (live.slot.failCount || 0) + 1;
        if (resp?.exhausted || live.slot.failCount >= 3) {
          deleteFlashSlot(live.slot.slotId);
        }
      }
      recordFlashFailure(ip);
      sendError(res, 404, 'INVALID_FLASH_CODE', 'Invalid or expired flash code', reqMeta);
      return;
    }

    // 5. POST /api/rooms/random (Client supplies HKDF authToken; server never sees seed or key)
    if (method === 'POST' && pathname === '/api/rooms/random') {
      reqMeta.route = '/api/rooms/random';
      const ip = getClientIp(req);
      if (!checkJoinRateLimit(ip)) {
        res.setHeader('Retry-After', '60');
        sendError(res, 429, 'RATE_LIMITED', 'Too many requests', reqMeta);
        return;
      }

      const body = await readJsonBody(req);
      if (!isValidHex64(body.authToken)) {
        sendError(res, 400, 'INVALID_INPUT', '64-char hex authToken required', reqMeta);
        return;
      }
      const ttlSeconds = validateTtlSeconds(body.ttlSeconds);
      if (ttlSeconds === null) {
        sendError(res, 400, 'INVALID_INPUT', 'Invalid ttlSeconds', reqMeta);
        return;
      }

      const roomId = deriveRoomIdFromAuthToken(body.authToken);
      const existing = rooms.get(roomId);
      if (existing && !existing.destroying && Date.now() < existing.expiresAt) {
        sendError(res, 409, 'ROOM_EXISTS', 'Room already exists', reqMeta);
        return;
      }
      if (existing) {
        destroyRoom(roomId, 'ttl_expired');
      }

      const cap = ensureRoomCapacityForIp(ip);
      if (!cap.ok) {
        sendError(res, cap.status, cap.code, cap.message, reqMeta);
        return;
      }

      const priorToken = extractToken(req);
      if (priorToken) invalidateSession(priorToken);

      const room = createRoom({ roomId, mode: 'random', ttlSeconds, creatorIp: ip });
      const session = createSession(roomId);

      res.setHeader('Set-Cookie', buildCookieHeader(req, session.token, false));
      sendJson(
        res,
        201,
        {
          roomId,
          sessionToken: session.token,
          deviceId: session.deviceId,
          room: toRoomDTO(room),
          items: []
        },
        reqMeta
      );
      return;
    }

    // 6. POST /api/rooms/join (Blind authToken join: 'key' for QR/#k= and 'passphrase' for Argon2id+HKDF)
    if (method === 'POST' && pathname === '/api/rooms/join') {
      reqMeta.route = '/api/rooms/join';
      const ip = getClientIp(req);
      if (!checkJoinRateLimit(ip)) {
        res.setHeader('Retry-After', '60');
        sendError(res, 429, 'RATE_LIMITED', 'Too many requests', reqMeta);
        return;
      }

      const body = await readJsonBody(req);
      const mode = body.mode;

      if (mode === 'key' || mode === 'random') {
        if (!isValidHex64(body.authToken)) {
          sendError(res, 400, 'INVALID_INPUT', '64-char hex authToken required', reqMeta);
          return;
        }
        const roomId = deriveRoomIdFromAuthToken(body.authToken);
        const room = rooms.get(roomId);
        if (!room || room.destroying || Date.now() >= room.expiresAt) {
          if (room && Date.now() >= room.expiresAt) destroyRoom(room.roomId, 'ttl_expired');
          sendError(res, 404, 'ROOM_NOT_FOUND', 'Room not found or expired', reqMeta);
          return;
        }
        if (room.locked) {
          sendError(res, 423, 'ROOM_LOCKED', 'Room is locked', reqMeta);
          return;
        }

        const priorToken = extractToken(req);
        if (priorToken) invalidateSession(priorToken);

        const session = createSession(room.roomId);
        res.setHeader('Set-Cookie', buildCookieHeader(req, session.token, false));
        sendJson(
          res,
          200,
          {
            roomId: room.roomId,
            sessionToken: session.token,
            deviceId: session.deviceId,
            room: toRoomDTO(room),
            items: room.items.map(toItemDTO)
          },
          reqMeta
        );
        return;
      }

      if (mode === 'passphrase') {
        if (!isValidHex64(body.authToken)) {
          sendError(res, 400, 'INVALID_INPUT', '64-char hex authToken required (raw passphrase rejected)', reqMeta);
          return;
        }
        const ttlSeconds = validateTtlSeconds(body.ttlSeconds);
        if (ttlSeconds === null) {
          sendError(res, 400, 'INVALID_INPUT', 'Invalid ttlSeconds', reqMeta);
          return;
        }

        const roomId = deriveRoomIdFromAuthToken(body.authToken);
        let room = rooms.get(roomId);
        let created = false;

        if (room && Date.now() >= room.expiresAt) {
          destroyRoom(room.roomId, 'ttl_expired');
          room = undefined;
        }

        if (room) {
          if (room.locked) {
            sendError(res, 423, 'ROOM_LOCKED', 'Room is locked', reqMeta);
            return;
          }
        } else {
          const cap = ensureRoomCapacityForIp(ip);
          if (!cap.ok) {
            sendError(res, cap.status, cap.code, cap.message, reqMeta);
            return;
          }
          room = createRoom({ roomId, mode: 'passphrase', ttlSeconds, creatorIp: ip });
          created = true;
        }

        const priorToken = extractToken(req);
        if (priorToken) invalidateSession(priorToken);

        const session = createSession(room.roomId);
        res.setHeader('Set-Cookie', buildCookieHeader(req, session.token, false));
        sendJson(
          res,
          created ? 201 : 200,
          {
            roomId: room.roomId,
            sessionToken: session.token,
            deviceId: session.deviceId,
            room: toRoomDTO(room),
            items: room.items.map(toItemDTO)
          },
          reqMeta
        );
        return;
      }

      sendError(res, 400, 'INVALID_INPUT', 'Unsupported join mode', reqMeta);
      return;
    }

    // Room-scoped API endpoints: /api/rooms/:roomId/...
    const roomMatch = /^\/api\/rooms\/([0-9a-f]{32})(?:\/(.*))?$/.exec(pathname);
    if (roomMatch) {
      const roomId = roomMatch[1];
      const subPath = roomMatch[2] || '';

      const auth = resolveAuth(req);
      if (!auth) {
        reqMeta.route = '/api/rooms/:roomId/*';
        sendError(res, 401, 'UNAUTHORIZED', 'Authentication required', reqMeta);
        return;
      }
      if (auth.session.roomId !== roomId) {
        reqMeta.route = '/api/rooms/:roomId/*';
        sendError(res, 403, 'FORBIDDEN', 'Room access denied', reqMeta);
        return;
      }

      const { room, session, token } = auth;

      // 7. POST /api/rooms/:roomId/leave
      if (method === 'POST' && subPath === 'leave') {
        reqMeta.route = '/api/rooms/:roomId/leave';
        invalidateSession(token);
        applySecurityHeaders(res, true);
        res.setHeader('Set-Cookie', buildCookieHeader(req, '', true));
        res.statusCode = 204;
        res.end();
        return;
      }

      // 8. POST /api/rooms/:roomId/lock
      if (method === 'POST' && subPath === 'lock') {
        reqMeta.route = '/api/rooms/:roomId/lock';
        const body = await readJsonBody(req);
        if (typeof body.locked !== 'boolean') {
          sendError(res, 400, 'INVALID_INPUT', 'locked must be a boolean', reqMeta);
          return;
        }
        room.locked = body.locked;
        const dto = toRoomDTO(room);
        broadcastRoom(room, { type: 'room_meta_updated', room: dto });
        sendJson(res, 200, { locked: room.locked, room: dto }, reqMeta);
        return;
      }

      // 9. POST /api/rooms/:roomId/ttl
      if (method === 'POST' && subPath === 'ttl') {
        reqMeta.route = '/api/rooms/:roomId/ttl';
        const body = await readJsonBody(req);
        const now = Date.now();

        if (body.ttlSeconds !== undefined) {
          const ttlSeconds = validateTtlSeconds(body.ttlSeconds);
          if (ttlSeconds === null) {
            sendError(res, 400, 'INVALID_INPUT', 'Invalid ttlSeconds', reqMeta);
            return;
          }
          room.ttlSeconds = ttlSeconds;
          room.expiresAt = now + ttlSeconds * 1000;
        } else if (body.extendSeconds !== undefined) {
          const ext = body.extendSeconds;
          if (typeof ext !== 'number' || !Number.isInteger(ext) || ext < 1 || ext > MAX_TTL_SECONDS) {
            sendError(res, 400, 'INVALID_INPUT', 'Invalid extendSeconds', reqMeta);
            return;
          }
          room.expiresAt = Math.min(
            now + MAX_TTL_SECONDS * 1000,
            Math.max(room.expiresAt, now) + ext * 1000
          );
          room.ttlSeconds = Math.max(MIN_TTL_SECONDS, Math.ceil((room.expiresAt - now) / 1000));
        } else {
          sendError(res, 400, 'INVALID_INPUT', 'ttlSeconds or extendSeconds required', reqMeta);
          return;
        }

        scheduleRoomTimer(room);
        const dto = toRoomDTO(room);
        broadcastRoom(room, { type: 'room_meta_updated', room: dto });
        sendJson(res, 200, { room: dto }, reqMeta);
        return;
      }

      // 10. POST /api/rooms/:roomId/flash-pake/init (Register blind CPace offer; server never sees 4-digit code)
      if (method === 'POST' && subPath === 'flash-pake/init') {
        reqMeta.route = '/api/rooms/:roomId/flash-pake/init';
        if (room.locked) {
          sendError(res, 423, 'ROOM_LOCKED', 'Room is locked', reqMeta);
          return;
        }
        const body = await readJsonBody(req);
        if (!isValidHex64(body.sessionNonce) || !isValidHex64(body.ya)) {
          sendError(res, 400, 'INVALID_INPUT', '64-char hex sessionNonce and ya required', reqMeta);
          return;
        }

        // Replace any prior active slot from this exact host session
        for (const [oldSlotId, oldEntry] of flashPakeSlots) {
          if (oldEntry.hostToken === token || Date.now() >= oldEntry.expiresAt) {
            deleteFlashSlot(oldSlotId);
          }
        }
        if (flashPakeSlots.size >= MAX_FLASH_SLOTS) {
          sendError(res, 503, 'FLASH_SLOTS_FULL', 'Too many active flash sessions', reqMeta);
          return;
        }

        const slotId = crypto.randomUUID();
        const expiresAt = Date.now() + FLASH_TTL_MS;
        const timer = setTimeout(() => {
          deleteFlashSlot(slotId);
        }, FLASH_TTL_MS);
        timer.unref();

        flashPakeSlots.set(slotId, {
          slotId,
          roomId: room.roomId,
          hostToken: token,
          deviceId: session.deviceId,
          sessionNonce: body.sessionNonce.toLowerCase(),
          ya: body.ya.toLowerCase(),
          expiresAt,
          failCount: 0,
          consumed: false,
          timer
        });

        sendJson(res, 201, { slotId, expiresAt, ttlSeconds: 60 }, reqMeta);
        return;
      }

      // 11. DELETE /api/rooms/:roomId
      if (method === 'DELETE' && subPath === '') {
        reqMeta.route = '/api/rooms/:roomId';
        res.setHeader('Set-Cookie', buildCookieHeader(req, '', true));
        destroyRoom(roomId, 'manual');
        sendJson(res, 200, { destroyed: true }, reqMeta);
        return;
      }

      // 12. POST /api/rooms/:roomId/items/text (Ciphertext-only; plaintext strictly rejected)
      if (method === 'POST' && subPath === 'items/text') {
        reqMeta.route = '/api/rooms/:roomId/items/text';
        const body = await readJsonBody(req);
        if ('text' in body) {
          sendError(res, 400, 'PLAINTEXT_REJECTED', 'Plaintext is forbidden; E2EE ciphertext required', reqMeta);
          return;
        }
        if (!isValidIvBase64(body.iv)) {
          sendError(res, 400, 'INVALID_INPUT', '12-byte base64 iv required', reqMeta);
          return;
        }
        if (!isValidBase64(body.ciphertext, 18, MAX_TEXT_CIPHERTEXT_B64_LEN)) {
          sendError(res, 413, 'INVALID_CIPHERTEXT', 'Invalid or oversized ciphertext', reqMeta);
          return;
        }

        const decodedLen = Buffer.from(body.ciphertext, 'base64').length;
        const approxSize = Math.max(1, decodedLen - 28);
        if (approxSize > MAX_ROOM_TEXT_BYTES) {
          sendError(res, 413, 'INVALID_CIPHERTEXT', 'Text exceeds per-room text quota', reqMeta);
          return;
        }
        const memBytes = Buffer.byteLength(body.ciphertext, 'utf8') + Buffer.byteLength(body.iv, 'utf8');

        // Compute how many oldest text items in this room must be evicted to fit MAX_ROOM_TEXT_BYTES / MAX_ITEMS_PER_ROOM
        let projectedRoomText = room.textBytes;
        let reclaimableMem = 0;
        const toEvictIndices = [];
        for (let i = room.items.length - 1; i >= 0 && projectedRoomText + approxSize > MAX_ROOM_TEXT_BYTES; i--) {
          const cand = room.items[i];
          if (cand.type === 'text') {
            projectedRoomText = Math.max(0, projectedRoomText - (cand.sizeBytes || 0));
            reclaimableMem += cand.memBytes || 0;
            toEvictIndices.push(i);
          }
        }
        if (
          room.items.length - toEvictIndices.length >= MAX_ITEMS_PER_ROOM &&
          room.items.length > 0
        ) {
          for (let i = room.items.length - 1; i >= 0; i--) {
            if (!toEvictIndices.includes(i)) {
              const tailCand = room.items[i];
              if (tailCand.type === 'text') {
                reclaimableMem += tailCand.memBytes || 0;
              }
              break;
            }
          }
        }

        if (textMemoryUsedBytes - reclaimableMem + memBytes > MAX_TOTAL_TEXT_BYTES) {
          sendError(res, 507, 'TEXT_POOL_FULL', 'Global encrypted text memory pool is full', reqMeta);
          return;
        }

        for (const idx of toEvictIndices) {
          const [evicted] = room.items.splice(idx, 1);
          if (evicted) {
            releaseItemResourcesSync(room, evicted);
            broadcastRoom(room, { type: 'item_deleted', itemId: evicted.id });
          }
        }

        const item = {
          id: crypto.randomUUID(),
          type: 'text',
          iv: body.iv,
          ciphertext: body.ciphertext,
          sizeBytes: approxSize,
          memBytes,
          createdAt: Date.now()
        };
        addItemToRoom(room, item);
        sendJson(res, 201, { item: toItemDTO(item) }, reqMeta);
        return;
      }

      // 13. POST /api/rooms/:roomId/upload/init (Encrypted metadata only; plaintext filename/mime rejected)
      if (method === 'POST' && subPath === 'upload/init') {
        reqMeta.route = '/api/rooms/:roomId/upload/init';
        const body = await readJsonBody(req);
        if ('filename' in body || 'mimeType' in body) {
          sendError(res, 400, 'PLAINTEXT_REJECTED', 'Plaintext metadata forbidden; encMeta required', reqMeta);
          return;
        }
        if (!isValidIvBase64(body.metaIv) || !isValidBase64(body.encMeta, 32, MAX_META_CIPHERTEXT_B64_LEN)) {
          sendError(res, 400, 'INVALID_INPUT', 'Valid metaIv and encMeta required', reqMeta);
          return;
        }

        const totalBytes = body.totalBytes;
        const chunkSize = body.chunkSize;
        const totalChunks = body.totalChunks;

        if (typeof totalBytes !== 'number' || !Number.isInteger(totalBytes) || totalBytes < 16) {
          sendError(res, 400, 'INVALID_INPUT', 'Invalid encrypted totalBytes', reqMeta);
          return;
        }
        if (totalBytes > MAX_FILE_BYTES) {
          sendError(res, 413, 'FILE_TOO_LARGE', 'File exceeds maximum allowed size', reqMeta);
          return;
        }
        if (
          typeof chunkSize !== 'number' ||
          !Number.isInteger(chunkSize) ||
          chunkSize < 17 ||
          chunkSize > MAX_CHUNK_BYTES
        ) {
          sendError(res, 400, 'INVALID_INPUT', 'Invalid chunkSize', reqMeta);
          return;
        }
        const expectedTotalChunks = Math.max(1, Math.ceil(totalBytes / chunkSize));
        if (
          typeof totalChunks !== 'number' ||
          !Number.isInteger(totalChunks) ||
          totalChunks !== expectedTotalChunks
        ) {
          sendError(res, 400, 'INVALID_INPUT', 'Invalid totalChunks', reqMeta);
          return;
        }

        let expectedSha256 = null;
        if (body.sha256 !== undefined && body.sha256 !== null && body.sha256 !== '') {
          if (!isValidHex64(body.sha256)) {
            sendError(res, 400, 'INVALID_INPUT', 'Invalid sha256 format', reqMeta);
            return;
          }
          expectedSha256 = body.sha256.toLowerCase();
        }

        if (room.fileBytes + room.pendingFileBytes + totalBytes > MAX_ROOM_FILE_BYTES) {
          sendError(res, 413, 'ROOM_STORAGE_FULL', 'Room file storage quota exceeded', reqMeta);
          return;
        }

        if (storageUsedBytes + pendingReservedBytes + totalBytes > MAX_TOTAL_STORAGE_BYTES) {
          sendError(res, 507, 'STORAGE_POOL_FULL', 'Insufficient temporary storage space', reqMeta);
          return;
        }

        const uploadId = crypto.randomUUID();
        const partPath = path.join(STORAGE_DIR, `${uploadId}.part`);

        pendingReservedBytes += totalBytes;
        room.pendingFileBytes += totalBytes;

        try {
          const fh = await fsPromises.open(partPath, 'w');
          try {
            await fh.truncate(totalBytes);
          } finally {
            await fh.close();
          }
        } catch (err) {
          pendingReservedBytes = Math.max(0, pendingReservedBytes - totalBytes);
          room.pendingFileBytes = Math.max(0, room.pendingFileBytes - totalBytes);
          unlinkSafe(partPath);
          throw err;
        }

        if (room.destroying || !rooms.has(roomId)) {
          pendingReservedBytes = Math.max(0, pendingReservedBytes - totalBytes);
          room.pendingFileBytes = Math.max(0, room.pendingFileBytes - totalBytes);
          unlinkSafe(partPath);
          sendError(res, 404, 'ROOM_NOT_FOUND', 'Room no longer exists', reqMeta);
          return;
        }

        const upload = {
          uploadId,
          roomId,
          partPath,
          metaIv: body.metaIv,
          encMeta: body.encMeta,
          totalBytes,
          chunkSize,
          totalChunks,
          expectedSha256,
          state: 'active',
          _reserved: true,
          receivedChunks: new Set(),
          receivedBytes: 0,
          activeStreams: new Set(),
          lastActivityAt: Date.now()
        };
        room.uploads.set(uploadId, upload);

        sendJson(
          res,
          201,
          {
            uploadId,
            chunkSize,
            totalChunks
          },
          reqMeta
        );
        return;
      }

      // 14. PUT /api/rooms/:roomId/upload/:uploadId/:chunkIndex
      const chunkMatch = /^upload\/([0-9a-f-]{36})\/(\d+)$/i.exec(subPath);
      if (method === 'PUT' && chunkMatch) {
        reqMeta.route = '/api/rooms/:roomId/upload/:uploadId/:chunkIndex';
        const uploadId = chunkMatch[1];
        const chunkIndex = Number.parseInt(chunkMatch[2], 10);

        const upload = room.uploads.get(uploadId);
        if (!upload) {
          sendError(res, 404, 'UPLOAD_NOT_FOUND', 'Upload session not found', reqMeta);
          return;
        }
        if (upload.state !== 'active') {
          sendError(res, 409, 'UPLOAD_NOT_ACTIVE', 'Upload is not active', reqMeta);
          return;
        }
        if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= upload.totalChunks) {
          sendError(res, 400, 'INVALID_CHUNK_INDEX', 'Invalid chunk index', reqMeta);
          return;
        }

        const expectedBytes =
          chunkIndex < upload.totalChunks - 1
            ? upload.chunkSize
            : upload.totalBytes - chunkIndex * upload.chunkSize;

        const clHeader = req.headers['content-length'];
        if (clHeader !== undefined) {
          const cl = Number(clHeader);
          if (!Number.isFinite(cl) || cl < 0) {
            sendError(res, 400, 'INVALID_CONTENT_LENGTH', 'Invalid Content-Length', reqMeta);
            return;
          }
          if (cl > MAX_CHUNK_BYTES) {
            sendError(res, 413, 'CHUNK_TOO_LARGE', 'Chunk exceeds maximum allowed size', reqMeta);
            return;
          }
          if (cl !== expectedBytes) {
            sendError(res, 400, 'CHUNK_SIZE_MISMATCH', 'Chunk Content-Length mismatch', reqMeta);
            return;
          }
        }

        await streamChunkToUpload(req, room, upload, chunkIndex, expectedBytes);

        if (upload.state !== 'active' || room.destroying || !rooms.has(roomId)) {
          sendError(res, 409, 'UPLOAD_ABORTED', 'Upload is no longer active', reqMeta);
          return;
        }

        upload.lastActivityAt = Date.now();
        if (!upload.receivedChunks.has(chunkIndex)) {
          upload.receivedChunks.add(chunkIndex);
          upload.receivedBytes += expectedBytes;
        }

        sendJson(
          res,
          200,
          {
            chunkIndex,
            received: upload.receivedChunks.size,
            totalChunks: upload.totalChunks
          },
          reqMeta
        );
        return;
      }

      // 15. POST /api/rooms/:roomId/upload/:uploadId/complete
      const completeMatch = /^upload\/([0-9a-f-]{36})\/complete$/i.exec(subPath);
      if (method === 'POST' && completeMatch) {
        reqMeta.route = '/api/rooms/:roomId/upload/:uploadId/complete';
        const uploadId = completeMatch[1];
        const upload = room.uploads.get(uploadId);

        if (!upload) {
          sendError(res, 404, 'UPLOAD_NOT_FOUND', 'Upload session not found', reqMeta);
          return;
        }
        if (upload.state !== 'active') {
          sendError(res, 409, 'UPLOAD_NOT_ACTIVE', 'Upload is not active', reqMeta);
          return;
        }
        if (upload.activeStreams.size > 0) {
          sendError(res, 409, 'CHUNKS_IN_FLIGHT', 'Chunk writes still in progress', reqMeta);
          return;
        }
        if (
          upload.receivedChunks.size !== upload.totalChunks ||
          upload.receivedBytes !== upload.totalBytes
        ) {
          sendError(res, 400, 'INCOMPLETE_UPLOAD', 'Not all chunks have been received', reqMeta);
          return;
        }

        upload.state = 'completing';

        let computedSha256;
        try {
          computedSha256 = await computeFileSha256(upload.partPath);
        } catch (err) {
          if (upload.state === 'completing' && !room.destroying && rooms.has(roomId)) {
            abortUpload(room, upload);
          } else {
            unlinkSafe(upload.partPath);
          }
          if (err && err.code === 'ENOENT') {
            sendError(res, 409, 'UPLOAD_ABORTED', 'Upload was aborted', reqMeta);
            return;
          }
          throw err;
        }

        if (upload.state !== 'completing' || room.destroying || !rooms.has(roomId)) {
          if (upload._reserved) {
            upload._reserved = false;
            pendingReservedBytes = Math.max(0, pendingReservedBytes - upload.totalBytes);
            room.pendingFileBytes = Math.max(0, room.pendingFileBytes - upload.totalBytes);
          }
          unlinkSafe(upload.partPath);
          sendError(res, 409, 'UPLOAD_ABORTED', 'Upload was aborted', reqMeta);
          return;
        }

        if (upload.expectedSha256 && computedSha256 !== upload.expectedSha256) {
          abortUpload(room, upload);
          sendError(res, 400, 'CHECKSUM_MISMATCH', 'SHA-256 checksum mismatch', reqMeta);
          return;
        }

        const blobId = crypto.randomUUID();
        const blobPath = path.join(STORAGE_DIR, `${blobId}.blob`);

        try {
          await fsPromises.rename(upload.partPath, blobPath);
        } catch (err) {
          if (upload.state === 'completing' && !room.destroying && rooms.has(roomId)) {
            abortUpload(room, upload);
          } else {
            unlinkSafe(upload.partPath);
          }
          if (err && err.code === 'ENOENT') {
            sendError(res, 409, 'UPLOAD_ABORTED', 'Upload was aborted', reqMeta);
            return;
          }
          throw err;
        }

        if (upload.state !== 'completing' || room.destroying || !rooms.has(roomId)) {
          if (upload._reserved) {
            upload._reserved = false;
            pendingReservedBytes = Math.max(0, pendingReservedBytes - upload.totalBytes);
            room.pendingFileBytes = Math.max(0, room.pendingFileBytes - upload.totalBytes);
          }
          unlinkSafe(blobPath);
          unlinkSafe(upload.partPath);
          sendError(res, 409, 'UPLOAD_ABORTED', 'Upload was aborted', reqMeta);
          return;
        }

        upload.state = 'done';
        if (upload._reserved) {
          upload._reserved = false;
          pendingReservedBytes = Math.max(0, pendingReservedBytes - upload.totalBytes);
          room.pendingFileBytes = Math.max(0, room.pendingFileBytes - upload.totalBytes);
        }
        room.uploads.delete(uploadId);

        const item = {
          id: crypto.randomUUID(),
          blobId,
          type: 'file',
          metaIv: upload.metaIv,
          encMeta: upload.encMeta,
          sizeBytes: upload.totalBytes,
          sha256: computedSha256,
          createdAt: Date.now()
        };

        addItemToRoom(room, item);
        sendJson(res, 201, { item: toItemDTO(item) }, reqMeta);
        return;
      }

      // 16. GET /api/rooms/:roomId/files/:fileId (Encrypted blob streaming + HTTP Range support)
      const fileMatch = /^files\/([0-9a-f-]{36})$/i.exec(subPath);
      if (method === 'GET' && fileMatch) {
        reqMeta.route = '/api/rooms/:roomId/files/:fileId';
        const fileId = fileMatch[1];
        const item = room.items.find((entry) => entry.id === fileId && entry.type === 'file');
        if (!item || !item.blobId) {
          sendError(res, 404, 'FILE_NOT_FOUND', 'File not found', reqMeta);
          return;
        }

        const blobPath = path.join(STORAGE_DIR, `${item.blobId}.blob`);
        let stat;
        try {
          stat = await fsPromises.stat(blobPath);
        } catch {
          sendError(res, 404, 'FILE_NOT_FOUND', 'File not found on disk', reqMeta);
          return;
        }

        applySecurityHeaders(res, true);
        res.setHeader('Content-Type', 'application/octet-stream');
        res.setHeader('Content-Disposition', 'attachment; filename="encrypted.bin"');
        res.setHeader('Accept-Ranges', 'bytes');

        let start = 0;
        let end = stat.size - 1;
        let statusCode = 200;

        const rangeHdr = req.headers.range;
        if (typeof rangeHdr === 'string' && stat.size > 0) {
          const m = /^bytes=(\d+)-(\d*)$/.exec(rangeHdr.trim());
          if (!m) {
            res.statusCode = 416;
            res.setHeader('Content-Range', `bytes */${stat.size}`);
            res.end();
            return;
          }
          start = Number.parseInt(m[1], 10);
          end = m[2] ? Number.parseInt(m[2], 10) : stat.size - 1;
          if (!Number.isInteger(start) || !Number.isInteger(end) || start > end || end >= stat.size) {
            res.statusCode = 416;
            res.setHeader('Content-Range', `bytes */${stat.size}`);
            res.end();
            return;
          }
          statusCode = 206;
          res.setHeader('Content-Range', `bytes ${start}-${end}/${stat.size}`);
        }

        res.statusCode = statusCode;
        res.setHeader('Content-Length', String(stat.size === 0 ? 0 : end - start + 1));

        if (stat.size === 0) {
          res.end();
          return;
        }

        const rs = fs.createReadStream(blobPath, { start, end });
        rs.on('error', () => {
          if (!res.headersSent) {
            sendError(res, 500, 'FILE_READ_ERROR', 'Failed to read file', reqMeta);
          } else {
            res.destroy();
          }
        });
        req.on('close', () => rs.destroy());
        rs.pipe(res);
        return;
      }

      // 17. DELETE /api/rooms/:roomId/items/:itemId
      const itemMatch = /^items\/([0-9a-f-]{36})$/i.exec(subPath);
      if (method === 'DELETE' && itemMatch) {
        reqMeta.route = '/api/rooms/:roomId/items/:itemId';
        const itemId = itemMatch[1];
        const idx = room.items.findIndex((entry) => entry.id === itemId);
        if (idx === -1) {
          sendError(res, 404, 'ITEM_NOT_FOUND', 'Item not found', reqMeta);
          return;
        }

        const [removed] = room.items.splice(idx, 1);
        releaseItemResourcesSync(room, removed);
        broadcastRoom(room, { type: 'item_deleted', itemId });
        sendJson(res, 200, { deleted: true, itemId }, reqMeta);
        return;
      }

      reqMeta.route = '/api/rooms/:roomId/unknown';
      sendError(res, 404, 'NOT_FOUND', 'Endpoint not found', reqMeta);
      return;
    }

    if (pathname.startsWith('/api/')) {
      reqMeta.route = '/api/unknown';
      sendError(res, 404, 'NOT_FOUND', 'API endpoint not found', reqMeta);
      return;
    }

    await serveStatic(req, res, pathname, reqMeta);
  } catch (err) {
    if (err instanceof HttpBodyError) {
      if (!res.headersSent) {
        sendError(res, err.status, err.code, err.message, reqMeta);
      } else {
        res.destroy();
      }
      return;
    }
    reqMeta.errorCode = 'INTERNAL_ERROR';
    if (!res.headersSent) {
      sendError(res, 500, 'INTERNAL_ERROR', 'Internal server error', reqMeta);
    } else {
      res.destroy();
    }
  }
});

// ---------------------------------------------------------------------------
// WebSocket Server (/ws)
// ---------------------------------------------------------------------------
const wss = new WebSocketServer({
  noServer: true,
  maxPayload: 16384,
  perMessageDeflate: false
});

function rejectUpgrade(socket, statusCode, reasonText) {
  try {
    socket.write(
      `HTTP/1.1 ${statusCode} ${reasonText}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`
    );
  } catch {
    // ignore
  }
  socket.destroy();
}

server.on('upgrade', (req, socket, head) => {
  let pathname = '/';
  try {
    pathname = new URL(req.url || '/', 'http://localhost').pathname;
  } catch {
    rejectUpgrade(socket, 400, 'Bad Request');
    return;
  }

  if (pathname !== '/ws') {
    rejectUpgrade(socket, 404, 'Not Found');
    return;
  }

  if (!checkOrigin(req)) {
    rejectUpgrade(socket, 403, 'Forbidden');
    return;
  }

  const auth = resolveAuth(req);
  if (!auth) {
    rejectUpgrade(socket, 401, 'Unauthorized');
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    wss.emit('connection', ws, req, auth);
  });
});

wss.on('connection', (ws, _req, auth) => {
  const { session, room } = auth;

  if (room.destroying || !rooms.has(room.roomId) || !sessions.has(session.token)) {
    ws.close(1000, 'session_invalid');
    return;
  }

  ws.isAlive = true;
  ws.on('pong', () => {
    ws.isAlive = true;
  });

  room.sockets.add(ws);
  session.sockets.add(ws);

  sendWsJson(ws, {
    type: 'hello',
    deviceId: session.deviceId,
    room: toRoomDTO(room),
    items: room.items.map(toItemDTO)
  });

  broadcastRoom(room, { type: 'peer_count', peerCount: room.sockets.size });

  ws.on('message', (data) => {
    let msg;
    try {
      msg = JSON.parse(data.toString('utf8'));
    } catch {
      return;
    }
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'ping') {
      sendWsJson(ws, { type: 'pong', now: Date.now() });
      return;
    }

    if (msg.type === 'pake_exchange_res' && typeof msg.reqId === 'string') {
      const pending = pendingPakeRequests.get(msg.reqId);
      if (pending && pending.hostToken === session.token && pending.slotId === msg.slotId) {
        pending.resolve({
          match: msg.match === true,
          iv: typeof msg.iv === 'string' ? msg.iv : '',
          wrappedSeed: typeof msg.wrappedSeed === 'string' ? msg.wrappedSeed : '',
          exhausted: msg.exhausted === true
        });
      }
    }
  });

  const detach = () => {
    session.sockets.delete(ws);
    if (room.sockets.delete(ws) && !room.destroying && rooms.has(room.roomId)) {
      broadcastRoom(room, { type: 'peer_count', peerCount: room.sockets.size });
    }
  };

  ws.on('close', detach);
  ws.on('error', detach);
});

const wsHeartbeatTimer = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    try {
      ws.ping();
    } catch {
      ws.terminate();
    }
  }
}, WS_HEARTBEAT_MS);
wsHeartbeatTimer.unref();

// ---------------------------------------------------------------------------
// 60s Background Sweeper
// ---------------------------------------------------------------------------
const sweeperTimer = setInterval(() => {
  const now = Date.now();

  for (const [roomId, room] of rooms) {
    if (now >= room.expiresAt) {
      destroyRoom(roomId, 'ttl_expired');
      continue;
    }
    for (const upload of Array.from(room.uploads.values())) {
      if (upload.state === 'active' && now - upload.lastActivityAt > STALE_UPLOAD_MS) {
        abortUpload(room, upload);
      }
    }
  }

  for (const [slotId, entry] of flashPakeSlots) {
    if (now >= entry.expiresAt) {
      deleteFlashSlot(slotId);
    }
  }

  for (const [ip, bucket] of joinRateBuckets) {
    if (now >= bucket.resetAt) joinRateBuckets.delete(ip);
  }

  for (const [ip, bucket] of flashFailBuckets) {
    if (now >= bucket.windowResetAt && now >= bucket.blockedUntil) {
      flashFailBuckets.delete(ip);
    }
  }
}, SWEEPER_INTERVAL_MS);
sweeperTimer.unref();

// ---------------------------------------------------------------------------
// Startup & Graceful Shutdown
// ---------------------------------------------------------------------------
server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;

server.listen(PORT, HOST, () => {
  logEvent({
    event: 'server_started',
    port: PORT,
    e2ee: true,
    startupOrphansRemoved,
    maxRooms: MAX_ROOMS,
    maxRoomsPerIp: MAX_ROOMS_PER_IP,
    maxFileBytes: MAX_PLAIN_FILE_BYTES,
    maxRoomFileBytes: MAX_ROOM_PLAIN_FILE_BYTES,
    maxPoolBytes: MAX_TOTAL_STORAGE_BYTES,
    maxRoomTextBytes: MAX_ROOM_TEXT_BYTES,
    maxTextPoolBytes: MAX_TOTAL_TEXT_BYTES
  });
});

function shutdown(signal) {
  logEvent({ event: 'server_shutdown', signal });
  clearInterval(wsHeartbeatTimer);
  clearInterval(sweeperTimer);
  for (const roomId of Array.from(rooms.keys())) {
    destroyRoom(roomId, 'manual');
  }
  wss.close(() => {
    server.close(() => {
      process.exit(0);
    });
  });
  setTimeout(() => process.exit(0), 2000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
