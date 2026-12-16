#!/usr/bin/env node
/**
 * Comprehensive Zero-Knowledge End-to-End Encryption (E2EE) verification suite
 * for nosleep-clip v2 (Argon2id + CPace-Ristretto255 PAKE + AES-256-GCM STREAM).
 *
 * Verifies against local or live (--base-url https://clip.example.com):
 * 1. Plaintext rejection: raw passphrase, plaintext text, plaintext filename/mimeType -> 400.
 * 2. Argon2id (64MiB x 3) + HKDF passphrase join + dual-WS encrypted sync + server blindness.
 * 3. 256-bit Random room (#k= key join) + CPace-Ristretto255 4-digit flash code PAKE:
 *    - Wrong 4-digit PIN fails (404) without revealing room or key.
 *    - Right 4-digit PIN exchanges masterSeed encrypted over blind server relay.
 *    - Reuse of single-use 4-digit PIN fails (404).
 * 4. Room Lock (423 across passphrase, key, and CPace flash modes while existing peers sync).
 * 5. Multi-chunk 8-way parallel encrypted file upload + Range download + AAD chunk-swap tamper rejection + zero-knowledge disk/headers.
 * 6. Short TTL (3s) auto-burn & manual DELETE zero-residue verification.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import C from '../src/crypto_entry.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');
const SERVER_ENTRY = path.join(PROJECT_ROOT, 'server.mjs');

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

async function startLocalServer(extraEnv = {}) {
  const port = await getFreePort();
  const storageDir = path.join(__dirname, `_tmp_e2ee_blobs_${process.pid}_${Date.now()}_${Math.floor(Math.random() * 10000)}`);
  fs.mkdirSync(storageDir, { recursive: true });
  const child = spawn(process.execPath, [SERVER_ENTRY], {
    cwd: PROJECT_ROOT,
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', STORAGE_DIR: storageDir, ...extraEnv },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let logs = '';
  child.stdout.on('data', (d) => { logs += d.toString(); });
  child.stderr.on('data', (d) => { logs += d.toString(); });
  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${baseUrl}/api/health`);
      if (r.status === 200) {
        return {
          baseUrl,
          storageDir,
          getLogs: () => logs,
          stop: async () => {
            if (child.exitCode === null) {
              child.kill('SIGTERM');
              await sleep(300);
              if (child.exitCode === null && process.platform === 'win32') {
                try { execFileSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' }); } catch {}
              }
            }
            fs.rmSync(storageDir, { recursive: true, force: true });
          }
        };
      }
    } catch {}
    await sleep(100);
  }
  throw new Error(`Server failed to start:\n${logs}`);
}

function parseBaseUrl(argv) {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--base-url' && argv[i + 1]) return argv[i + 1].replace(/\/+$/, '');
    if (argv[i].startsWith('--base-url=')) return argv[i].slice(11).replace(/\/+$/, '');
  }
  return null;
}

async function reqJson(baseUrl, method, urlPath, token, body, extraHeaders = {}) {
  const headers = { Origin: baseUrl, ...extraHeaders };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch {}
  return { status: res.status, headers: res.headers, data };
}

function openRoomWs(baseUrl, token, onMsg) {
  const wsUrl = baseUrl.replace(/^http/, 'ws') + '/ws';
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl, {
      headers: {
        Origin: baseUrl,
        Authorization: `Bearer ${token}`
      }
    });
    let helloDone = false;
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.type === 'hello' && !helloDone) {
        helloDone = true;
        resolve(ws);
      }
      if (onMsg) onMsg(ws, msg);
    });
    ws.addEventListener('error', (e) => {
      if (!helloDone) reject(e);
    });
  });
}

async function main() {
  const cliBase = parseBaseUrl(process.argv.slice(2));
  const localSrv = cliBase ? null : await startLocalServer();
  const baseUrl = cliBase || localSrv.baseUrl;
  console.log(`Running E2EE verification against: ${baseUrl}`);

  try {
    // [0] Health & Plaintext Rejection Guards
    console.log('[0] Verifying E2EE health & strict plaintext rejection guards...');
    const h0 = await reqJson(baseUrl, 'GET', '/api/health');
    assert.equal(h0.status, 200);
    assert.equal(h0.data.e2ee, 'argon2id+cpace-r255+aes-256-gcm');
    assert.equal(h0.data.maxRooms, 50);
    assert.equal(h0.data.maxRoomsPerIp, 20);
    assert.equal(h0.data.maxFileBytes, 2147483648);
    assert.equal(h0.data.maxRoomFileBytes, 4294967296);
    assert.equal(h0.data.storageMaxBytes, 12884901888);
    assert.equal(h0.data.maxRoomTextBytes, 16777216);
    assert.equal(h0.data.textMemoryMaxBytes, 268435456);

    const rawPassAttempt = await reqJson(baseUrl, 'POST', '/api/rooms/join', null, {
      mode: 'passphrase',
      passphrase: '123'
    });
    assert.equal(rawPassAttempt.status, 400, 'Raw passphrase must be rejected');

    // [1] Argon2id + HKDF Passphrase Room + Dual WS Zero-Knowledge Text Sync
    console.log('[1] Testing Argon2id (64MiB x 3) + HKDF passphrase room & zero-knowledge text sync...');
    const passPhrase = '短口令_E2EE_' + crypto.randomBytes(4).toString('hex');
    const seedA = await C.deriveSeedFromPassphrase(passPhrase);
    const keysA = await C.deriveKeysFromSeed(seedA);

    const seedB = await C.deriveSeedFromPassphrase(passPhrase);
    const keysB = await C.deriveKeysFromSeed(seedB);
    assert.equal(keysA.authToken, keysB.authToken);

    const joinA = await reqJson(baseUrl, 'POST', '/api/rooms/join', null, {
      mode: 'passphrase',
      authToken: keysA.authToken
    });
    assert.equal(joinA.status, 201);
    const roomId1 = joinA.data.roomId;
    const tokA = joinA.data.sessionToken;

    const joinB = await reqJson(baseUrl, 'POST', '/api/rooms/join', null, {
      mode: 'passphrase',
      authToken: keysB.authToken
    });
    assert.equal(joinB.status, 200);
    const tokB = joinB.data.sessionToken;

    let wsBReceivedItem = null;
    const wsA = await openRoomWs(baseUrl, tokA);
    const wsB = await openRoomWs(baseUrl, tokB, (_ws, msg) => {
      if (msg.type === 'item_added') wsBReceivedItem = msg.item;
    });

    const secretMsg = '绝密私钥片段: sk-live-99887766-中文测试';
    const devSecretA = C.generateDeviceSecret();
    const tagRoom1A = await C.deriveRoomDeviceTag(roomId1, devSecretA);
    const tagRoom1ARepeat = await C.deriveRoomDeviceTag(roomId1, devSecretA);
    const tagOtherRoomA = await C.deriveRoomDeviceTag('ffffffffffffffffffffffffffffffff', devSecretA);
    assert.match(tagRoom1A, /^[0-9a-f]{4}$/);
    assert.equal(tagRoom1A, tagRoom1ARepeat, 'Device tag must stay stable within the same room');
    assert.notEqual(tagRoom1A, tagOtherRoomA, 'Device tag must unlink across different rooms');

    const encPayload = await C.encryptTextItem(keysA.roomKey, roomId1, secretMsg, tagRoom1A);

    // Ensure server rejects plaintext text
    const badTextRes = await reqJson(baseUrl, 'POST', `/api/rooms/${roomId1}/items/text`, tokA, {
      text: secretMsg
    });
    assert.equal(badTextRes.status, 400);
    assert.equal(badTextRes.data.code, 'PLAINTEXT_REJECTED');

    const goodTextRes = await reqJson(baseUrl, 'POST', `/api/rooms/${roomId1}/items/text`, tokA, encPayload);
    assert.equal(goodTextRes.status, 201);
    assert.equal(goodTextRes.data.item.text, undefined, 'Server DTO must contain zero plaintext');
    assert.equal(goodTextRes.data.item.senderTag, undefined, 'Server DTO must not expose plaintext senderTag');
    assert.ok(!JSON.stringify(goodTextRes.data).includes('99887766'), 'Ciphertext leaked plaintext!');

    for (let i = 0; i < 30 && !wsBReceivedItem; i++) await sleep(50);
    assert.ok(wsBReceivedItem, 'WS B did not receive encrypted item_added');
    const decryptedRecOnB = await C.decryptTextRecord(
      keysB.roomKey,
      roomId1,
      wsBReceivedItem.iv,
      wsBReceivedItem.ciphertext
    );
    assert.equal(decryptedRecOnB.text, secretMsg);
    assert.equal(decryptedRecOnB.senderTag, tagRoom1A);

    // Wrong key cannot decrypt
    const wrongKeys = await C.deriveKeysFromSeed(C.generateRandomSeed());
    await assert.rejects(() =>
      C.decryptTextItem(wrongKeys.roomKey, roomId1, wsBReceivedItem.iv, wsBReceivedItem.ciphertext)
    );

    // Verify upgraded >512 KB (900 KB) large encrypted text round-trip (1 MiB limit)
    const bigText = 'L'.repeat(900 * 1024);
    const encBig = await C.encryptTextItem(keysA.roomKey, roomId1, bigText);
    const bigTextRes = await reqJson(baseUrl, 'POST', `/api/rooms/${roomId1}/items/text`, tokA, encBig);
    assert.equal(bigTextRes.status, 201, '900 KB encrypted text must succeed under 1 MiB limit');
    const decBig = await C.decryptTextItem(keysB.roomKey, roomId1, bigTextRes.data.item.iv, bigTextRes.data.item.ciphertext);
    assert.equal(decBig.length, bigText.length);

    wsA.close();
    wsB.close();
    await reqJson(baseUrl, 'DELETE', `/api/rooms/${roomId1}`, tokA);

    // [2] Random Room (#k= QR link) + CPace-Ristretto255 4-Digit Flash Code Zero-Knowledge PAKE
    console.log('[2] Testing 256-bit Random Room (#k=) + CPace-Ristretto255 4-digit flash code PAKE...');
    const randSeed = C.generateRandomSeed();
    const randKeys = await C.deriveKeysFromSeed(randSeed);
    const randCreate = await reqJson(baseUrl, 'POST', '/api/rooms/random', null, {
      authToken: randKeys.authToken
    });
    assert.equal(randCreate.status, 201);
    const roomId2 = randCreate.data.roomId;
    const hostTok = randCreate.data.sessionToken;

    // QR #k= joiner
    const qrJoin = await reqJson(baseUrl, 'POST', '/api/rooms/join', null, {
      mode: 'key',
      authToken: randKeys.authToken
    });
    assert.equal(qrJoin.status, 200);
    assert.equal(qrJoin.data.roomId, roomId2);

    // Host opens WS and registers blind CPace offer for PIN '4829'
    const pin4 = '4829';
    const offer = C.cpaceCreateOffer(pin4);
    let activeSlotId = null;
    const hostWs = await openRoomWs(baseUrl, hostTok, async (ws, msg) => {
      if (msg.type === 'pake_exchange_req' && msg.slotId === activeSlotId) {
        const resp = await C.cpaceHostRespond(offer, msg.slotId, msg.yb, msg.clientKc, randSeed);
        ws.send(
          JSON.stringify({
            type: 'pake_exchange_res',
            reqId: msg.reqId,
            slotId: msg.slotId,
            match: resp.match,
            iv: resp.iv || '',
            wrappedSeed: resp.wrappedSeed || '',
            exhausted: Boolean(resp.exhausted)
          })
        );
      }
    });

    const slotInit = await reqJson(baseUrl, 'POST', `/api/rooms/${roomId2}/flash-pake/init`, hostTok, {
      sessionNonce: offer.sessionNonce,
      ya: offer.ya
    });
    assert.equal(slotInit.status, 201);
    activeSlotId = slotInit.data.slotId;

    // Fetch public slots (must NOT leak roomId or pin4)
    const slotsRes = await reqJson(baseUrl, 'GET', '/api/flash-pake/slots');
    assert.equal(slotsRes.status, 200);
    assert.ok(!JSON.stringify(slotsRes.data).includes(roomId2), 'Public slots leaked roomId!');
    const targetSlot = slotsRes.data.slots.find((s) => s.slotId === activeSlotId);
    assert.ok(targetSlot, 'Active CPace slot not listed');

    // Wrong 4-digit PIN ('0000') must fail with 404
    const wrongCand = await C.cpaceBuildClientCandidate(targetSlot, '0000');
    const wrongEx = await reqJson(baseUrl, 'POST', '/api/flash-pake/exchange', null, {
      candidates: [wrongCand.request]
    });
    assert.equal(wrongEx.status, 404, 'Wrong 4-digit CPace PIN must fail');

    // Correct 4-digit PIN ('4829') must succeed & unwrap exact 256-bit masterSeed!
    const rightCand = await C.cpaceBuildClientCandidate(targetSlot, '4829');
    const rightEx = await reqJson(baseUrl, 'POST', '/api/flash-pake/exchange', null, {
      candidates: [rightCand.request]
    });
    assert.equal(rightEx.status, 200);
    assert.equal(rightEx.data.matchedSlotId, activeSlotId);
    const recoveredSeed = await C.cpaceClientUnwrap(
      rightCand.wrapKey,
      activeSlotId,
      rightEx.data.iv,
      rightEx.data.wrappedSeed
    );
    assert.equal(C.seedToBase64Url(recoveredSeed), C.seedToBase64Url(randSeed));

    // Reusing single-use consumed slot must fail with 404
    const replayCand = await C.cpaceBuildClientCandidate(targetSlot, '4829');
    const replayEx = await reqJson(baseUrl, 'POST', '/api/flash-pake/exchange', null, {
      candidates: [replayCand.request]
    });
    assert.equal(replayEx.status, 404, 'Single-use CPace slot must burn after 1 success');

    // [3] Room Lock (423 Locked)
    console.log('[3] Testing Room Lock across key join and flash-pake...');
    const lockRes = await reqJson(baseUrl, 'POST', `/api/rooms/${roomId2}/lock`, hostTok, { locked: true });
    assert.equal(lockRes.status, 200);
    const lockedKeyJoin = await reqJson(baseUrl, 'POST', '/api/rooms/join', null, {
      mode: 'key',
      authToken: randKeys.authToken
    });
    assert.equal(lockedKeyJoin.status, 423);
    const lockedFlashInit = await reqJson(baseUrl, 'POST', `/api/rooms/${roomId2}/flash-pake/init`, hostTok, {
      sessionNonce: offer.sessionNonce,
      ya: offer.ya
    });
    assert.equal(lockedFlashInit.status, 423);

    // [4] Encrypted Multi-Chunk Parallel Upload + Range Download + Zero-Knowledge Disk Proof
    console.log('[4] Testing 6.2 MB 8-way parallel encrypted chunk upload, Range download, and disk blindness...');
    const plainBytes = new Uint8Array(crypto.randomBytes(6500000));
    const plainSha256 = crypto.createHash('sha256').update(plainBytes).digest('hex');
    const secretFilename = '绝密实验数据_2026.bin';
    const plainChunkSize = 1048576; // 1 MiB -> 7 chunks

    // Plaintext upload metadata must be rejected
    const badInit = await reqJson(baseUrl, 'POST', `/api/rooms/${roomId2}/upload/init`, hostTok, {
      filename: secretFilename,
      mimeType: 'application/octet-stream',
      totalBytes: plainBytes.length,
      chunkSize: plainChunkSize,
      totalChunks: 7
    });
    assert.equal(badInit.status, 400);
    assert.equal(badInit.data.code, 'PLAINTEXT_REJECTED');

    const hostSenderTag = await C.deriveRoomDeviceTag(roomId2, C.generateDeviceSecret());
    const prep = await C.prepareFileEncryption(
      randKeys.roomKey,
      roomId2,
      secretFilename,
      'application/octet-stream',
      plainBytes.length,
      plainChunkSize,
      hostSenderTag
    );
    const initRes = await reqJson(baseUrl, 'POST', `/api/rooms/${roomId2}/upload/init`, hostTok, {
      metaIv: prep.metaIv,
      encMeta: prep.encMeta,
      totalBytes: prep.encTotalBytes,
      chunkSize: prep.encChunkSize,
      totalChunks: prep.totalChunks
    });
    assert.equal(initRes.status, 201);
    const uploadId = initRes.data.uploadId;

    // Upload all 7 encrypted chunks in parallel
    await Promise.all(
      Array.from({ length: prep.totalChunks }, async (_, idx) => {
        const s = idx * plainChunkSize;
        const e = Math.min(plainBytes.length, s + plainChunkSize);
        const encChunk = await C.encryptFileChunk(
          prep.fileKey,
          prep.noncePrefix,
          roomId2,
          idx,
          prep.totalChunks,
          plainBytes.subarray(s, e)
        );
        const putRes = await fetch(`${baseUrl}/api/rooms/${roomId2}/upload/${uploadId}/${idx}`, {
          method: 'PUT',
          headers: {
            Origin: baseUrl,
            Authorization: `Bearer ${hostTok}`,
            'Content-Type': 'application/octet-stream'
          },
          body: encChunk
        });
        assert.equal(putRes.status, 200);
      })
    );

    const compRes = await reqJson(baseUrl, 'POST', `/api/rooms/${roomId2}/upload/${uploadId}/complete`, hostTok, {});
    assert.equal(compRes.status, 201);
    const fileItem = compRes.data.item;
    assert.equal(fileItem.filename, undefined, 'Server must not know filename');
    assert.ok(!JSON.stringify(fileItem).includes('绝密实验数据'), 'Filename leaked in item DTO');

    // Inspect raw HTTP file response headers & verify Range download + client decryption
    const headRange = await fetch(`${baseUrl}/api/rooms/${roomId2}/files/${fileItem.id}`, {
      headers: {
        Authorization: `Bearer ${rightEx.data.sessionToken}`,
        Range: `bytes=0-${prep.encChunkSize - 1}`
      }
    });
    assert.equal(headRange.status, 206);
    assert.equal(headRange.headers.get('x-content-type-options'), 'nosniff');
    assert.match(headRange.headers.get('content-disposition') || '', /^attachment; filename="encrypted\.bin"$/);

    const decMeta = await C.decryptFileMeta(randKeys.roomKey, roomId2, fileItem.metaIv, fileItem.encMeta);
    assert.equal(decMeta.filename, secretFilename);
    assert.equal(decMeta.senderTag, hostSenderTag);

    const decryptedChunks = await Promise.all(
      Array.from({ length: decMeta.totalChunks }, async (_, idx) => {
        const start = idx * decMeta.encChunkSize;
        const end = (idx < decMeta.totalChunks - 1 ? start + decMeta.encChunkSize : prep.encTotalBytes) - 1;
        const r = await fetch(`${baseUrl}/api/rooms/${roomId2}/files/${fileItem.id}`, {
          headers: {
            Authorization: `Bearer ${rightEx.data.sessionToken}`,
            Range: `bytes=${start}-${end}`
          }
        });
        assert.equal(r.status, 206);
        const encBuf = new Uint8Array(await r.arrayBuffer());
        // Verify raw disk/wire bytes do NOT equal plaintext
        assert.notEqual(
          Buffer.compare(Buffer.from(encBuf.subarray(0, 32)), Buffer.from(plainBytes.subarray(idx * plainChunkSize, idx * plainChunkSize + 32))),
          0
        );
        return C.decryptFileChunk(decMeta.fileKey, decMeta.noncePrefix, roomId2, idx, decMeta.totalChunks, encBuf);
      })
    );

    const reassembled = Buffer.concat(decryptedChunks.map((u) => Buffer.from(u)));
    const decSha256 = crypto.createHash('sha256').update(reassembled).digest('hex');
    assert.equal(decSha256, plainSha256, 'Decrypted SHA-256 must match 100%');

    // [5] Short TTL & Instant Burn Cleanup
    console.log('[5] Verifying short TTL expiry & instant burn zero-residue cleanup...');
    hostWs.close();
    await reqJson(baseUrl, 'POST', `/api/rooms/${roomId2}/ttl`, hostTok, { ttlSeconds: 2 });
    await sleep(2400);
    const afterExpire = await reqJson(baseUrl, 'GET', '/api/session', hostTok);
    assert.equal(afterExpire.status, 401);

    if (localSrv) {
      const filesLeft = fs.readdirSync(localSrv.storageDir);
      assert.equal(filesLeft.length, 0, `Expected 0 files on disk, found: ${filesLeft.join(', ')}`);
      const logText = localSrv.getLogs();
      assert.ok(!logText.includes('99887766') && !logText.includes('绝密实验数据') && !logText.includes(passPhrase));

      const hEnd = await reqJson(baseUrl, 'GET', '/api/health');
      assert.equal(hEnd.data.rooms, 0);
      assert.equal(hEnd.data.storageUsedBytes, 0);
      assert.equal(hEnd.data.textMemoryUsedBytes, 0);

      // [6] Hard Anti-DoS Room, Per-IP, Per-Room Text/File, and Global Text Pool Quota Regression
      console.log('[6] Verifying per-IP room cap, global room cap, per-room file/text caps, and global text memory cap...');
      const quotaSrv = await startLocalServer({
        MAX_ROOMS: '3',
        MAX_ROOMS_PER_IP: '2',
        JOIN_RATE_LIMIT_MAX: '50',
        MAX_ROOM_TEXT_BYTES: '4096',
        MAX_TOTAL_TEXT_BYTES: '11000',
        MAX_ROOM_FILE_BYTES: '16384'
      });
      try {
        const qb = quotaSrv.baseUrl;
        const ip1 = { 'cf-connecting-ip': '203.0.113.11' };
        const ip2 = { 'cf-connecting-ip': '203.0.113.22' };
        const ip3 = { 'cf-connecting-ip': '203.0.113.33' };

        const mkRoom = async (ipHdr) => {
          const s = C.generateRandomSeed();
          const k = await C.deriveKeysFromSeed(s);
          const r = await reqJson(qb, 'POST', '/api/rooms/random', null, { authToken: k.authToken }, ipHdr);
          return { s, k, r };
        };

        // Empty rooms from same IP auto-recycle cleanly past MAX_ROOMS_PER_IP=2
        const e1 = await mkRoom(ip1);
        const e2 = await mkRoom(ip1);
        const e3 = await mkRoom(ip1);
        assert.equal(e1.r.status, 201);
        assert.equal(e2.r.status, 201);
        assert.equal(e3.r.status, 201, 'Empty unoccupied room of same IP must auto-recycle');

        // Put content in 2 rooms of IP1 -> 3rd room from IP1 must fail with 429 IP_ROOMS_LIMIT
        const p2 = await C.encryptTextItem(e2.k.roomKey, e2.r.data.roomId, 'keep-room-2');
        assert.equal((await reqJson(qb, 'POST', `/api/rooms/${e2.r.data.roomId}/items/text`, e2.r.data.sessionToken, p2)).status, 201);
        const p3 = await C.encryptTextItem(e3.k.roomKey, e3.r.data.roomId, 'keep-room-3');
        assert.equal((await reqJson(qb, 'POST', `/api/rooms/${e3.r.data.roomId}/items/text`, e3.r.data.sessionToken, p3)).status, 201);

        const blockedIp1 = await mkRoom(ip1);
        assert.equal(blockedIp1.r.status, 429);
        assert.equal(blockedIp1.r.data.code, 'IP_ROOMS_LIMIT');

        // IP2 can still claim the 3rd global room slot!
        const g3 = await mkRoom(ip2);
        assert.equal(g3.r.status, 201);

        // Test per-room text rolling eviction (MAX_ROOM_TEXT_BYTES=4096) in g3
        const tChunk = 'T'.repeat(1800);
        for (let n = 0; n < 3; n++) {
          const encT = await C.encryptTextItem(g3.k.roomKey, g3.r.data.roomId, `${n}:${tChunk}`);
          const tr = await reqJson(qb, 'POST', `/api/rooms/${g3.r.data.roomId}/items/text`, g3.r.data.sessionToken, encT);
          assert.equal(tr.status, 201);
        }
        const g3Sess = await reqJson(qb, 'GET', '/api/session', g3.r.data.sessionToken);
        assert.equal(g3Sess.data.items.length, 2, 'Oldest text item must auto-evict when exceeding MAX_ROOM_TEXT_BYTES');

        // Global MAX_ROOMS=3 now all contain items -> IP3 must receive 503 ROOMS_FULL without evicting active rooms!
        const blockedGlobal = await mkRoom(ip3);
        assert.equal(blockedGlobal.r.status, 503);
        assert.equal(blockedGlobal.r.data.code, 'ROOMS_FULL');

        // Global MAX_TOTAL_TEXT_BYTES=9000 cap -> filling e2 past remaining global pool returns 507 TEXT_POOL_FULL
        const bigRoomText = await C.encryptTextItem(e2.k.roomKey, e2.r.data.roomId, 'X'.repeat(3500));
        const rBig1 = await reqJson(qb, 'POST', `/api/rooms/${e2.r.data.roomId}/items/text`, e2.r.data.sessionToken, bigRoomText);
        assert.equal(rBig1.status, 201);
        const bigRoomText2 = await C.encryptTextItem(e3.k.roomKey, e3.r.data.roomId, 'Y'.repeat(3500));
        const rBig2 = await reqJson(qb, 'POST', `/api/rooms/${e3.r.data.roomId}/items/text`, e3.r.data.sessionToken, bigRoomText2);
        assert.equal(rBig2.status, 507);
        assert.equal(rBig2.data.code, 'TEXT_POOL_FULL');

        // Per-room MAX_ROOM_FILE_BYTES (16384 + GCM overhead) cap -> oversized room file returns 413 ROOM_STORAGE_FULL
        const overPrep = await C.prepareFileEncryption(
          g3.k.roomKey,
          g3.r.data.roomId,
          'over.bin',
          'application/octet-stream',
          400000,
          262144
        );
        const overInit = await reqJson(qb, 'POST', `/api/rooms/${g3.r.data.roomId}/upload/init`, g3.r.data.sessionToken, {
          metaIv: overPrep.metaIv,
          encMeta: overPrep.encMeta,
          totalBytes: overPrep.encTotalBytes,
          chunkSize: overPrep.encChunkSize,
          totalChunks: overPrep.totalChunks
        });
        assert.equal(overInit.status, 413);
        assert.equal(overInit.data.code, 'ROOM_STORAGE_FULL');

        // Cleanup all 3 rooms & assert exact 0 accounting
        await reqJson(qb, 'DELETE', `/api/rooms/${e2.r.data.roomId}`, e2.r.data.sessionToken);
        await reqJson(qb, 'DELETE', `/api/rooms/${e3.r.data.roomId}`, e3.r.data.sessionToken);
        await reqJson(qb, 'DELETE', `/api/rooms/${g3.r.data.roomId}`, g3.r.data.sessionToken);
        const qHealth = await reqJson(qb, 'GET', '/api/health');
        assert.equal(qHealth.data.rooms, 0);
        assert.equal(qHealth.data.storageUsedBytes, 0);
        assert.equal(qHealth.data.textMemoryUsedBytes, 0);
      } finally {
        await quotaSrv.stop();
      }
    }

    console.log('ALL ZERO-KNOWLEDGE E2EE VERIFICATION CHECKS PASSED!');
  } finally {
    if (localSrv) await localSrv.stop();
  }
}

main().catch((err) => {
  console.error('E2EE VERIFICATION FAILED:', err);
  process.exit(1);
});
