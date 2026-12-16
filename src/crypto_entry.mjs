import { argon2id } from 'hash-wasm';
import { ristretto255, ristretto255_hasher } from '@noble/curves/ed25519.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

const ARGON_SALT = enc.encode('nosleep-clip:e2ee:v2:argon2id-salt');
const HKDF_SALT = enc.encode('nosleep-clip:e2ee:v2:hkdf-salt');
const CPACE_DST = 'nosleep-clip-cpace-r255-v2';
const SCALAR_DST = 'nosleep-clip-scalar-v2';

function getCrypto() {
  if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
    return globalThis.crypto;
  }
  throw new Error('Web Crypto API unavailable');
}

export function bytesToBase64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength).toString('base64');
  }
  let bin = '';
  const step = 0x8000;
  for (let i = 0; i < u8.length; i += step) {
    bin += String.fromCharCode.apply(null, u8.subarray(i, i + step));
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  if (typeof Buffer !== 'undefined') {
    const buf = Buffer.from(b64, 'base64');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function seedToBase64Url(seedBytes) {
  return bytesToBase64(seedBytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToSeed(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(str)) {
    throw new Error('Invalid seed encoding');
  }
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '=';
  const out = base64ToBytes(b64);
  if (out.length !== 32) throw new Error('Invalid seed length');
  return out;
}

export function bytesToHex(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < u8.length; i++) {
    out += u8[i].toString(16).padStart(2, '0');
  }
  return out;
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function generateRandomSeed() {
  const seed = new Uint8Array(32);
  getCrypto().getRandomValues(seed);
  return seed;
}

export function generateFlashCode4() {
  const c = getCrypto();
  const arr = new Uint16Array(1);
  while (true) {
    c.getRandomValues(arr);
    if (arr[0] < 60000) {
      return String(arr[0] % 10000).padStart(4, '0');
    }
  }
}

export async function deriveSeedFromPassphrase(passphrase) {
  const trimmed = String(passphrase || '').trim();
  if (!trimmed) throw new Error('Empty passphrase');
  const out = await argon2id({
    password: trimmed,
    salt: ARGON_SALT,
    parallelism: 1,
    iterations: 3,
    memorySize: 65536, // 64 MiB memory-hard
    hashLength: 32,
    outputType: 'binary'
  });
  return out instanceof Uint8Array ? out : new Uint8Array(out);
}

export async function deriveKeysFromSeed(seedBytes) {
  if (!(seedBytes instanceof Uint8Array) || seedBytes.length !== 32) {
    throw new Error('Seed must be 32 bytes');
  }
  const subtle = getCrypto().subtle;
  const hkdfKey = await subtle.importKey('raw', seedBytes, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const authBits = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: enc.encode('nosleep-clip:e2ee:v2:room-auth') },
    hkdfKey,
    256
  );
  const roomKey = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: enc.encode('nosleep-clip:e2ee:v2:room-enc') },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  return {
    authToken: bytesToHex(new Uint8Array(authBits)),
    roomKey
  };
}

function randomRistrettoScalar() {
  const c = getCrypto();
  while (true) {
    const rnd = new Uint8Array(48);
    c.getRandomValues(rnd);
    const s = ristretto255_hasher.hashToScalar(rnd, { DST: SCALAR_DST });
    if (s > 0n) return s;
  }
}

function cpaceGenerator(sessionNonceHex, code4) {
  const msg = enc.encode('nosleep-clip:cpace:v2:' + sessionNonceHex + ':' + code4);
  return ristretto255_hasher.hashToCurve(msg, { DST: CPACE_DST });
}

async function cpaceDeriveTranscriptKeys(sharedBytes, sessionNonceHex, slotId, yaHex, ybHex) {
  const subtle = getCrypto().subtle;
  const baseKey = await subtle.importKey('raw', sharedBytes, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const salt = enc.encode('nosleep-clip:cpace-salt:' + sessionNonceHex);
  const transcript = slotId + ':' + yaHex.toLowerCase() + ':' + ybHex.toLowerCase();
  const kcBits = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('nosleep-clip:cpace-kc-client:' + transcript) },
    baseKey,
    256
  );
  const wrapKey = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('nosleep-clip:cpace-wrap:' + transcript) },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  return {
    clientKc: bytesToHex(new Uint8Array(kcBits)),
    wrapKey
  };
}

export function cpaceCreateOffer(optionalCode4) {
  const code = optionalCode4 || generateFlashCode4();
  const nonceBytes = new Uint8Array(32);
  getCrypto().getRandomValues(nonceBytes);
  const sessionNonce = bytesToHex(nonceBytes);
  const G = cpaceGenerator(sessionNonce, code);
  const scalarA = randomRistrettoScalar();
  const ya = G.multiply(scalarA).toHex();
  return {
    code,
    sessionNonce,
    ya,
    scalarA,
    checksRemaining: 3
  };
}

export async function cpaceBuildClientCandidate(slot, code4) {
  const Ya = ristretto255.Point.fromHex(slot.ya);
  if (Ya.equals(ristretto255.Point.ZERO)) {
    throw new Error('Invalid CPace point');
  }
  const G = cpaceGenerator(slot.sessionNonce, code4);
  const scalarB = randomRistrettoScalar();
  const Yb = G.multiply(scalarB);
  const ybHex = Yb.toHex();
  const shared = Ya.multiply(scalarB);
  if (shared.equals(ristretto255.Point.ZERO)) {
    throw new Error('Invalid CPace shared point');
  }
  const { clientKc, wrapKey } = await cpaceDeriveTranscriptKeys(
    shared.toBytes(),
    slot.sessionNonce,
    slot.slotId,
    slot.ya,
    ybHex
  );
  return {
    slotId: slot.slotId,
    wrapKey,
    request: {
      slotId: slot.slotId,
      yb: ybHex,
      clientKc
    }
  };
}

export async function cpaceHostRespond(offer, slotId, ybHex, clientKcHex, masterSeedBytes) {
  if (!offer || offer.checksRemaining <= 0) {
    return { match: false, exhausted: true };
  }
  offer.checksRemaining -= 1;
  let Yb;
  try {
    Yb = ristretto255.Point.fromHex(ybHex);
  } catch {
    return { match: false, exhausted: offer.checksRemaining <= 0 };
  }
  if (Yb.equals(ristretto255.Point.ZERO)) {
    return { match: false, exhausted: offer.checksRemaining <= 0 };
  }
  const shared = Yb.multiply(offer.scalarA);
  if (shared.equals(ristretto255.Point.ZERO)) {
    return { match: false, exhausted: offer.checksRemaining <= 0 };
  }
  const { clientKc: expectedKc, wrapKey } = await cpaceDeriveTranscriptKeys(
    shared.toBytes(),
    offer.sessionNonce,
    slotId,
    offer.ya,
    ybHex
  );
  if (!timingSafeEqualStr(String(clientKcHex || '').toLowerCase(), expectedKc)) {
    return { match: false, exhausted: offer.checksRemaining <= 0 };
  }
  offer.checksRemaining = 0;
  const iv = new Uint8Array(12);
  getCrypto().getRandomValues(iv);
  const aad = enc.encode('nosleep-clip:pake-seed:' + slotId);
  const ctBuf = await getCrypto().subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    wrapKey,
    masterSeedBytes
  );
  return {
    match: true,
    iv: bytesToBase64(iv),
    wrappedSeed: bytesToBase64(new Uint8Array(ctBuf))
  };
}

export async function cpaceClientUnwrap(wrapKey, slotId, ivB64, wrappedSeedB64) {
  const iv = base64ToBytes(ivB64);
  const ct = base64ToBytes(wrappedSeedB64);
  if (iv.length !== 12) throw new Error('Invalid IV');
  const aad = enc.encode('nosleep-clip:pake-seed:' + slotId);
  const ptBuf = await getCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    wrapKey,
    ct
  );
  const seed = new Uint8Array(ptBuf);
  if (seed.length !== 32) throw new Error('Invalid unwrapped seed length');
  return seed;
}

function sanitizeSenderTag(val) {
  if (typeof val !== 'string') return '';
  const clean = val.trim().toLowerCase();
  return /^[0-9a-f]{4}$/.test(clean) ? clean : '';
}

export function generateDeviceSecret() {
  const rnd = new Uint8Array(16);
  getCrypto().getRandomValues(rnd);
  return bytesToHex(rnd);
}

export async function deriveRoomDeviceTag(roomId, deviceSecretHex) {
  const input = enc.encode('nosleep-clip:dev-tag:v2:' + String(roomId || '') + ':' + String(deviceSecretHex || ''));
  const digest = await getCrypto().subtle.digest('SHA-256', input);
  return bytesToHex(new Uint8Array(digest).subarray(0, 2));
}

export async function encryptTextItem(roomKey, roomId, plainText, senderTag) {
  const iv = new Uint8Array(12);
  getCrypto().getRandomValues(iv);
  const aad = enc.encode('nosleep-clip:text:v2:' + roomId);
  const cleanTag = sanitizeSenderTag(senderTag);
  const record = cleanTag
    ? { v: 2, t: String(plainText), d: cleanTag }
    : { v: 2, t: String(plainText) };
  const payload = enc.encode(JSON.stringify(record));
  const ctBuf = await getCrypto().subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    roomKey,
    payload
  );
  return {
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ctBuf))
  };
}

export async function decryptTextRecord(roomKey, roomId, ivB64, ciphertextB64) {
  const iv = base64ToBytes(ivB64);
  const ct = base64ToBytes(ciphertextB64);
  const aad = enc.encode('nosleep-clip:text:v2:' + roomId);
  const ptBuf = await getCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    roomKey,
    ct
  );
  const parsed = JSON.parse(dec.decode(ptBuf));
  if (!parsed || typeof parsed.t !== 'string') throw new Error('Malformed encrypted text');
  return {
    text: parsed.t,
    senderTag: sanitizeSenderTag(parsed.d)
  };
}

export async function decryptTextItem(roomKey, roomId, ivB64, ciphertextB64) {
  const rec = await decryptTextRecord(roomKey, roomId, ivB64, ciphertextB64);
  return rec.text;
}

export async function prepareFileEncryption(roomKey, roomId, filename, mimeType, origSize, plainChunkSize, senderTag) {
  const c = getCrypto();
  const fileKeyRaw = new Uint8Array(32);
  const noncePrefix = new Uint8Array(8);
  c.getRandomValues(fileKeyRaw);
  c.getRandomValues(noncePrefix);

  const fileKey = await c.subtle.importKey(
    'raw',
    fileKeyRaw,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const totalChunks = Math.max(1, Math.ceil(origSize / plainChunkSize));
  const encChunkSize = plainChunkSize + 16;
  const encTotalBytes = origSize + totalChunks * 16;

  const cleanTag = sanitizeSenderTag(senderTag);
  const metaObj = {
    v: 2,
    name: String(filename || 'file'),
    mime: String(mimeType || 'application/octet-stream'),
    size: origSize,
    pcs: plainChunkSize,
    tc: totalChunks,
    fk: bytesToBase64(fileKeyRaw),
    np: bytesToBase64(noncePrefix)
  };
  if (cleanTag) {
    metaObj.d = cleanTag;
  }
  const metaIv = new Uint8Array(12);
  c.getRandomValues(metaIv);
  const metaAad = enc.encode('nosleep-clip:fmeta:v2:' + roomId);
  const metaCt = await c.subtle.encrypt(
    { name: 'AES-GCM', iv: metaIv, additionalData: metaAad },
    roomKey,
    enc.encode(JSON.stringify(metaObj))
  );

  return {
    fileKey,
    noncePrefix,
    plainChunkSize,
    totalChunks,
    encChunkSize,
    encTotalBytes,
    metaIv: bytesToBase64(metaIv),
    encMeta: bytesToBase64(new Uint8Array(metaCt))
  };
}

function buildChunkIvAndAad(noncePrefix, roomId, chunkIndex, totalChunks) {
  const iv = new Uint8Array(12);
  iv.set(noncePrefix, 0);
  const dv = new DataView(iv.buffer, iv.byteOffset, iv.byteLength);
  dv.setUint32(8, chunkIndex >>> 0, false);
  const isLast = chunkIndex === totalChunks - 1 ? 1 : 0;
  const aad = enc.encode('nosleep-clip:fchunk:v2:' + roomId + ':' + chunkIndex + ':' + totalChunks + ':' + isLast);
  return { iv, aad };
}

export async function encryptFileChunk(fileKey, noncePrefix, roomId, chunkIndex, totalChunks, plainBytes) {
  const { iv, aad } = buildChunkIvAndAad(noncePrefix, roomId, chunkIndex, totalChunks);
  const ctBuf = await getCrypto().subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    fileKey,
    plainBytes
  );
  return new Uint8Array(ctBuf);
}

export async function decryptFileMeta(roomKey, roomId, metaIvB64, encMetaB64) {
  const metaIv = base64ToBytes(metaIvB64);
  const metaCt = base64ToBytes(encMetaB64);
  const metaAad = enc.encode('nosleep-clip:fmeta:v2:' + roomId);
  const ptBuf = await getCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv: metaIv, additionalData: metaAad },
    roomKey,
    metaCt
  );
  const m = JSON.parse(dec.decode(ptBuf));
  if (!m || typeof m.name !== 'string' || typeof m.size !== 'number' || typeof m.pcs !== 'number' || typeof m.tc !== 'number') {
    throw new Error('Invalid encrypted file metadata');
  }
  const fileKeyRaw = base64ToBytes(m.fk);
  const noncePrefix = base64ToBytes(m.np);
  if (fileKeyRaw.length !== 32 || noncePrefix.length !== 8) {
    throw new Error('Invalid file key material');
  }
  const fileKey = await getCrypto().subtle.importKey(
    'raw',
    fileKeyRaw,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  return {
    filename: m.name,
    mimeType: m.mime || 'application/octet-stream',
    origSize: m.size,
    plainChunkSize: m.pcs,
    encChunkSize: m.pcs + 16,
    totalChunks: m.tc,
    fileKey,
    noncePrefix,
    senderTag: sanitizeSenderTag(m.d)
  };
}

export async function decryptFileChunk(fileKey, noncePrefix, roomId, chunkIndex, totalChunks, encBytes) {
  const { iv, aad } = buildChunkIvAndAad(noncePrefix, roomId, chunkIndex, totalChunks);
  const ptBuf = await getCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    fileKey,
    encBytes
  );
  return new Uint8Array(ptBuf);
}

const NoSleepCrypto = {
  bytesToBase64,
  base64ToBytes,
  seedToBase64Url,
  base64UrlToSeed,
  bytesToHex,
  generateRandomSeed,
  generateDeviceSecret,
  deriveRoomDeviceTag,
  generateFlashCode4,
  deriveSeedFromPassphrase,
  deriveKeysFromSeed,
  cpaceCreateOffer,
  cpaceBuildClientCandidate,
  cpaceHostRespond,
  cpaceClientUnwrap,
  encryptTextItem,
  decryptTextRecord,
  decryptTextItem,
  prepareFileEncryption,
  encryptFileChunk,
  decryptFileMeta,
  decryptFileChunk
};

if (typeof window !== 'undefined') {
  window.NoSleepCrypto = NoSleepCrypto;
}
export default NoSleepCrypto;
