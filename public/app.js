(function () {
  'use strict';

  var UPLOAD_CONCURRENCY = 8;
  var DOWNLOAD_CONCURRENCY = 6;
  var CHUNK_RETRY_DELAYS = [500, 1500, 3000, 5000];
  var LARGE_FILE_THRESHOLD_BYTES = 256 * 1024 * 1024;
  var MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024;
  var MAX_TEXT_BYTES = 1024 * 1024;
  var MAX_PREVIEW_BYTES = 30 * 1024 * 1024;
  var MAX_ITEMS_PER_ROOM = 200;
  var SESSION_SEED_PREFIX = 'nosleep_e2ee_seed_';
  var DEVICE_SECRET_KEY = 'nosleep_e2ee_dev_secret_v2';

  var SAFE_RASTER_MIMES = new Set([
    'image/png',
    'image/jpeg',
    'image/webp',
    'image/gif',
    'image/bmp'
  ]);

  var els = {
    notice: document.getElementById('notice'),
    entryView: document.getElementById('entry-view'),
    roomView: document.getElementById('room-view'),
    passphraseForm: document.getElementById('passphrase-form'),
    passphraseInput: document.getElementById('passphrase-input'),
    randomBtn: document.getElementById('random-btn'),
    flashForm: document.getElementById('flash-form'),
    flashInput: document.getElementById('flash-input'),
    roomLabel: document.getElementById('room-label'),
    roomPeers: document.getElementById('room-peers'),
    roomTimer: document.getElementById('room-timer'),
    ttlBtns: Array.prototype.slice.call(document.querySelectorAll('.btn-ttl')),
    extendTtlBtn: document.getElementById('extend-ttl-btn'),
    shareBtn: document.getElementById('share-btn'),
    lockBtn: document.getElementById('lock-btn'),
    destroyBtn: document.getElementById('destroy-btn'),
    leaveBtn: document.getElementById('leave-btn'),
    composer: document.getElementById('composer'),
    textInput: document.getElementById('text-input'),
    sendBtn: document.getElementById('send-btn'),
    pasteBtn: document.getElementById('paste-btn'),
    fileBtn: document.getElementById('file-btn'),
    fileInput: document.getElementById('file-input'),
    uploadStatus: document.getElementById('upload-status'),
    uploadText: document.getElementById('upload-text'),
    uploadBar: document.getElementById('upload-bar'),
    itemsList: document.getElementById('items-list'),
    shareModal: document.getElementById('share-modal'),
    closeModalBtn: document.getElementById('close-modal-btn'),
    shareLocked: document.getElementById('share-locked'),
    shareUnlocked: document.getElementById('share-unlocked'),
    modalFlashCode: document.getElementById('modal-flash-code'),
    modalFlashTimer: document.getElementById('modal-flash-timer'),
    refreshFlashBtn: document.getElementById('refresh-flash-btn'),
    qrCanvas: document.getElementById('qr-canvas'),
    copyLinkBtn: document.getElementById('copy-link-btn')
  };

  var state = {
    room: null,
    deviceId: null,
    deviceSecret: '',
    mySenderTag: '',
    masterSeed: null,
    roomKey: null,
    pakeOffers: new Map(),
    items: [],
    itemElements: new Map(),
    decryptingIds: new Set(),
    blobUrls: new Map(),
    blobObjects: new Map(),
    clockOffsetMs: 0,
    ws: null,
    wsOpenWaiters: [],
    wsReconnectTimer: null,
    wsReconnectDelay: 1000,
    wsPingTimer: null,
    countdownTimer: null,
    flashTimer: null,
    flashExpiresAt: 0,
    flashCode: '',
    shareUrl: '',
    intentionalDisconnect: false,
    noticeTimer: null,
    uploadQueue: [],
    uploading: false,
    uploadAbort: null,
    activeSwDownloads: new Map(),
    swDownloadFrames: new Map(),
    swKeepaliveTimer: null,
    sendingText: false,
    busyEntry: false
  };

  function C() {
    if (!window.NoSleepCrypto) {
      throw new Error('Crypto module missing');
    }
    return window.NoSleepCrypto;
  }

  function getOrCreateDeviceSecret() {
    if (state.deviceSecret && /^[0-9a-f]{32}$/.test(state.deviceSecret)) {
      return state.deviceSecret;
    }
    try {
      var savedLocal = localStorage.getItem(DEVICE_SECRET_KEY);
      if (savedLocal && /^[0-9a-f]{32}$/.test(savedLocal)) {
        state.deviceSecret = savedLocal;
        return savedLocal;
      }
    } catch (_) {}
    try {
      var savedSess = sessionStorage.getItem(DEVICE_SECRET_KEY);
      if (savedSess && /^[0-9a-f]{32}$/.test(savedSess)) {
        state.deviceSecret = savedSess;
        return savedSess;
      }
    } catch (_) {}

    var generated = C().generateDeviceSecret();
    state.deviceSecret = generated;
    try {
      localStorage.setItem(DEVICE_SECRET_KEY, generated);
    } catch (_) {
      try {
        sessionStorage.setItem(DEVICE_SECRET_KEY, generated);
      } catch (_) {}
    }
    return generated;
  }

  function saveTabSeed(roomId, seedBytes) {
    try {
      sessionStorage.setItem(SESSION_SEED_PREFIX + roomId, C().seedToBase64Url(seedBytes));
    } catch (_) {}
  }

  function loadTabSeed(roomId) {
    try {
      var raw = sessionStorage.getItem(SESSION_SEED_PREFIX + roomId);
      if (!raw) return null;
      return C().base64UrlToSeed(raw);
    } catch (_) {
      return null;
    }
  }

  function clearTabSeed(roomId) {
    try {
      if (roomId) {
        sessionStorage.removeItem(SESSION_SEED_PREFIX + roomId);
      }
    } catch (_) {}
  }

  function wipeSecrets() {
    if (state.masterSeed instanceof Uint8Array) {
      state.masterSeed.fill(0);
    }
    state.masterSeed = null;
    state.roomKey = null;
    state.pakeOffers.clear();
  }

  function clearNotice() {
    clearTimeout(state.noticeTimer);
    state.noticeTimer = null;
    els.notice.hidden = true;
    els.notice.textContent = '';
    els.notice.className = 'notice';
  }

  function showNotice(text, isError) {
    if (!text) return;
    clearTimeout(state.noticeTimer);
    els.notice.textContent = text;
    els.notice.className = isError ? 'notice is-error' : 'notice';
    els.notice.hidden = false;
    state.noticeTimer = setTimeout(clearNotice, 3500);
  }

  function errorLabel(err) {
    if (!err) return '失败';
    if (err.status === 423 || err.code === 'ROOM_LOCKED') return '已锁';
    if (err.code === 'ROOMS_FULL' || err.code === 'IP_ROOMS_LIMIT') return '房间已满';
    if (err.code === 'ROOM_STORAGE_FULL' || err.code === 'TEXT_POOL_FULL' || err.status === 507) return '空间已满';
    if (err.status === 404) return '无效';
    if (err.status === 429) return '请稍后';
    if (err.status === 413) return '超出限制';
    if (err.status === 401) return '已过期';
    if (err.code === 'CHECKSUM_MISMATCH' || err.code === 'DECRYPT_FAILED') return '校验失败';
    if (err.status === 400) return '输入无效';
    return '失败';
  }

  async function api(url, options) {
    var opts = Object.assign({ credentials: 'same-origin' }, options || {});
    var res = await fetch(url, opts);
    if (res.status === 204) return null;
    var ct = res.headers.get('content-type') || '';
    var data = ct.indexOf('application/json') !== -1 ? await res.json() : null;
    if (!res.ok) {
      var err = new Error((data && data.error) || ('HTTP ' + res.status));
      err.status = res.status;
      err.code = data && data.code;
      throw err;
    }
    return data;
  }

  function formatBytes(bytes) {
    var n = Number(bytes) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
    return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }

  function formatTime(ts) {
    var d = new Date(ts);
    var hh = String(d.getHours()).padStart(2, '0');
    var mm = String(d.getMinutes()).padStart(2, '0');
    var ss = String(d.getSeconds()).padStart(2, '0');
    return hh + ':' + mm + ':' + ss;
  }

  function formatCountdown(totalSec) {
    var s = Math.max(0, Math.floor(totalSec));
    var h = Math.floor(s / 3600);
    var m = Math.floor((s % 3600) / 60);
    var sec = s % 60;
    if (h > 0) {
      return String(h).padStart(2, '0') + ':' + String(m).padStart(2, '0') + ':' + String(sec).padStart(2, '0');
    }
    return String(m).padStart(2, '0') + ':' + String(sec).padStart(2, '0');
  }

  function safeHttpUrl(raw) {
    var t = String(raw || '').trim();
    if (!t || /\s/.test(t)) return null;
    try {
      var u = new URL(t);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        return u.href;
      }
    } catch (_) {
      return null;
    }
    return null;
  }

  function revokeItemResources(itemId) {
    var url = state.blobUrls.get(itemId);
    if (url) {
      URL.revokeObjectURL(url);
      state.blobUrls.delete(itemId);
    }
    state.blobObjects.delete(itemId);
  }

  function clearAllItemResources() {
    state.blobUrls.forEach(function (url) {
      URL.revokeObjectURL(url);
    });
    state.blobUrls.clear();
    state.blobObjects.clear();
    state.itemElements.clear();
    state.decryptingIds.clear();
    els.itemsList.textContent = '';
  }

  function syncRoomMeta(room) {
    state.room = room;
    if (typeof room.now === 'number') {
      state.clockOffsetMs = room.now - Date.now();
    }
    els.roomLabel.textContent = room.label || ('#' + String(room.roomId || '').slice(0, 6));
    els.roomPeers.textContent = String(room.peerCount || 1) + ' 台';
    updateCountdown();

    els.ttlBtns.forEach(function (btn) {
      var val = Number(btn.getAttribute('data-ttl'));
      btn.classList.toggle('is-active', val === room.ttlSeconds);
    });

    var locked = Boolean(room.locked);
    els.lockBtn.textContent = locked ? '已锁' : '锁房';
    els.lockBtn.setAttribute('aria-pressed', locked ? 'true' : 'false');
    els.lockBtn.classList.toggle('is-locked', locked);

    if (!els.shareModal.hidden && locked) {
      renderLockedShareModal();
    }
  }

  function updateCountdown() {
    if (!state.room) return;
    var serverNow = Date.now() + state.clockOffsetMs;
    var remainingSec = Math.max(0, Math.ceil((state.room.expiresAt - serverNow) / 1000));
    els.roomTimer.textContent = formatCountdown(remainingSec);
  }

  function startCountdownLoop() {
    clearInterval(state.countdownTimer);
    state.countdownTimer = setInterval(updateCountdown, 500);
  }

  function flashButtonText(btn, tempText) {
    var orig = btn.textContent;
    btn.textContent = tempText;
    setTimeout(function () {
      if (btn.textContent === tempText) {
        btn.textContent = orig;
      }
    }, 1400);
  }

  async function copyText(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
      if (btn) flashButtonText(btn, '已复制');
    } catch (_) {
      showNotice('复制失败', true);
    }
  }

  function blobToPng(blob, objectUrl) {
    if (blob.type === 'image/png') {
      return Promise.resolve(blob);
    }
    return new Promise(function (resolve, reject) {
      var img = new Image();
      img.onload = function () {
        var canvas = document.createElement('canvas');
        canvas.width = img.naturalWidth || img.width;
        canvas.height = img.naturalHeight || img.height;
        var ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0);
        canvas.toBlob(function (out) {
          if (out) resolve(out);
          else reject(new Error('toBlob failed'));
        }, 'image/png');
      };
      img.onerror = reject;
      img.src = objectUrl;
    });
  }

  async function fetchAndDecryptSingleChunk(fileUrl, roomId, fmeta, idx, totalChunks, encChunkSize, totalEncBytes) {
    var start = idx * encChunkSize;
    var end = (idx < totalChunks - 1 ? start + encChunkSize : totalEncBytes) - 1;
    var attempt = 0;
    while (true) {
      try {
        var rRes = await fetch(fileUrl, {
          credentials: 'same-origin',
          headers: { Range: 'bytes=' + start + '-' + end }
        });
        if (!rRes.ok) {
          var err = new Error('HTTP ' + rRes.status);
          err.status = rRes.status;
          err.retryable = rRes.status >= 500 || rRes.status === 408 || rRes.status === 429;
          throw err;
        }
        var encBuf = await rRes.arrayBuffer();
        return await C().decryptFileChunk(
          fmeta.fileKey,
          fmeta.noncePrefix,
          roomId,
          idx,
          totalChunks,
          new Uint8Array(encBuf)
        );
      } catch (err) {
        if (err && (err.retryable || err.name === 'TypeError') && attempt < CHUNK_RETRY_DELAYS.length) {
          var waitMs = CHUNK_RETRY_DELAYS[attempt];
          attempt += 1;
          await new Promise(function (r) {
            setTimeout(r, waitMs);
          });
          continue;
        }
        throw err;
      }
    }
  }

  async function fetchAndDecryptBlob(decItem, onProgressPct) {
    var existing = state.blobObjects.get(decItem.id);
    if (existing) return existing;

    var roomId = state.room && state.room.roomId;
    if (!roomId) throw new Error('Not in room');

    var fmeta = decItem.fmeta;
    var fileUrl = '/api/rooms/' + encodeURIComponent(roomId) + '/files/' + encodeURIComponent(decItem.id);
    var totalChunks = fmeta.totalChunks;
    var encChunkSize = fmeta.encChunkSize;
    var totalEncBytes = fmeta.origSize + totalChunks * 16;

    // Single request fast-path for files <= 4 chunks
    if (totalChunks <= 4) {
      var res = await fetch(fileUrl, { credentials: 'same-origin' });
      if (!res.ok) {
        var e1 = new Error('HTTP ' + res.status);
        e1.status = res.status;
        throw e1;
      }
      var fullBuf = new Uint8Array(await res.arrayBuffer());
      if (fullBuf.byteLength !== totalEncBytes) {
        var eSize = new Error('Ciphertext size mismatch');
        eSize.code = 'DECRYPT_FAILED';
        throw eSize;
      }
      var parts = new Array(totalChunks);
      for (var i = 0; i < totalChunks; i += 1) {
        var s = i * encChunkSize;
        var e = i < totalChunks - 1 ? s + encChunkSize : totalEncBytes;
        var decSlice = await C().decryptFileChunk(
          fmeta.fileKey,
          fmeta.noncePrefix,
          roomId,
          i,
          totalChunks,
          fullBuf.subarray(s, e)
        );
        parts[i] = new Blob([decSlice]);
        if (onProgressPct) onProgressPct(Math.round(((i + 1) / totalChunks) * 100));
      }
      fullBuf = null;
      return new Blob(parts, { type: decItem.mimeType || 'application/octet-stream' });
    }

    // Parallel HTTP Range fetch + chunk-level Blob release so 2 GB files do not accumulate in JS ArrayBuffer heap
    var plainParts = new Array(totalChunks);
    var nextIdx = 0;
    var doneChunks = 0;
    var maxPool = fmeta.origSize >= LARGE_FILE_THRESHOLD_BYTES ? 4 : DOWNLOAD_CONCURRENCY;
    var workerCount = Math.min(maxPool, totalChunks);
    var workers = [];

    for (var w = 0; w < workerCount; w += 1) {
      workers.push(
        (async function () {
          while (true) {
            var idx = nextIdx;
            if (idx >= totalChunks) break;
            nextIdx += 1;

            var decChunk = await fetchAndDecryptSingleChunk(
              fileUrl,
              roomId,
              fmeta,
              idx,
              totalChunks,
              encChunkSize,
              totalEncBytes
            );
            plainParts[idx] = new Blob([decChunk]);
            decChunk = null;
            doneChunks += 1;
            if (onProgressPct) {
              onProgressPct(Math.round((doneChunks / totalChunks) * 100));
            }
          }
        })()
      );
    }

    await Promise.all(workers);
    return new Blob(plainParts, { type: decItem.mimeType || 'application/octet-stream' });
  }

  function setItemDownloadButtonText(itemId, text) {
    var card = state.itemElements.get(itemId);
    if (!card) return;
    var btn = card.querySelector('button[data-action="download"]');
    if (btn) {
      btn.textContent = text;
    }
  }

  function stopSwKeepaliveIfIdle() {
    if (state.activeSwDownloads.size === 0 && state.swKeepaliveTimer) {
      clearInterval(state.swKeepaliveTimer);
      state.swKeepaliveTimer = null;
    }
  }

  function ensureSwKeepalive() {
    if (state.swKeepaliveTimer) return;
    state.swKeepaliveTimer = setInterval(function () {
      if (state.activeSwDownloads.size === 0) {
        stopSwKeepaliveIfIdle();
        return;
      }
      fetch('/sw-keepalive', { cache: 'no-store', credentials: 'same-origin' }).catch(function () {});
      var now = Date.now();
      state.activeSwDownloads.forEach(function (lastTs, itemId) {
        if (now - lastTs > 120000) {
          state.activeSwDownloads.delete(itemId);
          setItemDownloadButtonText(itemId, '下载');
        }
      });
      stopSwKeepaliveIfIdle();
    }, 15000);
  }

  function removeSwDownloadFrame(itemId) {
    var frame = state.swDownloadFrames.get(itemId);
    if (frame) {
      state.swDownloadFrames.delete(itemId);
      if (frame.parentNode) {
        frame.parentNode.removeChild(frame);
      }
    }
  }

  function wipeSwRoom(roomId) {
    state.activeSwDownloads.clear();
    state.swDownloadFrames.forEach(function (frame) {
      if (frame && frame.parentNode) {
        frame.parentNode.removeChild(frame);
      }
    });
    state.swDownloadFrames.clear();
    stopSwKeepaliveIfIdle();
    if (!roomId || !('serviceWorker' in navigator) || !navigator.serviceWorker.controller) return;
    try {
      navigator.serviceWorker.controller.postMessage({ type: 'wipe_room', roomId: roomId });
    } catch (_) {}
  }

  function onServiceWorkerMessage(event) {
    var msg = event.data;
    if (!msg || msg.type !== 'sw_dl_state' || !msg.itemId) return;
    if (msg.state === 'progress') {
      state.activeSwDownloads.set(msg.itemId, Date.now());
      ensureSwKeepalive();
      setItemDownloadButtonText(msg.itemId, String(msg.pct || 0) + '%');
    } else if (msg.state === 'done' || msg.state === 'cancelled' || msg.state === 'error') {
      state.activeSwDownloads.delete(msg.itemId);
      setTimeout(function () {
        removeSwDownloadFrame(msg.itemId);
      }, 3000);
      stopSwKeepaliveIfIdle();
      setItemDownloadButtonText(msg.itemId, '下载');
      if (msg.state === 'error') {
        showNotice('下载中断', true);
      }
    }
  }

  function initServiceWorker() {
    if (!('serviceWorker' in navigator)) return;
    navigator.serviceWorker.addEventListener('message', onServiceWorkerMessage);
    navigator.serviceWorker.register('/sw.js?v=2.3.0', { scope: '/' }).catch(function () {});
  }

  async function getActiveSwController(timeoutMs) {
    if (!('serviceWorker' in navigator)) return null;
    if (navigator.serviceWorker.controller) {
      return navigator.serviceWorker.controller;
    }
    try {
      await navigator.serviceWorker.register('/sw.js?v=2.3.0', { scope: '/' });
    } catch (_) {
      return null;
    }
    if (navigator.serviceWorker.controller) {
      return navigator.serviceWorker.controller;
    }
    return new Promise(function (resolve) {
      var done = false;
      var timer = setTimeout(function () {
        if (done) return;
        done = true;
        navigator.serviceWorker.removeEventListener('controllerchange', onCtrl);
        resolve(navigator.serviceWorker.controller || null);
      }, timeoutMs || 1500);

      function onCtrl() {
        if (done) return;
        if (navigator.serviceWorker.controller) {
          done = true;
          clearTimeout(timer);
          navigator.serviceWorker.removeEventListener('controllerchange', onCtrl);
          resolve(navigator.serviceWorker.controller);
        }
      }
      navigator.serviceWorker.addEventListener('controllerchange', onCtrl);
    });
  }

  function postSwWithReply(sw, payload, timeoutMs) {
    return new Promise(function (resolve) {
      var settled = false;
      var channel = new MessageChannel();
      var timer = setTimeout(function () {
        if (settled) return;
        settled = true;
        resolve(null);
      }, timeoutMs || 2000);

      channel.port1.onmessage = function (ev) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(ev.data || null);
      };

      try {
        sw.postMessage(payload, [channel.port2]);
      } catch (_) {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(null);
        }
      }
    });
  }

  function triggerSwStreamDownload(itemId, href) {
    removeSwDownloadFrame(itemId);
    var iframe = document.createElement('iframe');
    iframe.hidden = true;
    iframe.style.display = 'none';
    iframe.setAttribute('aria-hidden', 'true');
    iframe.src = href;
    document.body.appendChild(iframe);
    state.swDownloadFrames.set(itemId, iframe);
  }

  function triggerAnchorDownload(href, filename) {
    var a = document.createElement('a');
    a.href = href;
    a.download = filename || 'file';
    a.rel = 'noopener';
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  async function downloadDecryptedItem(decItem, btn) {
    if (btn.disabled) return;
    var origLabel = '下载';
    var roomId = state.room && state.room.roomId;
    if (!roomId) return;

    // Fast path if image preview already decrypted & cached in memory
    if (!state.blobObjects.has(decItem.id) && decItem.fmeta) {
      var sw = await getActiveSwController(1500);
      if (sw) {
        var fmeta = decItem.fmeta;
        var reg = await postSwWithReply(
          sw,
          {
            type: 'register_download',
            entry: {
              roomId: roomId,
              itemId: decItem.id,
              filename: decItem.filename || 'file',
              mimeType: decItem.mimeType || 'application/octet-stream',
              origSize: fmeta.origSize,
              plainChunkSize: fmeta.plainChunkSize,
              encChunkSize: fmeta.encChunkSize,
              totalChunks: fmeta.totalChunks,
              totalEncBytes: fmeta.origSize + fmeta.totalChunks * 16,
              fileKey: fmeta.fileKey,
              noncePrefix: fmeta.noncePrefix
            }
          },
          2000
        );
        if (reg && reg.ok && reg.url) {
          state.activeSwDownloads.set(decItem.id, Date.now());
          ensureSwKeepalive();
          triggerSwStreamDownload(decItem.id, reg.url);
          return;
        }
      }
    }

    // Fallback when Service Worker is unavailable (e.g. private browsing restrictions); never uses showSaveFilePicker
    btn.disabled = true;
    btn.textContent = '0%';
    try {
      var blob = await fetchAndDecryptBlob(decItem, function (pct) {
        btn.textContent = pct + '%';
      });
      var url = URL.createObjectURL(blob);
      triggerAnchorDownload(url, decItem.filename || 'file');
      setTimeout(function () {
        URL.revokeObjectURL(url);
      }, 60000);
      btn.textContent = origLabel;
    } catch (err) {
      btn.textContent = origLabel;
      showNotice(errorLabel(err), true);
    } finally {
      btn.disabled = false;
    }
  }

  async function copyImageItem(decItem, btn) {
    try {
      var blob = await fetchAndDecryptBlob(decItem);
      var url = state.blobUrls.get(decItem.id);
      var tempUrl = url || URL.createObjectURL(blob);
      try {
        var pngBlob = await blobToPng(blob, tempUrl);
        await navigator.clipboard.write([new ClipboardItem({ 'image/png': pngBlob })]);
        flashButtonText(btn, '已复制');
      } finally {
        if (!url) URL.revokeObjectURL(tempUrl);
      }
    } catch (_) {
      showNotice('复制失败', true);
    }
  }

  function loadImagePreview(decItem, imgEl) {
    var existingUrl = state.blobUrls.get(decItem.id);
    if (existingUrl) {
      imgEl.src = existingUrl;
      return;
    }
    if (decItem.sizeBytes > MAX_PREVIEW_BYTES) return;
    var roomId = state.room && state.room.roomId;
    if (!roomId) return;

    fetchAndDecryptBlob(decItem)
      .then(function (typedBlob) {
        if (!state.room || state.room.roomId !== roomId) return;
        if (!state.itemElements.has(decItem.id)) return;
        var url = URL.createObjectURL(typedBlob);
        state.blobObjects.set(decItem.id, typedBlob);
        state.blobUrls.set(decItem.id, url);
        imgEl.src = url;
      })
      .catch(function () {});
  }

  async function decryptRawItem(rawItem) {
    if (!state.roomKey || !state.room) return null;
    var roomId = state.room.roomId;
    if (rawItem.type === 'text') {
      var rec = await C().decryptTextRecord(state.roomKey, roomId, rawItem.iv, rawItem.ciphertext);
      return {
        id: rawItem.id,
        type: 'text',
        text: rec.text,
        senderTag: rec.senderTag || '',
        isUrl: Boolean(safeHttpUrl(rec.text)),
        sizeBytes: new Blob([rec.text]).size,
        createdAt: rawItem.createdAt
      };
    }
    if (rawItem.type === 'file') {
      var fmeta = await C().decryptFileMeta(state.roomKey, roomId, rawItem.metaIv, rawItem.encMeta);
      var isImage = SAFE_RASTER_MIMES.has(fmeta.mimeType);
      return {
        id: rawItem.id,
        type: isImage ? 'image' : 'file',
        filename: fmeta.filename,
        mimeType: fmeta.mimeType,
        sizeBytes: fmeta.origSize,
        senderTag: fmeta.senderTag || '',
        fmeta: fmeta,
        createdAt: rawItem.createdAt
      };
    }
    return null;
  }

  function buildItemElement(item) {
    var card = document.createElement('article');
    card.className = 'panel item-card';
    card.setAttribute('data-item-id', item.id);

    var head = document.createElement('div');
    head.className = 'item-head';

    var meta = document.createElement('div');
    meta.className = 'item-meta';

    var timeEl = document.createElement('code');
    timeEl.className = 'item-tag';
    timeEl.textContent = formatTime(item.createdAt);
    meta.appendChild(timeEl);

    if (item.senderTag) {
      var senderEl = document.createElement('code');
      var isSelf = Boolean(state.mySenderTag && item.senderTag === state.mySenderTag);
      var peerIdx = Number.parseInt(item.senderTag, 16) % 5;
      senderEl.className = 'item-tag item-sender ' + (isSelf ? 'is-self' : ('is-peer-' + peerIdx));
      senderEl.textContent = '@' + item.senderTag;
      meta.appendChild(senderEl);
    }

    var sizeEl = document.createElement('span');
    sizeEl.className = 'item-tag';
    sizeEl.textContent = formatBytes(item.sizeBytes);
    meta.appendChild(sizeEl);

    var actions = document.createElement('div');
    actions.className = 'item-actions';

    if (item.type === 'text') {
      var copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn';
      copyBtn.textContent = '复制';
      copyBtn.addEventListener('click', function () {
        copyText(item.text, copyBtn);
      });
      actions.appendChild(copyBtn);

      if (item.isUrl) {
        var href = safeHttpUrl(item.text);
        if (href) {
          var openLink = document.createElement('a');
          openLink.className = 'btn btn-secondary';
          openLink.href = href;
          openLink.target = '_blank';
          openLink.rel = 'noopener noreferrer';
          openLink.textContent = '打开';
          actions.appendChild(openLink);
        }
      }
    } else {
      if (item.type === 'image') {
        var copyImgBtn = document.createElement('button');
        copyImgBtn.type = 'button';
        copyImgBtn.className = 'btn';
        copyImgBtn.textContent = '复制图片';
        copyImgBtn.addEventListener('click', function () {
          copyImageItem(item, copyImgBtn);
        });
        actions.appendChild(copyImgBtn);
      }

      var dlBtn = document.createElement('button');
      dlBtn.type = 'button';
      dlBtn.className = 'btn btn-secondary';
      dlBtn.setAttribute('data-action', 'download');
      dlBtn.textContent = '下载';
      dlBtn.addEventListener('click', function () {
        downloadDecryptedItem(item, dlBtn);
      });
      actions.appendChild(dlBtn);
    }

    var delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn-danger';
    delBtn.textContent = '删除';
    delBtn.addEventListener('click', function () {
      deleteItem(item.id);
    });
    actions.appendChild(delBtn);

    head.appendChild(meta);
    head.appendChild(actions);
    card.appendChild(head);

    if (item.type === 'text') {
      var pre = document.createElement('pre');
      pre.className = 'item-text';
      pre.textContent = item.text;
      card.appendChild(pre);
    } else {
      var nameBox = document.createElement('div');
      nameBox.className = 'item-filename';
      nameBox.textContent = item.filename || 'file';
      card.appendChild(nameBox);

      if (item.type === 'image') {
        var imgWrap = document.createElement('div');
        imgWrap.className = 'item-image-wrap';
        var img = document.createElement('img');
        img.className = 'item-image';
        img.alt = item.filename || 'image';
        imgWrap.appendChild(img);
        card.appendChild(imgWrap);
        state.itemElements.set(item.id, card);
        loadImagePreview(item, img);
        return card;
      }
    }

    state.itemElements.set(item.id, card);
    return card;
  }

  async function renderAllItems(rawItems) {
    var activeRoomId = state.room && state.room.roomId;
    if (!activeRoomId || !state.roomKey) return;

    var capped = rawItems.slice(0, MAX_ITEMS_PER_ROOM);
    var decryptedList = await Promise.all(
      capped.map(function (raw) {
        return decryptRawItem(raw).catch(function () {
          return null;
        });
      })
    );
    if (!state.room || state.room.roomId !== activeRoomId) return;

    var validItems = decryptedList.filter(Boolean);
    var nextIds = new Set();
    validItems.forEach(function (item) {
      nextIds.add(item.id);
    });

    state.itemElements.forEach(function (el, id) {
      if (!nextIds.has(id)) {
        el.remove();
        state.itemElements.delete(id);
        revokeItemResources(id);
      }
    });

    state.items = validItems;
    var frag = document.createDocumentFragment();
    state.items.forEach(function (item) {
      var existing = state.itemElements.get(item.id);
      if (existing) {
        frag.appendChild(existing);
      } else {
        frag.appendChild(buildItemElement(item));
      }
    });
    els.itemsList.textContent = '';
    els.itemsList.appendChild(frag);
  }

  async function addItem(rawItem) {
    if (!rawItem || !rawItem.id) return;
    if (state.itemElements.has(rawItem.id) || state.decryptingIds.has(rawItem.id)) return;
    var activeRoomId = state.room && state.room.roomId;
    if (!activeRoomId || !state.roomKey) return;

    state.decryptingIds.add(rawItem.id);
    try {
      var item = await decryptRawItem(rawItem);
      if (!item || !state.room || state.room.roomId !== activeRoomId) return;
      if (state.itemElements.has(item.id)) return;

      state.items.unshift(item);
      var card = buildItemElement(item);
      els.itemsList.prepend(card);

      while (state.items.length > MAX_ITEMS_PER_ROOM) {
        var popped = state.items.pop();
        if (popped) {
          removeItem(popped.id);
        }
      }
    } catch (_) {
      // Ignore items encrypted under a mismatched key
    } finally {
      state.decryptingIds.delete(rawItem.id);
    }
  }

  function removeItem(itemId) {
    state.decryptingIds.delete(itemId);
    state.items = state.items.filter(function (it) {
      return it.id !== itemId;
    });
    var el = state.itemElements.get(itemId);
    if (el) {
      el.remove();
      state.itemElements.delete(itemId);
    }
    revokeItemResources(itemId);
  }

  function resolveWsWaiters(ok) {
    var list = state.wsOpenWaiters.splice(0, state.wsOpenWaiters.length);
    for (var i = 0; i < list.length; i += 1) {
      list[i](ok);
    }
  }

  function waitForWsOpen(timeoutMs) {
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      return Promise.resolve(true);
    }
    return new Promise(function (resolve) {
      var done = false;
      var finish = function (val) {
        if (done) return;
        done = true;
        resolve(val);
      };
      state.wsOpenWaiters.push(finish);
      setTimeout(function () {
        finish(Boolean(state.ws && state.ws.readyState === WebSocket.OPEN));
      }, timeoutMs || 2500);
    });
  }

  function closeWs() {
    clearTimeout(state.wsReconnectTimer);
    state.wsReconnectTimer = null;
    clearInterval(state.wsPingTimer);
    state.wsPingTimer = null;
    resolveWsWaiters(false);
    if (state.ws) {
      try {
        state.ws.onopen = null;
        state.ws.onmessage = null;
        state.ws.onclose = null;
        state.ws.onerror = null;
        state.ws.close(1000);
      } catch (_) {}
      state.ws = null;
    }
  }

  function scheduleWsReconnect() {
    if (state.intentionalDisconnect || !state.room) return;
    clearTimeout(state.wsReconnectTimer);
    var delay = state.wsReconnectDelay;
    state.wsReconnectDelay = Math.min(10000, state.wsReconnectDelay * 2);
    state.wsReconnectTimer = setTimeout(async function () {
      if (state.intentionalDisconnect || !state.room) return;
      try {
        await api('/api/session');
        connectWs();
      } catch (err) {
        if (err && err.status === 401) {
          exitToEntry('已过期');
        } else {
          scheduleWsReconnect();
        }
      }
    }, delay);
  }

  async function handleIncomingPakeRequest(ws, msg) {
    var entry = state.pakeOffers.get(msg.slotId);
    if (!entry || Date.now() >= entry.expiresAt || !state.masterSeed) {
      state.pakeOffers.delete(msg.slotId);
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(
          JSON.stringify({
            type: 'pake_exchange_res',
            reqId: msg.reqId,
            slotId: msg.slotId,
            match: false,
            exhausted: true
          })
        );
      }
      return;
    }

    try {
      var resp = await C().cpaceHostRespond(
        entry.offer,
        msg.slotId,
        msg.yb,
        msg.clientKc,
        state.masterSeed
      );
      if (resp.match || resp.exhausted) {
        state.pakeOffers.delete(msg.slotId);
      }
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(
          JSON.stringify({
            type: 'pake_exchange_res',
            reqId: msg.reqId,
            slotId: msg.slotId,
            match: Boolean(resp.match),
            iv: resp.iv || '',
            wrappedSeed: resp.wrappedSeed || '',
            exhausted: Boolean(resp.exhausted)
          })
        );
      }
    } catch (_) {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(
          JSON.stringify({
            type: 'pake_exchange_res',
            reqId: msg.reqId,
            slotId: msg.slotId,
            match: false
          })
        );
      }
    }
  }

  function connectWs() {
    if (!state.room || state.intentionalDisconnect) return;
    closeWs();
    var proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    var ws = new WebSocket(proto + '//' + location.host + '/ws');
    state.ws = ws;

    ws.onopen = function () {
      state.wsReconnectDelay = 1000;
      resolveWsWaiters(true);
      clearInterval(state.wsPingTimer);
      state.wsPingTimer = setInterval(function () {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'ping' }));
        }
      }, 20000);
    };

    ws.onmessage = function (ev) {
      var msg;
      try {
        msg = JSON.parse(ev.data);
      } catch (_) {
        return;
      }
      if (!msg || !msg.type) return;

      if (msg.type === 'hello') {
        state.deviceId = msg.deviceId || state.deviceId;
        if (msg.room) syncRoomMeta(msg.room);
        if (Array.isArray(msg.items)) renderAllItems(msg.items);
      } else if (msg.type === 'peer_count') {
        if (state.room) {
          state.room.peerCount = msg.peerCount;
          els.roomPeers.textContent = String(msg.peerCount) + ' 台';
        }
      } else if (msg.type === 'item_added') {
        addItem(msg.item);
      } else if (msg.type === 'item_deleted') {
        removeItem(msg.itemId);
      } else if (msg.type === 'room_meta_updated') {
        if (msg.room) syncRoomMeta(msg.room);
      } else if (msg.type === 'room_destroyed') {
        exitToEntry(msg.reason === 'ttl_expired' ? '已过期' : '已销毁');
      } else if (msg.type === 'pake_exchange_req') {
        handleIncomingPakeRequest(ws, msg);
      } else if (msg.type === 'pong' && typeof msg.now === 'number') {
        state.clockOffsetMs = msg.now - Date.now();
      }
    };

    ws.onclose = function () {
      clearInterval(state.wsPingTimer);
      state.wsPingTimer = null;
      resolveWsWaiters(false);
      if (state.ws === ws) {
        state.ws = null;
        scheduleWsReconnect();
      }
    };

    ws.onerror = function () {};
  }

  async function enterRoom(payload, seedBytes, roomKey) {
    clearNotice();
    state.intentionalDisconnect = false;
    state.masterSeed = seedBytes;
    state.roomKey = roomKey;
    state.deviceId = payload.deviceId || null;

    if (payload.room && payload.room.roomId) {
      saveTabSeed(payload.room.roomId, seedBytes);
      state.mySenderTag = await C().deriveRoomDeviceTag(payload.room.roomId, getOrCreateDeviceSecret());
    } else {
      state.mySenderTag = '';
    }

    els.entryView.hidden = true;
    els.roomView.hidden = false;
    els.passphraseInput.value = '';
    els.flashInput.value = '';

    syncRoomMeta(payload.room);
    await renderAllItems(Array.isArray(payload.items) ? payload.items : []);
    startCountdownLoop();
    connectWs();
  }

  function exitToEntry(noticeMsg) {
    var oldRoomId = state.room && state.room.roomId;
    state.intentionalDisconnect = true;
    state.sendingText = false;
    state.mySenderTag = '';
    if (state.uploadAbort) {
      try {
        state.uploadAbort.abort();
      } catch (_) {}
      state.uploadAbort = null;
    }
    state.uploadQueue = [];
    state.uploading = false;
    els.uploadStatus.hidden = true;

    closeWs();
    clearInterval(state.countdownTimer);
    state.countdownTimer = null;
    closeShareModal();

    wipeSwRoom(oldRoomId);
    clearTabSeed(oldRoomId);
    wipeSecrets();
    state.room = null;
    state.deviceId = null;
    state.items = [];
    clearAllItemResources();

    els.roomView.hidden = true;
    els.entryView.hidden = false;
    if (noticeMsg) {
      showNotice(noticeMsg, false);
    }
  }

  function renderLockedShareModal() {
    clearInterval(state.flashTimer);
    state.flashTimer = null;
    state.flashCode = '';
    state.shareUrl = '';
    els.modalFlashCode.textContent = '----';
    els.modalFlashTimer.textContent = '0s';
    var ctx = els.qrCanvas.getContext('2d');
    if (ctx) {
      ctx.clearRect(0, 0, els.qrCanvas.width, els.qrCanvas.height);
    }
    els.shareUnlocked.hidden = true;
    els.shareLocked.hidden = false;
  }

  function updateFlashCountdown() {
    var sec = Math.max(0, Math.ceil((state.flashExpiresAt - Date.now()) / 1000));
    els.modalFlashTimer.textContent = sec > 0 ? sec + 's' : '已过期';
    if (sec <= 0) {
      clearInterval(state.flashTimer);
      state.flashTimer = null;
    }
  }

  async function requestFlashCode() {
    if (!state.room || !state.masterSeed) return;
    if (state.room.locked) {
      renderLockedShareModal();
      return;
    }

    els.shareLocked.hidden = true;
    els.shareUnlocked.hidden = false;
    els.modalFlashCode.textContent = '----';
    els.modalFlashTimer.textContent = '60s';

    // Render offline zero-knowledge #k=<seed> QR immediately (works 0-RTT without server seeing key)
    var shareUrl = location.origin + '/#k=' + C().seedToBase64Url(state.masterSeed);
    state.shareUrl = shareUrl;
    if (window.NoSleepQR && typeof window.NoSleepQR.renderToCanvas === 'function') {
      window.NoSleepQR.renderToCanvas(els.qrCanvas, shareUrl, 240);
    }

    try {
      await waitForWsOpen(2500);
      var offer = C().cpaceCreateOffer();
      var data = await api('/api/rooms/' + encodeURIComponent(state.room.roomId) + '/flash-pake/init', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sessionNonce: offer.sessionNonce,
          ya: offer.ya
        })
      });
      if (!state.room || state.room.locked) {
        if (state.room && state.room.locked) renderLockedShareModal();
        return;
      }

      var ttlSec = Number(data.ttlSeconds) || 60;
      var expiresAt = Date.now() + ttlSec * 1000;
      state.pakeOffers.clear();
      state.pakeOffers.set(data.slotId, { offer: offer, expiresAt: expiresAt });

      if (els.shareModal.hidden) return;

      state.flashCode = offer.code;
      state.flashExpiresAt = expiresAt;
      els.modalFlashCode.textContent = offer.code;
      updateFlashCountdown();
      clearInterval(state.flashTimer);
      state.flashTimer = setInterval(updateFlashCountdown, 500);
    } catch (err) {
      if (err && err.status === 423) {
        if (state.room) state.room.locked = true;
        renderLockedShareModal();
      } else if (err && err.status === 401) {
        exitToEntry('已过期');
      } else {
        showNotice(errorLabel(err), true);
      }
    }
  }

  function openShareModal() {
    if (!state.room) return;
    els.shareModal.hidden = false;
    if (state.room.locked) {
      renderLockedShareModal();
    } else {
      requestFlashCode();
    }
  }

  function closeShareModal() {
    clearInterval(state.flashTimer);
    state.flashTimer = null;
    els.shareModal.hidden = true;
  }

  async function joinViaFlashCode(code4) {
    var slotData = await api('/api/flash-pake/slots');
    var slots = (slotData && Array.isArray(slotData.slots)) ? slotData.slots : [];
    if (slots.length === 0) {
      if (slotData && slotData.lockedCount > 0) {
        var lockErr = new Error('Room locked');
        lockErr.status = 423;
        lockErr.code = 'ROOM_LOCKED';
        throw lockErr;
      }
      var notFoundErr = new Error('No active flash slot');
      notFoundErr.status = 404;
      throw notFoundErr;
    }

    var built = await Promise.all(
      slots.map(function (s) {
        return C().cpaceBuildClientCandidate(s, code4);
      })
    );

    var exRes = await api('/api/flash-pake/exchange', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        candidates: built.map(function (b) {
          return b.request;
        })
      })
    });

    var matched = null;
    for (var i = 0; i < built.length; i += 1) {
      if (built[i].slotId === exRes.matchedSlotId) {
        matched = built[i];
        break;
      }
    }
    if (!matched) {
      var badSlotErr = new Error('Mismatched PAKE slot');
      badSlotErr.code = 'DECRYPT_FAILED';
      throw badSlotErr;
    }

    var seedBytes;
    try {
      seedBytes = await C().cpaceClientUnwrap(
        matched.wrapKey,
        matched.slotId,
        exRes.iv,
        exRes.wrappedSeed
      );
    } catch (_) {
      var tamperErr = new Error('PAKE unwrap failed');
      tamperErr.code = 'DECRYPT_FAILED';
      throw tamperErr;
    }

    var keys = await C().deriveKeysFromSeed(seedBytes);
    await enterRoom(exRes, seedBytes, keys.roomKey);
  }

  async function sendText(rawText, keepFocus) {
    if (!state.room || !state.roomKey || state.sendingText) return;
    var text = String(rawText || '');
    if (!text.trim()) return;
    if (new Blob([text]).size > MAX_TEXT_BYTES) {
      showNotice('超出 1MB', true);
      return;
    }

    state.sendingText = true;
    try {
      var encPayload = await C().encryptTextItem(state.roomKey, state.room.roomId, text, state.mySenderTag);
      var data = await api('/api/rooms/' + encodeURIComponent(state.room.roomId) + '/items/text', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(encPayload)
      });
      els.textInput.value = '';
      if (keepFocus) {
        els.textInput.focus();
      }
      if (data && data.item) addItem(data.item);
    } catch (err) {
      if (err && err.status === 401) {
        exitToEntry('已过期');
      } else {
        showNotice(errorLabel(err), true);
      }
    } finally {
      state.sendingText = false;
    }
  }

  async function deleteItem(itemId) {
    if (!state.room) return;
    try {
      await api('/api/rooms/' + encodeURIComponent(state.room.roomId) + '/items/' + encodeURIComponent(itemId), {
        method: 'DELETE'
      });
      removeItem(itemId);
    } catch (err) {
      if (err && err.status === 401) {
        exitToEntry('已过期');
      } else if (err && err.status === 404) {
        removeItem(itemId);
      } else {
        showNotice(errorLabel(err), true);
      }
    }
  }

  function selectChunkSize(totalBytes) {
    if (totalBytes <= 0) return 1024 * 1024;
    if (totalBytes <= 4 * 1024 * 1024) return 512 * 1024;
    if (totalBytes <= 16 * 1024 * 1024) return 1024 * 1024;
    if (totalBytes <= 64 * 1024 * 1024) return 2 * 1024 * 1024;
    return 4 * 1024 * 1024;
  }

  function putChunkWithProgress(url, blob, signal, onProgress) {
    return new Promise(function (resolve, reject) {
      if (signal && signal.aborted) {
        var abortErr = new Error('Aborted');
        abortErr.name = 'AbortError';
        reject(abortErr);
        return;
      }

      var xhr = new XMLHttpRequest();
      xhr.open('PUT', url, true);
      xhr.withCredentials = true;
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');

      var onAbort = function () {
        try {
          xhr.abort();
        } catch (_) {}
      };
      if (signal) {
        signal.addEventListener('abort', onAbort, { once: true });
      }
      var cleanup = function () {
        if (signal) {
          signal.removeEventListener('abort', onAbort);
        }
      };

      if (xhr.upload && onProgress) {
        xhr.upload.onprogress = function (ev) {
          if (ev.lengthComputable) {
            onProgress(ev.loaded);
          }
        };
      }

      xhr.onload = function () {
        cleanup();
        var ct = xhr.getResponseHeader('content-type') || '';
        var data = null;
        if (ct.indexOf('application/json') !== -1 && xhr.responseText) {
          try {
            data = JSON.parse(xhr.responseText);
          } catch (_) {}
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          if (onProgress) onProgress(blob.size);
          resolve(data);
          return;
        }
        var err = new Error((data && data.error) || ('HTTP ' + xhr.status));
        err.status = xhr.status;
        err.code = data && data.code;
        err.retryable = xhr.status >= 500 || xhr.status === 408 || xhr.status === 429;
        reject(err);
      };

      xhr.onerror = function () {
        cleanup();
        var err = new Error('Network error');
        err.retryable = true;
        reject(err);
      };

      xhr.ontimeout = function () {
        cleanup();
        var err = new Error('Timeout');
        err.retryable = true;
        reject(err);
      };

      xhr.onabort = function () {
        cleanup();
        var err = new Error('Aborted');
        err.name = 'AbortError';
        reject(err);
      };

      xhr.send(blob);
    });
  }

  function enqueueFiles(files) {
    if (!state.room || !files || !files.length) return;
    for (var i = 0; i < files.length; i += 1) {
      state.uploadQueue.push(files[i]);
    }
    if (!state.uploading) {
      processUploadQueue();
    }
  }

  async function uploadSingleFile(file) {
    if (!state.room || !state.roomKey) return;
    if (file.size > MAX_FILE_BYTES) {
      showNotice('超出 2GB', true);
      return;
    }

    var roomId = state.room.roomId;
    var filename = file.name || ('file_' + Date.now());
    var mimeType = file.type || 'application/octet-stream';
    var plainChunkSize = selectChunkSize(file.size);
    var controller = new AbortController();
    state.uploadAbort = controller;

    els.uploadStatus.hidden = false;
    els.uploadBar.style.width = '0%';
    els.uploadText.textContent = filename + ' · 0%';

    var prep = await C().prepareFileEncryption(
      state.roomKey,
      roomId,
      filename,
      mimeType,
      file.size,
      plainChunkSize,
      state.mySenderTag
    );
    var totalChunks = prep.totalChunks;

    var initRes = await api('/api/rooms/' + encodeURIComponent(roomId) + '/upload/init', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        metaIv: prep.metaIv,
        encMeta: prep.encMeta,
        totalBytes: prep.encTotalBytes,
        chunkSize: prep.encChunkSize,
        totalChunks: totalChunks
      }),
      signal: controller.signal
    });

    var uploadId = initRes.uploadId;
    var startMs = Date.now();
    var chunkLoaded = new Float64Array(totalChunks);
    var lastRenderMs = 0;

    function renderProgress(force) {
      var now = Date.now();
      if (!force && now - lastRenderMs < 80) return;
      lastRenderMs = now;
      var uploadedBytes = 0;
      for (var i = 0; i < totalChunks; i += 1) {
        uploadedBytes += chunkLoaded[i];
      }
      if (uploadedBytes > prep.encTotalBytes) uploadedBytes = prep.encTotalBytes;
      var pct = prep.encTotalBytes === 0 ? 100 : Math.round((uploadedBytes / prep.encTotalBytes) * 100);
      var elapsedSec = Math.max(0.05, (now - startMs) / 1000);
      var mibs = uploadedBytes / (1024 * 1024) / elapsedSec;
      els.uploadBar.style.width = pct + '%';
      els.uploadText.textContent = filename + ' · ' + pct + '% · ' + mibs.toFixed(1) + ' MB/s';
    }

    var nextChunkIdx = 0;
    var firstError = null;
    var workerCount = Math.min(UPLOAD_CONCURRENCY, totalChunks);
    var workers = [];

    for (var w = 0; w < workerCount; w += 1) {
      workers.push(
        (async function () {
          while (!firstError && !controller.signal.aborted) {
            var idx = nextChunkIdx;
            if (idx >= totalChunks) break;
            nextChunkIdx += 1;

            var start = idx * plainChunkSize;
            var end = Math.min(file.size, start + plainChunkSize);
            var plainBytes =
              file.size === 0 ? new Uint8Array(0) : new Uint8Array(await file.slice(start, end).arrayBuffer());

            var encBytes = await C().encryptFileChunk(
              prep.fileKey,
              prep.noncePrefix,
              roomId,
              idx,
              totalChunks,
              plainBytes
            );
            var encBlob = new Blob([encBytes]);
            var chunkUrl =
              '/api/rooms/' +
              encodeURIComponent(roomId) +
              '/upload/' +
              encodeURIComponent(uploadId) +
              '/' +
              idx;

            var attempt = 0;
            while (true) {
              try {
                chunkLoaded[idx] = 0;
                await putChunkWithProgress(chunkUrl, encBlob, controller.signal, function (loaded) {
                  chunkLoaded[idx] = loaded;
                  renderProgress(false);
                });
                chunkLoaded[idx] = encBlob.size;
                renderProgress(false);
                break;
              } catch (err) {
                chunkLoaded[idx] = 0;
                if (controller.signal.aborted || (err && err.name === 'AbortError')) {
                  throw err;
                }
                if (err && err.retryable && attempt < CHUNK_RETRY_DELAYS.length) {
                  var retryWait = CHUNK_RETRY_DELAYS[attempt];
                  attempt += 1;
                  await new Promise(function (r) {
                    setTimeout(r, retryWait);
                  });
                  continue;
                }
                if (!firstError) {
                  firstError = err;
                  controller.abort();
                }
                throw err;
              }
            }
          }
        })()
      );
    }

    try {
      await Promise.all(workers);
    } catch (err) {
      throw firstError || err;
    }

    renderProgress(true);

    var doneRes = await api(
      '/api/rooms/' + encodeURIComponent(roomId) + '/upload/' + encodeURIComponent(uploadId) + '/complete',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
        signal: controller.signal
      }
    );

    if (doneRes && doneRes.item) {
      addItem(doneRes.item);
    }
  }

  async function processUploadQueue() {
    state.uploading = true;
    try {
      while (state.uploadQueue.length > 0 && state.room) {
        var nextFile = state.uploadQueue.shift();
        try {
          await uploadSingleFile(nextFile);
        } catch (err) {
          if (err && err.name === 'AbortError') break;
          if (err && err.status === 401) {
            exitToEntry('已过期');
            break;
          }
          showNotice(errorLabel(err), true);
        }
      }
    } finally {
      state.uploadAbort = null;
      state.uploading = false;
      els.uploadStatus.hidden = true;
      els.uploadBar.style.width = '0%';
      els.uploadText.textContent = '';
    }
  }

  function extFromMime(mime) {
    if (mime === 'image/png') return '.png';
    if (mime === 'image/jpeg') return '.jpg';
    if (mime === 'image/webp') return '.webp';
    if (mime === 'image/gif') return '.gif';
    if (mime === 'image/bmp') return '.bmp';
    return '';
  }

  els.passphraseForm.addEventListener('submit', async function (e) {
    e.preventDefault();
    if (state.busyEntry) return;
    var pass = els.passphraseInput.value.trim();
    if (!pass) return;
    state.busyEntry = true;
    try {
      var seed = await C().deriveSeedFromPassphrase(pass);
      var keys = await C().deriveKeysFromSeed(seed);
      var data = await api('/api/rooms/join', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'passphrase', authToken: keys.authToken })
      });
      await enterRoom(data, seed, keys.roomKey);
    } catch (err) {
      showNotice(errorLabel(err), true);
    } finally {
      state.busyEntry = false;
    }
  });

  els.randomBtn.addEventListener('click', async function () {
    if (state.busyEntry) return;
    state.busyEntry = true;
    try {
      var seed = C().generateRandomSeed();
      var keys = await C().deriveKeysFromSeed(seed);
      var data = await api('/api/rooms/random', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ authToken: keys.authToken })
      });
      await enterRoom(data, seed, keys.roomKey);
    } catch (err) {
      showNotice(errorLabel(err), true);
    } finally {
      state.busyEntry = false;
    }
  });

  els.flashForm.addEventListener('submit', async function (e) {
    e.preventDefault();
    if (state.busyEntry) return;
    var code = els.flashInput.value.trim();
    if (!/^\d{4}$/.test(code)) {
      showNotice('输入无效', true);
      return;
    }
    state.busyEntry = true;
    try {
      await joinViaFlashCode(code);
    } catch (err) {
      showNotice(errorLabel(err), true);
    } finally {
      state.busyEntry = false;
    }
  });

  els.ttlBtns.forEach(function (btn) {
    btn.addEventListener('click', async function () {
      if (!state.room) return;
      var ttlSeconds = Number(btn.getAttribute('data-ttl'));
      try {
        var data = await api('/api/rooms/' + encodeURIComponent(state.room.roomId) + '/ttl', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ttlSeconds: ttlSeconds })
        });
        if (data && data.room) syncRoomMeta(data.room);
      } catch (err) {
        if (err && err.status === 401) exitToEntry('已过期');
        else showNotice(errorLabel(err), true);
      }
    });
  });

  els.extendTtlBtn.addEventListener('click', async function () {
    if (!state.room) return;
    try {
      var data = await api('/api/rooms/' + encodeURIComponent(state.room.roomId) + '/ttl', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ extendSeconds: 3600 })
      });
      if (data && data.room) syncRoomMeta(data.room);
    } catch (err) {
      if (err && err.status === 401) exitToEntry('已过期');
      else showNotice(errorLabel(err), true);
    }
  });

  els.lockBtn.addEventListener('click', async function () {
    if (!state.room) return;
    try {
      var data = await api('/api/rooms/' + encodeURIComponent(state.room.roomId) + '/lock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ locked: !state.room.locked })
      });
      if (data && data.room) syncRoomMeta(data.room);
    } catch (err) {
      if (err && err.status === 401) exitToEntry('已过期');
      else showNotice(errorLabel(err), true);
    }
  });

  els.destroyBtn.addEventListener('click', async function () {
    if (!state.room) return;
    var roomId = state.room.roomId;
    try {
      await api('/api/rooms/' + encodeURIComponent(roomId), { method: 'DELETE' });
    } catch (_) {}
    exitToEntry('已销毁');
  });

  els.leaveBtn.addEventListener('click', async function () {
    if (!state.room) return;
    var roomId = state.room.roomId;
    try {
      await api('/api/rooms/' + encodeURIComponent(roomId) + '/leave', { method: 'POST' });
    } catch (_) {}
    exitToEntry('');
  });

  els.shareBtn.addEventListener('click', openShareModal);
  els.closeModalBtn.addEventListener('click', closeShareModal);
  els.refreshFlashBtn.addEventListener('click', requestFlashCode);
  els.copyLinkBtn.addEventListener('click', function () {
    if (state.shareUrl) {
      copyText(state.shareUrl, els.copyLinkBtn);
    }
  });

  els.shareModal.addEventListener('click', function (e) {
    if (e.target === els.shareModal) {
      closeShareModal();
    }
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && !els.shareModal.hidden) {
      closeShareModal();
    }
  });

  function isCoarseTouchDevice() {
    return Boolean(window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
  }

  els.sendBtn.addEventListener('click', function () {
    sendText(els.textInput.value, true);
  });

  els.textInput.addEventListener('keydown', function (e) {
    if (e.key !== 'Enter') return;
    if (e.isComposing || e.keyCode === 229) return;
    if (e.ctrlKey || e.metaKey) {
      e.preventDefault();
      if (!e.repeat) {
        sendText(els.textInput.value, true);
      }
      return;
    }
    if (e.shiftKey || isCoarseTouchDevice()) {
      return;
    }
    e.preventDefault();
    if (!e.repeat) {
      sendText(els.textInput.value, true);
    }
  });

  els.pasteBtn.addEventListener('click', async function () {
    if (!state.room) return;
    try {
      if (navigator.clipboard && navigator.clipboard.readText) {
        try {
          var text = await navigator.clipboard.readText();
          if (text && text.trim()) {
            await sendText(text);
            return;
          }
        } catch (_) {}
      }
      if (navigator.clipboard && navigator.clipboard.read) {
        var clipItems = await navigator.clipboard.read();
        var files = [];
        for (var i = 0; i < clipItems.length; i += 1) {
          var ci = clipItems[i];
          for (var j = 0; j < ci.types.length; j += 1) {
            var mime = ci.types[j];
            if (mime.indexOf('image/') === 0) {
              var blob = await ci.getType(mime);
              var name = 'paste_' + Date.now() + (extFromMime(mime) || '.png');
              files.push(new File([blob], name, { type: mime }));
            }
          }
        }
        if (files.length > 0) {
          enqueueFiles(files);
          return;
        }
      }
    } catch (_) {
      showNotice('无权限', true);
    }
  });

  els.fileBtn.addEventListener('click', function () {
    els.fileInput.click();
  });

  els.fileInput.addEventListener('change', function () {
    if (els.fileInput.files && els.fileInput.files.length > 0) {
      enqueueFiles(Array.prototype.slice.call(els.fileInput.files));
      els.fileInput.value = '';
    }
  });

  document.addEventListener('paste', function (e) {
    if (!state.room) return;
    var cd = e.clipboardData;
    if (!cd) return;

    var files = [];
    if (cd.items && cd.items.length > 0) {
      for (var i = 0; i < cd.items.length; i += 1) {
        if (cd.items[i].kind === 'file') {
          var f = cd.items[i].getAsFile();
          if (f) {
            if (!f.name) {
              f = new File([f], 'clip_' + Date.now() + (extFromMime(f.type) || ''), { type: f.type });
            }
            files.push(f);
          }
        }
      }
    }
    if (files.length === 0 && cd.files && cd.files.length > 0) {
      files = Array.prototype.slice.call(cd.files);
    }

    if (files.length > 0) {
      e.preventDefault();
      enqueueFiles(files);
      return;
    }

    var text = cd.getData('text/plain');
    if (text && document.activeElement !== els.textInput) {
      e.preventDefault();
      sendText(text);
    }
  });

  var dragDepth = 0;
  document.addEventListener('dragenter', function (e) {
    if (!state.room) return;
    if (e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types || [], 'Files') !== -1) {
      dragDepth += 1;
      els.composer.classList.add('is-dragover');
    }
  });

  document.addEventListener('dragover', function (e) {
    if (!state.room) return;
    e.preventDefault();
  });

  document.addEventListener('dragleave', function () {
    if (!state.room) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) {
      els.composer.classList.remove('is-dragover');
    }
  });

  document.addEventListener('drop', function (e) {
    if (!state.room) return;
    e.preventDefault();
    dragDepth = 0;
    els.composer.classList.remove('is-dragover');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      enqueueFiles(Array.prototype.slice.call(e.dataTransfer.files));
    }
  });

  window.addEventListener('beforeunload', function () {
    clearAllItemResources();
    closeWs();
  });

  async function boot() {
    initServiceWorker();
    var hash = String(location.hash || '');
    var keyMatch = /^#k=([A-Za-z0-9_-]{43})$/.exec(hash);
    var flashMatch = /^#f=(\d{4})$/.exec(hash);

    if (keyMatch || flashMatch) {
      history.replaceState(null, '', '/');
    }

    if (keyMatch) {
      try {
        var seed = C().base64UrlToSeed(keyMatch[1]);
        var keys = await C().deriveKeysFromSeed(seed);
        var kData = await api('/api/rooms/join', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode: 'key', authToken: keys.authToken })
        });
        await enterRoom(kData, seed, keys.roomKey);
        return;
      } catch (err) {
        showNotice(errorLabel(err), true);
        return;
      }
    }

    if (flashMatch) {
      try {
        await joinViaFlashCode(flashMatch[1]);
        return;
      } catch (err) {
        showNotice(errorLabel(err), true);
        return;
      }
    }

    try {
      var session = await api('/api/session');
      if (session && session.authenticated && session.room) {
        var cachedSeed = loadTabSeed(session.room.roomId);
        if (!cachedSeed) {
          try {
            await api('/api/rooms/' + encodeURIComponent(session.room.roomId) + '/leave', { method: 'POST' });
          } catch (_) {}
          return;
        }
        var sKeys = await C().deriveKeysFromSeed(cachedSeed);
        await enterRoom(session, cachedSeed, sKeys.roomKey);
      }
    } catch (_) {}
  }

  boot();
})();
