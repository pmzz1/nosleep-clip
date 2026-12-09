'use strict';

var RETRY_DELAYS_MS = [500, 1500, 3000, 5000];
var WINDOW_CONCURRENCY = 4;
var downloads = new Map();
var enc = new TextEncoder();

self.addEventListener('install', function () {
  self.skipWaiting();
});

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

function buildContentDisposition(filename) {
  var raw = String(filename || 'download.bin').replace(/[\r\n]/g, ' ');
  var asciiFallback = raw.replace(/[^\x20-\x7E]/g, '_').replace(/["\\]/g, '_');
  if (!asciiFallback) asciiFallback = 'download.bin';
  var utf8Encoded = encodeURIComponent(raw).replace(/['()*]/g, function (c) {
    return '%' + c.charCodeAt(0).toString(16).toUpperCase();
  });
  return 'attachment; filename="' + asciiFallback + '"; filename*=UTF-8\'\'' + utf8Encoded;
}

function buildChunkIvAndAad(noncePrefix, roomId, chunkIndex, totalChunks) {
  var iv = new Uint8Array(12);
  iv.set(noncePrefix, 0);
  var dv = new DataView(iv.buffer, iv.byteOffset, iv.byteLength);
  dv.setUint32(8, chunkIndex >>> 0, false);
  var isLast = chunkIndex === totalChunks - 1 ? 1 : 0;
  var aad = enc.encode('nosleep-clip:fchunk:v2:' + roomId + ':' + chunkIndex + ':' + totalChunks + ':' + isLast);
  return { iv: iv, aad: aad };
}

function wipeEntry(dlId, entry) {
  if (!entry) return;
  entry.activeControllers.forEach(function (ctrl) {
    try {
      ctrl.abort();
    } catch (_) {}
  });
  entry.activeControllers.clear();
  if (entry.noncePrefix instanceof Uint8Array) {
    entry.noncePrefix.fill(0);
  }
  entry.fileKey = null;
  downloads.delete(dlId);
}

async function pruneOrphanEntries() {
  if (downloads.size === 0) return;
  var clientsList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
  var liveClientIds = new Set(
    clientsList.map(function (c) {
      return c.id;
    })
  );
  var now = Date.now();
  downloads.forEach(function (entry, dlId) {
    if (entry.activeControllers.size > 0) return;
    if (entry.clientId && !liveClientIds.has(entry.clientId) && now - entry.createdAt > 15000) {
      wipeEntry(dlId, entry);
    } else if (now - entry.createdAt > 24 * 3600 * 1000) {
      wipeEntry(dlId, entry);
    }
  });
}

async function notifyClient(clientId, message) {
  if (!clientId) return;
  try {
    var client = await self.clients.get(clientId);
    if (client) {
      client.postMessage(message);
    }
  } catch (_) {}
}

async function fetchAndDecryptChunk(entry, idx, signal) {
  var fileUrl =
    '/api/rooms/' +
    encodeURIComponent(entry.roomId) +
    '/files/' +
    encodeURIComponent(entry.itemId);
  var start = idx * entry.encChunkSize;
  var end = (idx < entry.totalChunks - 1 ? start + entry.encChunkSize : entry.totalEncBytes) - 1;
  var attempt = 0;

  while (true) {
    if (signal.aborted) {
      var abortErr = new Error('Download aborted');
      abortErr.name = 'AbortError';
      throw abortErr;
    }
    try {
      var res = await fetch(fileUrl, {
        credentials: 'same-origin',
        headers: { Range: 'bytes=' + start + '-' + end },
        signal: signal
      });
      if (!res.ok) {
        var httpErr = new Error('HTTP ' + res.status);
        httpErr.status = res.status;
        httpErr.retryable = res.status >= 500 || res.status === 408 || res.status === 429;
        throw httpErr;
      }
      var encBuf = await res.arrayBuffer();
      var params = buildChunkIvAndAad(entry.noncePrefix, entry.roomId, idx, entry.totalChunks);
      var ptBuf = await self.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: params.iv, additionalData: params.aad },
        entry.fileKey,
        new Uint8Array(encBuf)
      );
      return new Uint8Array(ptBuf);
    } catch (err) {
      if (signal.aborted || (err && err.name === 'AbortError')) {
        throw err;
      }
      var canRetry = Boolean(err && (err.retryable || err.name === 'TypeError'));
      if (canRetry && attempt < RETRY_DELAYS_MS.length) {
        var waitMs = RETRY_DELAYS_MS[attempt];
        attempt += 1;
        await new Promise(function (resolve) {
          setTimeout(resolve, waitMs);
        });
        continue;
      }
      throw err;
    }
  }
}

self.addEventListener('message', function (event) {
  var data = event.data;
  if (!data || typeof data !== 'object') return;
  var replyPort = event.ports && event.ports[0];
  var senderId = (event.source && event.source.id) || '';

  if (data.type === 'keepalive') {
    if (replyPort) replyPort.postMessage({ ok: true });
    return;
  }

  if (data.type === 'wipe_room' && data.roomId) {
    downloads.forEach(function (entry, dlId) {
      if (entry.roomId === data.roomId) {
        wipeEntry(dlId, entry);
      }
    });
    if (replyPort) replyPort.postMessage({ ok: true });
    return;
  }

  if (data.type === 'register_download' && data.entry) {
    var src = data.entry;
    // Reuse existing descriptor for same client + room + item so browser Resume keeps working
    var existingId = null;
    downloads.forEach(function (val, key) {
      if (val.clientId === senderId && val.roomId === src.roomId && val.itemId === src.itemId) {
        existingId = key;
      }
    });

    var dlId = existingId || self.crypto.randomUUID();
    if (!existingId) {
      downloads.set(dlId, {
        dlId: dlId,
        clientId: senderId,
        roomId: String(src.roomId),
        itemId: String(src.itemId),
        filename: String(src.filename || 'file'),
        mimeType: String(src.mimeType || 'application/octet-stream'),
        origSize: Number(src.origSize) || 0,
        plainChunkSize: Number(src.plainChunkSize) || 1048576,
        encChunkSize: Number(src.encChunkSize) || (1048576 + 16),
        totalChunks: Math.max(1, Number(src.totalChunks) || 1),
        totalEncBytes: Number(src.totalEncBytes) || 16,
        fileKey: src.fileKey,
        noncePrefix: new Uint8Array(src.noncePrefix),
        createdAt: Date.now(),
        activeControllers: new Set()
      });
    } else {
      downloads.get(dlId).createdAt = Date.now();
    }

    pruneOrphanEntries().catch(function () {});

    var safePathName = encodeURIComponent(String(src.filename || 'file').replace(/[\\/]/g, '_'));
    if (replyPort) {
      replyPort.postMessage({
        ok: true,
        dlId: dlId,
        url: '/sw-dl/' + encodeURIComponent(dlId) + '/' + safePathName
      });
    }
  }
});

function handleStreamDownload(event, dlId, req) {
  var entry = downloads.get(dlId);
  if (!entry || !entry.fileKey) {
    return new Response('Download link expired', { status: 404 });
  }

  var origSize = entry.origSize;
  var etag = '"' + entry.itemId + '"';
  var baseHeaders = {
    'Content-Type': 'application/octet-stream',
    'Content-Disposition': buildContentDisposition(entry.filename),
    'Accept-Ranges': 'bytes',
    'ETag': etag,
    'Cache-Control': 'private, no-cache',
    'X-Content-Type-Options': 'nosniff'
  };

  if (req.method === 'HEAD') {
    baseHeaders['Content-Length'] = String(origSize);
    return new Response(null, { status: 200, headers: baseHeaders });
  }

  // Handle 0-byte empty file cleanly after authenticating its 16-byte GCM tag
  if (origSize === 0) {
    var zeroCtrl = new AbortController();
    entry.activeControllers.add(zeroCtrl);
    var doneZero;
    var zeroLifetime = new Promise(function (r) {
      doneZero = r;
    });
    event.waitUntil(zeroLifetime);

    var zeroStream = new ReadableStream({
      async start(controller) {
        try {
          await fetchAndDecryptChunk(entry, 0, zeroCtrl.signal);
          controller.close();
          notifyClient(entry.clientId, { type: 'sw_dl_state', itemId: entry.itemId, state: 'done', pct: 100 });
        } catch (err) {
          controller.error(err);
          notifyClient(entry.clientId, { type: 'sw_dl_state', itemId: entry.itemId, state: 'error' });
        } finally {
          entry.activeControllers.delete(zeroCtrl);
          doneZero();
        }
      },
      cancel() {
        zeroCtrl.abort();
        entry.activeControllers.delete(zeroCtrl);
        doneZero();
      }
    });
    baseHeaders['Content-Length'] = '0';
    return new Response(zeroStream, { status: 200, headers: baseHeaders });
  }

  // Parse optional HTTP Range header for native browser Pause / Resume
  var rangeStart = 0;
  var rangeEnd = origSize - 1;
  var statusCode = 200;

  var rangeHdr = req.headers.get('range');
  var ifRange = req.headers.get('if-range');
  var rangeAllowed = !ifRange || ifRange.trim() === etag;

  if (rangeHdr && rangeAllowed) {
    var m = /^bytes=(\d+)-(\d*)$/.exec(rangeHdr.trim());
    if (!m) {
      return new Response(null, {
        status: 416,
        headers: { 'Content-Range': 'bytes */' + origSize }
      });
    }
    rangeStart = Number.parseInt(m[1], 10);
    rangeEnd = m[2] ? Number.parseInt(m[2], 10) : origSize - 1;
    if (
      !Number.isInteger(rangeStart) ||
      !Number.isInteger(rangeEnd) ||
      rangeStart > rangeEnd ||
      rangeEnd >= origSize
    ) {
      return new Response(null, {
        status: 416,
        headers: { 'Content-Range': 'bytes */' + origSize }
      });
    }
    statusCode = 206;
    baseHeaders['Content-Range'] = 'bytes ' + rangeStart + '-' + rangeEnd + '/' + origSize;
  }

  var contentLength = rangeEnd - rangeStart + 1;
  baseHeaders['Content-Length'] = String(contentLength);

  var plainChunkSize = entry.plainChunkSize;
  var firstChunk = Math.floor(rangeStart / plainChunkSize);
  var lastChunk = Math.floor(rangeEnd / plainChunkSize);

  var abortCtrl = new AbortController();
  entry.activeControllers.add(abortCtrl);

  var resolveLifetime;
  var lifetimePromise = new Promise(function (resolve) {
    resolveLifetime = resolve;
  });
  event.waitUntil(lifetimePromise);

  var inFlight = new Map();
  var nextFetch = firstChunk;
  var nextEmit = firstChunk;
  var cleaned = false;
  var lastReportMs = 0;

  function cleanupStream() {
    if (cleaned) return;
    cleaned = true;
    inFlight.forEach(function (p) {
      p.catch(function () {});
    });
    inFlight.clear();
    entry.activeControllers.delete(abortCtrl);
    resolveLifetime();
  }

  function fillPrefetchWindow() {
    while (!cleaned && nextFetch <= lastChunk && inFlight.size < WINDOW_CONCURRENCY) {
      var idx = nextFetch;
      nextFetch += 1;
      inFlight.set(idx, fetchAndDecryptChunk(entry, idx, abortCtrl.signal));
    }
  }

  var stream = new ReadableStream({
    start: function () {
      fillPrefetchWindow();
      var startPct = Math.round((rangeStart / origSize) * 100);
      notifyClient(entry.clientId, {
        type: 'sw_dl_state',
        itemId: entry.itemId,
        state: 'progress',
        pct: startPct
      });
    },
    pull: async function (controller) {
      if (nextEmit > lastChunk) {
        controller.close();
        cleanupStream();
        notifyClient(entry.clientId, {
          type: 'sw_dl_state',
          itemId: entry.itemId,
          state: 'done',
          pct: 100
        });
        return;
      }

      fillPrefetchWindow();
      var idx = nextEmit;
      nextEmit += 1;
      var chunkPromise = inFlight.get(idx);
      inFlight.delete(idx);

      try {
        var plainBytes = await chunkPromise;
        fillPrefetchWindow();

        var chunkGlobalStart = idx * plainChunkSize;
        var sliceStart = idx === firstChunk ? rangeStart - chunkGlobalStart : 0;
        var sliceEnd = idx === lastChunk ? rangeEnd - chunkGlobalStart + 1 : plainBytes.byteLength;
        var outSlice =
          sliceStart === 0 && sliceEnd === plainBytes.byteLength
            ? plainBytes
            : plainBytes.subarray(sliceStart, sliceEnd);

        controller.enqueue(outSlice);

        var writtenEnd = Math.min(origSize, chunkGlobalStart + sliceEnd);
        var now = Date.now();
        if (idx === lastChunk || now - lastReportMs >= 180) {
          lastReportMs = now;
          notifyClient(entry.clientId, {
            type: 'sw_dl_state',
            itemId: entry.itemId,
            state: idx === lastChunk ? 'done' : 'progress',
            pct: Math.round((writtenEnd / origSize) * 100)
          });
        }

        if (nextEmit > lastChunk) {
          controller.close();
          cleanupStream();
        }
      } catch (err) {
        try {
          abortCtrl.abort();
        } catch (_) {}
        cleanupStream();
        controller.error(err);
        notifyClient(entry.clientId, {
          type: 'sw_dl_state',
          itemId: entry.itemId,
          state: 'error'
        });
      }
    },
    cancel: function () {
      try {
        abortCtrl.abort();
      } catch (_) {}
      cleanupStream();
      notifyClient(entry.clientId, {
        type: 'sw_dl_state',
        itemId: entry.itemId,
        state: 'cancelled'
      });
    }
  });

  return new Response(stream, {
    status: statusCode,
    headers: baseHeaders
  });
}

self.addEventListener('fetch', function (event) {
  var url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;

  if (url.pathname === '/sw-keepalive') {
    event.respondWith(
      new Response('ok', {
        status: 200,
        headers: { 'Cache-Control': 'no-store', 'Content-Type': 'text/plain' }
      })
    );
    return;
  }

  if (url.pathname.indexOf('/sw-dl/') === 0) {
    var parts = url.pathname.slice(7).split('/');
    var dlId = '';
    try {
      dlId = decodeURIComponent(parts[0] || '');
    } catch (_) {
      dlId = '';
    }
    if (!dlId) {
      event.respondWith(new Response('Bad download path', { status: 400 }));
      return;
    }
    event.respondWith(handleStreamDownload(event, dlId, event.request));
  }
});
