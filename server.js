import express from "express";
import crypto from "crypto";
import dgram from "dgram";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";
import {
  buildCentralDirectoryAndEnd,
  buildDataDescriptor,
  buildLocalFileHeader,
  crc32Update,
  planZip64Archive,
  sanitizeZipPath,
} from "./zip64.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";
const QR_JS_PATH = path.join(__dirname, "node_modules", "qrcode-generator", "dist", "qrcode.js");

const MAX_FILE_BYTES = 100 * 1024 * 1024 * 1024; // 100 GB per file
const MAX_TOTAL_BYTES = 250 * 1024 * 1024 * 1024; // 250 GB per session
const MAX_FILES_PER_SESSION = 10_000;
const SESSION_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours
const TRANSFER_FIRST_CHUNK_TIMEOUT_MS = 30_000;
const TRANSFER_IDLE_TIMEOUT_MS = 60_000;
const WINDOW_SIZE = 6; // max buffered chunks per active transfer (<= 24 MB at 4 MB chunks)
const SPEED_WINDOW_MS = 4_000;

const SID_RE = /^[A-Za-z0-9_-]+$/;
const TID_RE = /^[A-Za-z0-9_-]+$/;

const sessions = new Map();
const transfers = new Map();

function human(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = Math.max(0, Number(n) || 0);
  for (let i = 0; i < units.length; i++) {
    if (value < 1024 || i === units.length - 1) {
      return i === 0 ? `${Math.round(value)} ${units[i]}` : `${value.toFixed(1)} ${units[i]}`;
    }
    value /= 1024;
  }
  return `${n} B`;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeBaseName(name) {
  const cleaned = path.basename(String(name || "file")).replace(/[\r\n\0]/g, "").trim();
  return cleaned || "file";
}

function safeCompareToken(expected, provided) {
  if (typeof expected !== "string" || typeof provided !== "string") return false;
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(provided, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function chooseChunkSize(length) {
  if (length <= 0) return 0;
  if (length <= 2 * 1024 * 1024) return length;
  if (length <= 16 * 1024 * 1024) return 2 * 1024 * 1024;
  return 4 * 1024 * 1024; // stays well under reverse-proxy body limits with 4x parallel pipelining
}

const VIRTUAL_IFACE_RE =
  /wsl|hyper-v|vethernet|virtualbox|vbox|vmware|docker|tailscale|zerotier|bluetooth|hamachi|loopback|isatap|teredo|tun\d|tap\d/i;

function isPrivateIpv4(ip) {
  if (!ip) return false;
  if (ip.startsWith("192.168.")) return true;
  if (ip.startsWith("10.")) return true;
  const m = ip.match(/^172\.(\d+)\./);
  if (m) {
    const oct = Number(m[1]);
    return oct >= 16 && oct <= 31;
  }
  return false;
}

function getCandidateLanIps() {
  const nets = os.networkInterfaces();
  const candidates = [];
  for (const name of Object.keys(nets)) {
    const isVirtual = VIRTUAL_IFACE_RE.test(name);
    const isWifi = /wi-?fi|wlan|wireless/i.test(name);
    const isEth = /eth|en\d|ethernet/i.test(name);
    for (const net of nets[name] || []) {
      if (net.family !== "IPv4" || net.internal) continue;
      if (net.address.startsWith("169.254.")) continue; // skip unreachable APIPA link-local
      let score = 0;
      if (isVirtual) score -= 100;
      if (isPrivateIpv4(net.address)) score += 50;
      if (isWifi) score += 30;
      else if (isEth) score += 15;
      if (net.address.startsWith("192.168.137.")) score += 20; // Windows Mobile Hotspot
      candidates.push({ address: net.address, name, score });
    }
  }
  candidates.sort((a, b) => b.score - a.score);
  const seen = new Set();
  const unique = [];
  for (const c of candidates) {
    if (!seen.has(c.address)) {
      seen.add(c.address);
      unique.push(c);
    }
  }
  return unique;
}

let cachedRouteIp = null;
function probeRouteIp() {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (ip) => {
      if (settled) return;
      settled = true;
      resolve(ip);
    };
    try {
      const sock = dgram.createSocket("udp4");
      sock.once("error", () => {
        try { sock.close(); } catch {}
        finish(null);
      });
      sock.connect(80, "8.8.8.8", () => {
        try {
          const addr = sock.address();
          const ip = addr && typeof addr === "object" ? addr.address : null;
          sock.close();
          if (ip && !ip.startsWith("127.") && !ip.startsWith("169.254.")) {
            cachedRouteIp = ip;
            finish(ip);
            return;
          }
        } catch {}
        finish(null);
      });
      setTimeout(() => {
        try { sock.close(); } catch {}
        finish(null);
      }, 200).unref();
    } catch {
      finish(null);
    }
  });
}

function getLanIp() {
  const candidates = getCandidateLanIps();
  if (cachedRouteIp && !cachedRouteIp.startsWith("169.254.")) {
    const match = candidates.find((c) => c.address === cachedRouteIp);
    if (match && match.score >= 0) return cachedRouteIp;
  }
  return candidates.length > 0 ? candidates[0].address : null;
}

function baseUrl(req) {
  const protoHeader = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim();
  const forwardedHost = String(req.headers["x-forwarded-host"] || "").split(",")[0].trim();
  const hostHeader = forwardedHost || String(req.headers.host || "").split(",")[0].trim();
  const proto = protoHeader || req.protocol || "http";
  if (!hostHeader) {
    const ip = getLanIp();
    return `http://${ip || "localhost"}:${PORT}`;
  }
  if (!forwardedHost && /^(localhost|127\.0\.0\.1|\[::1\])(?::(\d+))?$/i.test(hostHeader)) {
    const match = hostHeader.match(/:(\d+)$/);
    const portPart = match ? match[1] : String(PORT);
    const ip = getLanIp();
    if (ip) return `${proto}://${ip}:${portPart}`;
  }
  return `${proto}://${hostHeader}`;
}

function getAlternateLanUrls(req, sid) {
  const forwardedHost = String(req.headers["x-forwarded-host"] || "").split(",")[0].trim();
  if (forwardedHost) return [];
  const hostHeader = String(req.headers.host || "").split(",")[0].trim();
  if (!/^(localhost|127\.0\.0\.1|\[::1\])(?::(\d+))?$/i.test(hostHeader)) return [];
  const match = hostHeader.match(/:(\d+)$/);
  const portPart = match ? match[1] : String(PORT);
  const proto = String(req.headers["x-forwarded-proto"] || req.protocol || "http").split(",")[0].trim();
  const list = getCandidateLanIps();
  return list.map((c) => ({
    label: `${c.name} (${c.address})`,
    url: `${proto}://${c.address}:${portPart}/r/${sid}`,
  }));
}

function contentDisposition(filename) {
  const safe = safeBaseName(filename);
  const ascii = safe.replace(/[^\x20-\x7E]/g, "").replace(/["\\]/g, "") || "file";
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(safe)}`;
}

function recordSpeedSample(session, bytes) {
  if (bytes <= 0) return;
  const now = Date.now();
  session.t = now;
  session.speedSamples.push({ t: now, b: bytes });
  const cutoff = now - SPEED_WINDOW_MS;
  while (session.speedSamples.length > 0 && session.speedSamples[0].t < cutoff) {
    session.speedSamples.shift();
  }
  const inst = computeRawSpeed(session, now);
  if (inst > 0) {
    session.ewmaSpeed = session.ewmaSpeed > 0 ? session.ewmaSpeed * 0.65 + inst * 0.35 : inst;
  }
}

function computeRawSpeed(session, now = Date.now()) {
  const cutoff = now - SPEED_WINDOW_MS;
  while (session.speedSamples.length > 0 && session.speedSamples[0].t < cutoff) {
    session.speedSamples.shift();
  }
  if (session.speedSamples.length === 0) return 0;
  let sum = 0;
  for (const s of session.speedSamples) sum += s.b;
  const oldest = session.speedSamples[0].t;
  const spanMs = Math.max(250, now - oldest);
  return (sum / spanMs) * 1000;
}

function getLiveStats(session) {
  const now = Date.now();
  const activeCount = session.activeTransfers.size;
  const rawSpeed = computeRawSpeed(session, now);
  const speedBps = activeCount > 0 ? Math.round(rawSpeed > 0 ? session.ewmaSpeed * 0.4 + rawSpeed * 0.6 : session.ewmaSpeed) : 0;
  let totalSent = 0;
  let completedFiles = 0;
  for (const f of session.files) {
    totalSent += Math.min(f.size, f.sent);
    if (f.sent >= f.size) completedFiles++;
  }
  const remaining = Math.max(0, session.totalSize - totalSent);
  const etaSeconds =
    activeCount > 0 && speedBps > 1024 && remaining > 0 ? Math.ceil(remaining / speedBps) : null;

  return {
    totalSize: session.totalSize,
    totalSent,
    speedBps,
    etaSeconds,
    activeCount,
    completedFiles,
    cancelled: Boolean(session.cancelledAt && activeCount === 0 && totalSent < session.totalSize),
    senderConnected: Boolean(session.sse && !session.sse.writableEnded),
  };
}

function sendSseEvent(session, event, payload) {
  if (!session.sse || session.sse.writableEnded) return false;
  try {
    session.sse.write(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
    return true;
  } catch {
    return false;
  }
}

function publicSessionInfo(req, sid) {
  const s = sessions.get(sid);
  const stats = getLiveStats(s);
  const origin = baseUrl(req);
  const isTruncatedList = s.files.length > 250;
  return {
    id: sid,
    url: `${origin}/r/${sid}`,
    zipUrl: `${origin}/zip/${sid}`,
    lanUrls: getAlternateLanUrls(req, sid),
    folderName: s.folderName,
    isFolder: s.isFolder,
    fileCount: s.files.length,
    ...stats,
    truncated: isTruncatedList,
    files: s.files.slice(0, 250).map((f, i) => ({
      index: i,
      name: f.name,
      relPath: f.relPath,
      size: f.size,
      sent: Math.min(f.size, f.sent),
    })),
  };
}

function wakeWaiters(t) {
  while (t.waiters.length > 0) {
    const fn = t.waiters.shift();
    fn();
  }
}

function destroyTransfer(tid, reason = "cancelled") {
  const t = transfers.get(tid);
  if (!t) return;
  if (t.done) return;
  t.done = true;
  t.error = t.error || reason;
  clearTimeout(t.idleTimer);
  t.chunks.clear();
  transfers.delete(tid);
  t.session.activeTransfers.delete(tid);
  if (t.session.activeTransfers.size === 0) {
    t.session.ewmaSpeed = 0;
  }
  sendSseEvent(t.session, "transfer_cancel", { tid });
  wakeWaiters(t);
}

function createPullTransfer(session, fileIndex, start, end) {
  const tid = crypto.randomBytes(8).toString("base64url");
  const length = end - start + 1;
  const chunkSize = chooseChunkSize(length);
  const totalChunks = length > 0 ? Math.ceil(length / chunkSize) : 0;

  const t = {
    tid,
    session,
    fileIndex,
    start,
    end,
    length,
    chunkSize,
    totalChunks,
    nextSeq: 0,
    bytesEmitted: 0,
    chunks: new Map(),
    waiters: [],
    done: false,
    error: null,
    idleTimer: null,
  };

  const resetIdleTimer = (ms) => {
    clearTimeout(t.idleTimer);
    t.idleTimer = setTimeout(() => {
      if (!t.done) {
        t.error = "Sender stopped responding.";
        t.done = true;
        t.chunks.clear();
        transfers.delete(tid);
        session.activeTransfers.delete(tid);
        sendSseEvent(session, "transfer_cancel", { tid });
        wakeWaiters(t);
      }
    }, ms);
  };
  t.resetIdleTimer = resetIdleTimer;

  transfers.set(tid, t);
  session.activeTransfers.add(tid);
  session.cancelledAt = null;

  const delivered = sendSseEvent(session, "transfer_start", {
    tid,
    fileIndex,
    start,
    end,
    chunkSize,
    totalChunks,
  });

  if (!delivered) {
    destroyTransfer(tid, "Sender is offline.");
    return t;
  }

  resetIdleTimer(TRANSFER_FIRST_CHUNK_TIMEOUT_MS);
  return t;
}

async function waitForChunk(t) {
  while (!t.done && !t.chunks.has(t.nextSeq)) {
    await new Promise((resolve) => t.waiters.push(resolve));
  }
}

async function writeWithBackpressure(res, buf) {
  if (res.writableEnded || res.destroyed) return false;
  if (!res.write(buf)) {
    await new Promise((resolve) => {
      const done = () => {
        res.off("drain", done);
        res.off("close", done);
        res.off("error", done);
        resolve();
      };
      res.once("drain", done);
      res.once("close", done);
      res.once("error", done);
    });
  }
  return !(res.writableEnded || res.destroyed);
}

async function pipeFileRangeFromSender(req, res, session, fileIndex, start, end, onChunk) {
  const f = session.files[fileIndex];
  if (end < start || f.size === 0) {
    f.sent = f.size;
    return true;
  }

  if (!session.sse || session.sse.writableEnded) {
    throw new Error("Sender disconnected. Keep the sender tab open while downloading.");
  }

  const t = createPullTransfer(session, fileIndex, start, end);
  if (t.done && t.error) {
    throw new Error(t.error);
  }

  let clientClosed = false;
  const onClose = () => {
    clientClosed = true;
    destroyTransfer(t.tid, "Receiver closed connection.");
  };
  res.once("close", onClose);

  try {
    while (!clientClosed && t.nextSeq < t.totalChunks) {
      await waitForChunk(t);
      if (clientClosed || res.destroyed || res.writableEnded) {
        return false;
      }
      if (t.done && !t.chunks.has(t.nextSeq)) {
        throw new Error(t.error || "Transfer interrupted.");
      }

      const buf = t.chunks.get(t.nextSeq);
      t.chunks.delete(t.nextSeq);
      t.nextSeq++;
      t.bytesEmitted += buf.length;
      t.resetIdleTimer(TRANSFER_IDLE_TIMEOUT_MS);

      const newPos = start + t.bytesEmitted;
      if (newPos > f.sent || start === 0) {
        f.sent = Math.min(f.size, Math.max(f.sent, newPos));
      }
      recordSpeedSample(session, buf.length);

      if (onChunk) onChunk(buf);

      const ok = await writeWithBackpressure(res, buf);
      wakeWaiters(t);
      if (!ok) return false;
    }

    if (t.nextSeq >= t.totalChunks) {
      if (end >= f.size - 1) {
        f.sent = f.size;
      }
      destroyTransfer(t.tid, "completed");
      return true;
    }
    return false;
  } finally {
    res.off("close", onClose);
    if (!t.done) destroyTransfer(t.tid, "finished");
  }
}

function buildReceivePage(sid, session, origin) {
  const isSingleFolder = session.isFolder && session.folderName;
  const title = isSingleFolder
    ? session.folderName
    : `${session.files.length} files`;
  const zipLabel = isSingleFolder
    ? `Download folder as ZIP (${human(session.totalSize)})`
    : `Download all as ZIP (${human(session.totalSize)})`;

  const displayFiles = session.files.slice(0, 300);
  const itemsHtml = displayFiles
    .map(
      (f, i) =>
        `<a class="b" href="/f/${sid}/${i}" data-idx="${i}">
          <span class="n">${escapeHtml(f.relPath)}</span>
          <small id="fs-${i}">${human(f.size)}</small>
        </a>`
    )
    .join("");

  const extraNotice =
    session.files.length > 300
      ? `<p class="hint">Showing first 300 of ${session.files.length.toLocaleString()} files. Use ZIP download to grab every file at once.</p>`
      : "";

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)} — FlashDrop</title>
<style>
:root{--bg:#F2F4F0;--ink:#101814;--mute:#6B7670;--line:#D5DAD3;--acc:#1F6BFF;--card:#fff;--ok:#12805C;--warn:#B45309}
@media (prefers-color-scheme:dark){:root{--bg:#12161A;--ink:#EEF2EE;--mute:#8E9A94;--line:#2A322E;--card:#1B2126;--ok:#34D399;--warn:#F59E0B}}
*{box-sizing:border-box}
body{font-family:"Segoe UI Variable Display","Segoe UI",system-ui,sans-serif;margin:0;padding:24px;background:var(--bg);color:var(--ink)}
main{max-width:560px;margin:0 auto}
h1{font-size:26px;font-weight:800;letter-spacing:-.03em;margin:0 0 6px;word-break:break-word}
.meta{color:var(--mute);font-size:14px;margin:0 0 18px}
.stats{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px 16px;margin-bottom:16px;display:none}
.stats.on{display:block}
.stats-top{display:flex;justify-content:space-between;align-items:baseline;gap:12px;margin-bottom:8px;font-size:14px}
.stats-top strong{font-size:16px;color:var(--acc);font-variant-numeric:tabular-nums}
.stats-sub{display:flex;justify-content:space-between;font-size:13px;color:var(--mute);font-variant-numeric:tabular-nums;margin-top:6px}
.bar{height:7px;background:var(--line);border-radius:4px;overflow:hidden}
.bar i{display:block;height:100%;width:0;background:var(--acc);transition:width .25s}
.offline{background:var(--card);border:1px solid var(--warn);color:var(--warn);padding:12px 14px;border-radius:14px;font-size:14px;margin-bottom:14px;display:none}
.offline.on{display:block}
.btn{display:block;width:100%;text-align:center;padding:16px;border:0;border-radius:14px;background:var(--acc);color:#fff;font:600 16px inherit;font-family:inherit;text-decoration:none;cursor:pointer;margin-bottom:10px}
.btn.sec{background:transparent;color:var(--ink);border:1.5px solid var(--line)}
.btn.cancel{background:transparent;color:#D93025;border:1.5px solid #D93025;padding:11px;margin:10px 0 0;display:none}
.btn.cancel.on{display:block}
.list{margin-top:14px}
a.b{display:block;padding:14px 16px;margin:8px 0;border-radius:14px;background:var(--card);color:var(--ink);text-decoration:none;border:1px solid var(--line);word-break:break-word}
a.b .n{display:block;font-weight:600;font-size:15px}
a.b small{display:block;color:var(--mute);margin-top:4px;font-size:13px;font-variant-numeric:tabular-nums}
.hint{color:var(--mute);font-size:13px;text-align:center;margin:12px 0}
</style></head>
<body>
<main>
  <h1>${escapeHtml(title)}</h1>
  <p class="meta">${session.files.length.toLocaleString()} ${session.files.length === 1 ? "file" : "files"} · ${human(session.totalSize)}</p>
  <div id="off" class="offline">Sender tab appears offline. Reopen the sender page to continue downloading.</div>
  <div id="stats" class="stats">
    <div class="stats-top"><strong id="spd">0 B/s</strong><span id="eta">Waiting…</span></div>
    <div class="bar"><i id="prog"></i></div>
    <div class="stats-sub"><span id="sent">0 B / ${human(session.totalSize)}</span><span id="pct">0%</span></div>
    <button id="cancelBtn" class="btn cancel" type="button" onclick="cancelTransfer()">Cancel transfer</button>
  </div>
  <a class="btn" href="/zip/${sid}" download>${escapeHtml(zipLabel)}</a>
  <button class="btn sec" type="button" onclick="downloadAll()">Download files individually</button>
  <div class="list">${itemsHtml}</div>
  ${extraNotice}
</main>
<script>
const fmt=n=>{const u=['B','KB','MB','GB','TB'];let i=0;n=Math.max(0,n||0);while(n>=1024&&i<4){n/=1024;i++}return (i?n.toFixed(1):Math.round(n))+' '+u[i]};
const fmtEta=s=>{if(s==null||!isFinite(s))return 'Calculating…';if(s<1)return 'Almost done';const h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sec=Math.floor(s%60);if(h>0)return h+'h '+m+'m left';if(m>0)return m+'m '+sec+'s left';return sec+'s left'};
const links=[...document.querySelectorAll('a.b')];
let dlTimers=[];
function downloadAll(){
  dlTimers.forEach(t=>clearTimeout(t));
  dlTimers=links.map((a,i)=>setTimeout(()=>{const x=document.createElement('a');x.href=a.href;x.download='';document.body.appendChild(x);x.click();x.remove()},i*850));
}
async function cancelTransfer(){
  dlTimers.forEach(t=>clearTimeout(t));
  dlTimers=[];
  const btn=document.getElementById('cancelBtn');
  btn.disabled=true;
  btn.textContent='Cancelling…';
  try{
    await fetch('/api/session/${sid}/cancel',{method:'POST'});
  }finally{
    btn.disabled=false;
    btn.textContent='Cancel transfer';
    poll();
  }
}
async function poll(){
  try{
    const r=await fetch('/api/status/${sid}',{cache:'no-store'});
    if(!r.ok)return;
    const d=await r.json();
    document.getElementById('off').classList.toggle('on',!d.senderConnected);
    const active=d.activeCount>0||d.totalSent>0;
    document.getElementById('stats').classList.toggle('on',active);
    document.getElementById('cancelBtn').classList.toggle('on',d.activeCount>0);
    if(active){
      const pc=d.totalSize?Math.min(100,d.totalSent/d.totalSize*100):100;
      document.getElementById('prog').style.width=pc.toFixed(2)+'%';
      document.getElementById('pct').textContent=pc.toFixed(pc<10&&pc>0?1:0)+'%';
      document.getElementById('sent').textContent=fmt(d.totalSent)+' / '+fmt(d.totalSize);
      document.getElementById('spd').textContent=d.activeCount>0?fmt(d.speedBps)+'/s':(pc>=100?'Completed':(d.cancelled?'Cancelled':'Idle'));
      document.getElementById('eta').textContent=d.activeCount>0?fmtEta(d.etaSeconds):(pc>=100?'All received':(d.cancelled?'Stopped':'Ready'));
    }
    if(Array.isArray(d.files)){
      for(const f of d.files){
        const el=document.getElementById('fs-'+f.index);
        if(!el)continue;
        const pc=f.size?Math.min(100,f.sent/f.size*100):100;
        el.textContent=f.sent>0?(pc>=100?'Received · '+fmt(f.size):fmt(f.sent)+' / '+fmt(f.size)+' ('+Math.round(pc)+'%)') : fmt(f.size);
      }
    }
  }catch{}
}
poll();
setInterval(poll,450);
</script>
</body></html>`;
}

function cleanupExpired() {
  const now = Date.now();
  for (const [sid, s] of sessions.entries()) {
    if (now - s.t > SESSION_TTL_MS && s.activeTransfers.size === 0) {
      if (s.sse && !s.sse.writableEnded) {
        try {
          s.sse.end();
        } catch {}
      }
      sessions.delete(sid);
    }
  }
}

setInterval(cleanupExpired, 5 * 60 * 1000).unref();

const app = express();
app.set("trust proxy", true);
app.disable("x-powered-by");

app.get("/", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/qr.js", (_req, res) => {
  res.type("application/javascript");
  res.setHeader("Cache-Control", "public, max-age=86400");
  res.sendFile(QR_JS_PATH);
});

app.post("/api/session", express.json({ limit: "8mb" }), (req, res) => {
  const rawFiles = Array.isArray(req.body?.files) ? req.body.files : [];
  if (rawFiles.length === 0) {
    return res.status(200).json({ empty: true });
  }
  if (rawFiles.length > MAX_FILES_PER_SESSION) {
    return res
      .status(400)
      .json({ error: `Too many files (max ${MAX_FILES_PER_SESSION.toLocaleString()}).` });
  }

  let totalSize = 0;
  const files = [];
  for (const f of rawFiles) {
    const size = Math.max(0, Math.floor(Number(f?.size) || 0));
    if (!Number.isFinite(size) || size > MAX_FILE_BYTES) {
      return res.status(413).json({
        error: `Single file exceeds ${human(MAX_FILE_BYTES)} limit.`,
      });
    }
    totalSize += size;
    if (totalSize > MAX_TOTAL_BYTES) {
      return res.status(413).json({
        error: `Total transfer exceeds ${human(MAX_TOTAL_BYTES)} limit.`,
      });
    }
    const relPath = sanitizeZipPath(f?.relPath || f?.name);
    files.push({
      name: safeBaseName(f?.name || relPath),
      relPath,
      size,
      sent: 0,
    });
  }

  const folderNameRaw = req.body?.folderName ? sanitizeZipPath(req.body.folderName).split("/")[0] : null;
  const isFolder = Boolean(req.body?.isFolder || folderNameRaw || files.some((f) => f.relPath.includes("/")));
  const sid = crypto.randomBytes(6).toString("base64url");
  const senderToken = crypto.randomBytes(18).toString("base64url");

  sessions.set(sid, {
    id: sid,
    senderToken,
    folderName: folderNameRaw,
    isFolder,
    files,
    totalSize,
    t: Date.now(),
    sse: null,
    activeTransfers: new Set(),
    speedSamples: [],
    ewmaSpeed: 0,
  });

  res.setHeader("Cache-Control", "no-store");
  return res.json({
    ...publicSessionInfo(req, sid),
    senderToken,
  });
});

app.post("/api/session/:sid/cancel", (req, res) => {
  const { sid } = req.params;
  if (!SID_RE.test(sid) || !sessions.has(sid)) {
    return res.status(404).json({ ok: false });
  }
  const s = sessions.get(sid);
  const cancelledCount = s.activeTransfers.size;
  for (const tid of [...s.activeTransfers]) {
    destroyTransfer(tid, "Cancelled by user.");
  }
  s.speedSamples = [];
  s.ewmaSpeed = 0;
  s.cancelledAt = Date.now();
  sendSseEvent(s, "session_cancelled", { sid, cancelledCount });
  return res.json({ ok: true, cancelledCount });
});

app.delete("/api/session/:sid", (req, res) => {
  const { sid } = req.params;
  if (!SID_RE.test(sid) || !sessions.has(sid)) {
    return res.status(404).json({ ok: false });
  }
  const s = sessions.get(sid);
  const token = String(req.query.token || req.headers["x-sender-token"] || "");
  if (!safeCompareToken(s.senderToken, token)) {
    return res.status(403).json({ error: "Forbidden" });
  }
  for (const tid of [...s.activeTransfers]) {
    destroyTransfer(tid, "Session closed by sender.");
  }
  if (s.sse && !s.sse.writableEnded) {
    try {
      s.sse.end();
    } catch {}
  }
  sessions.delete(sid);
  return res.json({ ok: true });
});

app.get("/api/events/:sid", (req, res) => {
  const { sid } = req.params;
  if (!SID_RE.test(sid) || !sessions.has(sid)) {
    return res.status(404).end();
  }
  const s = sessions.get(sid);
  const token = String(req.query.token || "");
  if (!safeCompareToken(s.senderToken, token)) {
    return res.status(403).end();
  }

  res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders?.();

  if (s.sse && !s.sse.writableEnded) {
    try {
      s.sse.end();
    } catch {}
  }
  s.sse = res;
  s.t = Date.now();
  sendSseEvent(s, "ready", { sid });

  const ping = setInterval(() => {
    if (res.writableEnded) return;
    try {
      res.write(": ping\n\n");
    } catch {}
  }, 15_000);

  req.on("close", () => {
    clearInterval(ping);
    if (s.sse === res) {
      s.sse = null;
    }
  });
});

app.put(
  "/api/chunk/:tid/:seq",
  express.raw({ type: "*/*", limit: "16mb" }),
  async (req, res) => {
    const { tid, seq: seqStr } = req.params;
    if (!TID_RE.test(tid) || !/^\d+$/.test(seqStr)) {
      return res.status(400).json({ error: "Invalid chunk target." });
    }
    const t = transfers.get(tid);
    if (!t || t.done) {
      return res.status(410).json({ error: "Transfer no longer active." });
    }
    const token = String(req.query.token || req.headers["x-sender-token"] || "");
    if (!safeCompareToken(t.session.senderToken, token)) {
      return res.status(403).json({ error: "Forbidden" });
    }

    const seq = Number(seqStr);
    if (seq < 0 || seq >= t.totalChunks) {
      return res.status(400).json({ error: "Chunk sequence out of range." });
    }

    // Backpressure: wait until sequence is inside the sliding memory window
    while (!t.done && seq >= t.nextSeq + WINDOW_SIZE) {
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 250);
        t.waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }

    if (t.done) {
      return res.status(410).json({ error: "Transfer cancelled." });
    }
    if (seq < t.nextSeq) {
      // Duplicate chunk already flushed
      return res.json({ ok: true, duplicate: true });
    }

    const buf = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    t.chunks.set(seq, buf);
    t.resetIdleTimer(TRANSFER_IDLE_TIMEOUT_MS);
    wakeWaiters(t);

    return res.json({ ok: true, nextSeq: t.nextSeq });
  }
);

app.post("/api/transfer/:tid/error", express.json({ limit: "32kb" }), (req, res) => {
  const { tid } = req.params;
  if (!TID_RE.test(tid)) return res.status(400).end();
  const t = transfers.get(tid);
  if (!t) return res.status(404).end();
  const token = String(req.query.token || req.headers["x-sender-token"] || "");
  if (!safeCompareToken(t.session.senderToken, token)) {
    return res.status(403).end();
  }
  destroyTransfer(tid, String(req.body?.error || "Sender reported a read error."));
  return res.json({ ok: true });
});

app.get("/api/status/:sid", (req, res) => {
  const { sid } = req.params;
  if (!SID_RE.test(sid) || !sessions.has(sid)) {
    return res.status(404).json({});
  }
  res.setHeader("Cache-Control", "no-store");
  return res.json(publicSessionInfo(req, sid));
});

async function handleFileDownload(req, res, sid, idx) {
  const s = sessions.get(sid);
  if (!s || idx < 0 || idx >= s.files.length) {
    return res.status(404).type("text/plain").send("Expired");
  }
  const f = s.files[idx];
  const size = f.size;

  if (size === 0) {
    res.status(200);
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Content-Length", "0");
    res.setHeader("Accept-Ranges", "bytes");
    res.setHeader("Content-Disposition", contentDisposition(f.name));
    f.sent = 0;
    return res.end();
  }

  let start = 0;
  let end = size - 1;
  let code = 200;

  const rng = req.headers.range;
  if (typeof rng === "string" && rng.startsWith("bytes=")) {
    const [a, b] = rng.slice(6).split("-");
    const hasA = a !== "";
    const hasB = b !== undefined && b !== "";
    if (hasA || hasB) {
      const parsedA = hasA ? Number.parseInt(a, 10) : NaN;
      const parsedB = hasB ? Number.parseInt(b, 10) : NaN;
      if ((!hasA || !Number.isNaN(parsedA)) && (!hasB || !Number.isNaN(parsedB))) {
        if (hasA) start = parsedA;
        if (hasB) end = parsedB;
        if (!hasA && hasB) {
          start = Math.max(0, size - parsedB);
          end = size - 1;
        }
        end = Math.min(end, size - 1);
        code = 206;
      }
    }
  }

  if (start < 0 || start > end || start >= size) {
    res.status(416);
    res.setHeader("Content-Range", `bytes */${size}`);
    res.setHeader("Content-Length", "0");
    return res.end();
  }

  if (req.method === "HEAD") {
    const length = end - start + 1;
    res.status(code);
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Content-Length", String(length));
    res.setHeader("Accept-Ranges", "bytes");
    res.setHeader("Cache-Control", "no-store");
    if (code === 206) {
      res.setHeader("Content-Range", `bytes ${start}-${end}/${size}`);
    }
    res.setHeader("Content-Disposition", contentDisposition(f.name));
    return res.end();
  }

  if (!s.sse || s.sse.writableEnded) {
    return res
      .status(503)
      .type("text/plain")
      .send("Sender tab is offline. Please reopen the FlashDrop sender page.");
  }

  const length = end - start + 1;
  res.status(code);
  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Content-Length", String(length));
  res.setHeader("Accept-Ranges", "bytes");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Accel-Buffering", "no");
  if (code === 206) {
    res.setHeader("Content-Range", `bytes ${start}-${end}/${size}`);
  }
  res.setHeader("Content-Disposition", contentDisposition(f.name));
  res.flushHeaders?.();

  if (start === 0) f.sent = 0;

  try {
    await pipeFileRangeFromSender(req, res, s, idx, start, end);
    if (!res.writableEnded && !res.destroyed) res.end();
  } catch (err) {
    if (!res.headersSent) {
      res.status(502).type("text/plain").send(err.message || "Transfer failed.");
    } else if (!res.writableEnded && !res.destroyed) {
      res.destroy(err);
    }
  }
}

app.get("/r/:sid", (req, res) => {
  const { sid } = req.params;
  if (!SID_RE.test(sid) || !sessions.has(sid)) {
    return res.status(404).type("text/plain").send("Expired");
  }
  const s = sessions.get(sid);
  if (s.files.length === 1 && !s.isFolder) {
    return handleFileDownload(req, res, sid, 0);
  }
  res.setHeader("Cache-Control", "no-store");
  return res.type("text/html; charset=utf-8").send(buildReceivePage(sid, s, baseUrl(req)));
});

app.get("/f/:sid/:i", (req, res) => {
  const { sid, i } = req.params;
  if (!SID_RE.test(sid) || !/^\d+$/.test(i)) {
    return res.status(404).type("text/plain").send("Expired");
  }
  return handleFileDownload(req, res, sid, Number(i));
});

app.get("/zip/:sid", async (req, res) => {
  const { sid } = req.params;
  if (!SID_RE.test(sid) || !sessions.has(sid)) {
    return res.status(404).type("text/plain").send("Expired");
  }
  const s = sessions.get(sid);
  const plan = planZip64Archive(s.files);
  const archiveName = s.folderName ? `${safeBaseName(s.folderName)}.zip` : `flashdrop-${sid}.zip`;

  if (req.method === "HEAD") {
    res.status(200);
    res.setHeader("Content-Type", "application/zip");
    res.setHeader("Content-Length", plan.totalSize.toString());
    res.setHeader("Content-Disposition", contentDisposition(archiveName));
    res.setHeader("Cache-Control", "no-store");
    return res.end();
  }

  if (!s.sse || s.sse.writableEnded) {
    return res
      .status(503)
      .type("text/plain")
      .send("Sender tab is offline. Please reopen the FlashDrop sender page.");
  }

  res.status(200);
  res.setHeader("Content-Type", "application/zip");
  res.setHeader("Content-Length", plan.totalSize.toString());
  res.setHeader("Content-Disposition", contentDisposition(archiveName));
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders?.();

  try {
    for (const entry of plan.entries) {
      const f = s.files[entry.fileIndex];
      entry.crc32 = 0;

      const lfh = buildLocalFileHeader(entry);
      if (!(await writeWithBackpressure(res, lfh))) return;

      if (f.size > 0) {
        f.sent = 0;
        const ok = await pipeFileRangeFromSender(
          req,
          res,
          s,
          entry.fileIndex,
          0,
          f.size - 1,
          (buf) => {
            entry.crc32 = crc32Update(entry.crc32, buf);
          }
        );
        if (!ok) return;
      } else {
        f.sent = 0;
      }

      const dd = buildDataDescriptor(entry);
      if (!(await writeWithBackpressure(res, dd))) return;
    }

    const tail = buildCentralDirectoryAndEnd(plan);
    await writeWithBackpressure(res, tail);
    if (!res.writableEnded && !res.destroyed) res.end();
  } catch (err) {
    if (!res.writableEnded && !res.destroyed) {
      res.destroy(err);
    }
  }
});

app.use((_req, res) => {
  res.status(404).type("text/plain").send("");
});

app.use((err, _req, res, _next) => {
  console.error(err);
  if (!res.headersSent) {
    res.status(500).json({ error: "Server error." });
  }
});

app.listen(PORT, HOST, async () => {
  await probeRouteIp();
  const candidates = getCandidateLanIps();
  console.log(`FlashDrop is running on http://localhost:${PORT}`);
  if (candidates.length > 0) {
    for (const c of candidates) {
      console.log(`Phone / LAN address (${c.name}): http://${c.address}:${PORT}`);
    }
  }
});
