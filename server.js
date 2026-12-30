import express from "express";
import crypto from "crypto";
import dgram from "dgram";
import fs from "fs";
import zlib from "zlib";
import { spawn } from "child_process";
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

const MAX_FILES_PER_SESSION = 200_000;
const SESSION_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours
const CHUNK = 4 * 1024 * 1024; // disk read size per chunk
const SPEED_WINDOW_MS = 4_000;

const SID_RE = /^[A-Za-z0-9_-]+$/;

const sessions = new Map();
const crc = zlib.crc32 ? (c, b) => zlib.crc32(b, c) : crc32Update;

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
  const activeCount = session.active.size;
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
  };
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

// Reads straight from disk and streams to the phone. No browser relay, no copy.
function sendRange(res, session, fileIndex, start, end, onChunk) {
  return new Promise((resolve, reject) => {
    const f = session.files[fileIndex];
    if (end < start || f.size === 0) {
      f.sent = f.size;
      return resolve(true);
    }
    try {
      res.socket?.setNoDelay(true);
    } catch {}
    const rs = fs.createReadStream(f.abs, { start, end, highWaterMark: CHUNK });
    const entry = { res, rs };
    session.active.add(entry);
    session.cancelledAt = null;
    let pos = start;
    let finished = false;

    const finish = (fn, val) => {
      if (finished) return;
      finished = true;
      session.active.delete(entry);
      if (session.active.size === 0) session.ewmaSpeed = 0;
      res.off("close", onClose);
      fn(val);
    };
    const onClose = () => {
      rs.destroy();
      finish(resolve, false);
    };
    res.once("close", onClose);

    rs.on("data", (buf) => {
      pos += buf.length;
      if (pos > f.sent || start === 0) f.sent = Math.min(f.size, Math.max(f.sent, pos));
      recordSpeedSample(session, buf.length);
      if (onChunk) onChunk(buf);
      if (!res.write(buf)) {
        rs.pause();
        res.once("drain", () => rs.resume());
      }
    });
    rs.on("end", () => {
      if (end >= f.size - 1) f.sent = f.size;
      finish(resolve, true);
    });
    rs.on("error", (err) => finish(reject, err));
  });
}

// ---------- native pickers (Windows) ----------
const LOCAL_ADDRS = new Set(["127.0.0.1", "::1"]);
for (const list of Object.values(os.networkInterfaces())) {
  for (const n of list || []) LOCAL_ADDRS.add(n.address);
}

function localOnly(req, res, next) {
  const addr = String(req.socket.remoteAddress || "").replace(/^::ffff:/, "");
  if (!LOCAL_ADDRS.has(addr) || req.headers["x-flashdrop"] !== "1") {
    return res.status(403).json({ error: "Forbidden" });
  }
  next();
}

const PS_HEAD = `
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.Application]::EnableVisualStyles()
$o=New-Object System.Windows.Forms.Form
$o.TopMost=$true
$o.ShowInTaskbar=$false
$o.StartPosition='Manual'
$o.Location=New-Object System.Drawing.Point(-32000,-32000)
$o.Size=New-Object System.Drawing.Size(1,1)
$o.Show()
$o.Activate()
`;
const PS_FILES = `${PS_HEAD}
$d=New-Object System.Windows.Forms.OpenFileDialog
$d.Multiselect=$true
$d.Title='Choose files to send'
if($d.ShowDialog($o) -eq [System.Windows.Forms.DialogResult]::OK){[Console]::Out.Write([string]::Join([string][char]10,$d.FileNames))}
$o.Dispose()
`;
const PS_FOLDER = `${PS_HEAD}
$d=New-Object System.Windows.Forms.FolderBrowserDialog
$d.Description='Choose a folder to send'
$d.ShowNewFolderButton=$false
if($d.ShowDialog($o) -eq [System.Windows.Forms.DialogResult]::OK){[Console]::Out.Write($d.SelectedPath)}
$o.Dispose()
`;

function runPicker(script) {
  return new Promise((resolve, reject) => {
    if (process.platform !== "win32") {
      return reject(new Error("The file window works on Windows only."));
    }
    const enc = Buffer.from(script, "utf16le").toString("base64");
    const ps = spawn(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-STA", "-EncodedCommand", enc],
      { windowsHide: true }
    );
    let out = "";
    let err = "";
    ps.stdout.on("data", (d) => (out += d.toString("utf8")));
    ps.stderr.on("data", (d) => (err += d.toString("utf8")));
    ps.on("error", reject);
    ps.on("close", (code) => {
      if (code !== 0 && !out) return reject(new Error(err.trim().split("\n")[0] || "File window failed."));
      resolve(out.replace(/^\uFEFF/, "").trim());
    });
  });
}

async function statFiles(items) {
  const out = [];
  for (let i = 0; i < items.length; i += 128) {
    const part = await Promise.all(
      items.slice(i, i + 128).map(async (it) => {
        try {
          const st = await fs.promises.stat(it.abs);
          return st.isFile() ? { ...it, size: st.size, sent: 0 } : null;
        } catch {
          return null;
        }
      })
    );
    for (const p of part) if (p) out.push(p);
  }
  return out;
}

async function walkDir(root) {
  const rels = [];
  const stack = [""];
  while (stack.length) {
    const rel = stack.pop();
    let ents;
    try {
      ents = await fs.promises.readdir(path.join(root, rel), { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of ents) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) stack.push(r);
      else if (e.isFile()) rels.push(r);
      if (rels.length > MAX_FILES_PER_SESSION) {
        throw new Error(`Too many files (max ${MAX_FILES_PER_SESSION.toLocaleString()}).`);
      }
    }
  }
  rels.sort((a, b) => a.localeCompare(b));
  return rels;
}

function registerSession(files, folderName, isFolder) {
  const totalSize = files.reduce((a, f) => a + f.size, 0);
  const sid = crypto.randomBytes(6).toString("base64url");
  sessions.set(sid, {
    id: sid,
    folderName,
    isFolder,
    files,
    totalSize,
    t: Date.now(),
    active: new Set(),
    speedSamples: [],
    ewmaSpeed: 0,
    cancelledAt: null,
  });
  return sid;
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
    if (now - s.t > SESSION_TTL_MS && s.active.size === 0) {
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

let picking = false;
app.post("/api/pick/:kind", localOnly, async (req, res) => {
  const kind = req.params.kind;
  if (kind !== "files" && kind !== "folder") return res.status(404).json({ error: "Not found" });
  if (picking) return res.status(409).json({ error: "A file window is already open." });
  picking = true;
  try {
    const picked = await runPicker(kind === "files" ? PS_FILES : PS_FOLDER);
    if (!picked) return res.json({ empty: true });

    let files;
    let folderName = null;
    let isFolder = false;
    if (kind === "files") {
      const paths = picked.split("\n").map((p) => p.trim()).filter(Boolean);
      files = await statFiles(
        paths.map((abs) => ({ abs, name: safeBaseName(abs), relPath: sanitizeZipPath(path.basename(abs)) }))
      );
    } else {
      const root = picked;
      folderName = sanitizeZipPath(path.basename(root) || "drive").split("/")[0];
      isFolder = true;
      const rels = await walkDir(root);
      files = await statFiles(
        rels.map((r) => ({
          abs: path.join(root, r),
          name: safeBaseName(r),
          relPath: sanitizeZipPath(`${folderName}/${r}`),
        }))
      );
    }
    if (files.length === 0) return res.json({ empty: true });

    const sid = registerSession(files, folderName, isFolder);
    res.setHeader("Cache-Control", "no-store");
    return res.json(publicSessionInfo(req, sid));
  } catch (err) {
    return res.status(500).json({ error: err && err.message ? err.message : "Could not open the file window." });
  } finally {
    picking = false;
  }
});

app.post("/api/session/:sid/cancel", (req, res) => {
  const { sid } = req.params;
  if (!SID_RE.test(sid) || !sessions.has(sid)) {
    return res.status(404).json({ ok: false });
  }
  const s = sessions.get(sid);
  const cancelledCount = s.active.size;
  for (const a of [...s.active]) {
    a.rs.destroy();
    a.res.destroy();
  }
  s.active.clear();
  s.speedSamples = [];
  s.ewmaSpeed = 0;
  s.cancelledAt = Date.now();
  return res.json({ ok: true, cancelledCount });
});

app.delete("/api/session/:sid", localOnly, (req, res) => {
  const { sid } = req.params;
  const s = SID_RE.test(sid) ? sessions.get(sid) : null;
  if (!s) return res.status(404).json({ ok: false });
  for (const a of [...s.active]) {
    a.rs.destroy();
    a.res.destroy();
  }
  sessions.delete(sid);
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
    const ok = await sendRange(res, s, idx, start, end);
    if (ok && !res.writableEnded && !res.destroyed) res.end();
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
        const ok = await sendRange(res, s, entry.fileIndex, 0, f.size - 1, (buf) => {
          entry.crc32 = crc(entry.crc32, buf);
        });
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
