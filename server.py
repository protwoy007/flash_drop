import os, sys, json, socket, secrets, subprocess, threading, time, webbrowser
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 8765
CHUNK = 8 * 1024 * 1024
sessions = {}
lock = threading.Lock()

PICKER = (
    "import tkinter as t, json\n"
    "from tkinter import filedialog as f\n"
    "r=t.Tk(); r.withdraw(); r.attributes('-topmost',True)\n"
    "p=f.askopenfilenames(title='Choose files to send')\n"
    "print(json.dumps(list(p)))\n"
)

def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"
    finally:
        s.close()

IP = lan_ip()

def page(name):
    with open(os.path.join(HERE, name), "rb") as f:
        return f.read()

PHONE_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Receive</title>
<style>body{font-family:system-ui,sans-serif;margin:0;padding:24px;background:#F2F4F0;color:#101814}
a.b{display:block;padding:16px;margin:10px 0;border-radius:14px;background:#fff;color:#101814;text-decoration:none;border:1px solid #d5dad3;word-break:break-all}
a.b small{display:block;color:#6B7670;margin-top:4px}
button{width:100%;padding:16px;border:0;border-radius:14px;background:#1F6BFF;color:#fff;font-size:17px;margin-bottom:14px}</style></head>
<body><button onclick="go()">Download all</button>%ITEMS%
<script>
const L=[...document.querySelectorAll('a.b')];
function go(){L.forEach((a,i)=>setTimeout(()=>{const x=document.createElement('a');x.href=a.href;x.download='';document.body.appendChild(x);x.click();x.remove()},i*900))}
setTimeout(go,300);
</script></body></html>"""

def human(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return ("%d %s" % (n, u)) if u == "B" else ("%.1f %s" % (n, u))
        n /= 1024

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass

    def local(self):
        return self.client_address[0] in ("127.0.0.1", "::1")

    def send_bytes(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        try:
            self.route_get()
        except (ConnectionError, BrokenPipeError, TimeoutError):
            pass

    def do_POST(self):
        try:
            if self.path == "/api/pick" and self.local():
                n = int(self.headers.get("Content-Length") or 0)
                if n: self.rfile.read(n)
                out = subprocess.run([sys.executable, "-c", PICKER], capture_output=True, text=True).stdout.strip()
                paths = [p for p in json.loads(out or "[]") if os.path.isfile(p)]
                if not paths:
                    return self.send_bytes(200, b'{"empty":true}', "application/json")
                sid = secrets.token_urlsafe(6)
                files = [{"name": os.path.basename(p), "path": p, "size": os.path.getsize(p), "sent": 0} for p in paths]
                with lock:
                    sessions[sid] = {"files": files, "t": time.time()}
                return self.send_bytes(200, json.dumps(self.info(sid)).encode(), "application/json")
            self.send_bytes(403, b"", "text/plain")
        except (ConnectionError, BrokenPipeError):
            pass

    def info(self, sid):
        s = sessions[sid]
        return {"id": sid, "url": "http://%s:%d/r/%s" % (IP, PORT, sid),
                "files": [{"name": f["name"], "size": f["size"], "sent": f["sent"]} for f in s["files"]]}

    def route_get(self):
        p = self.path.split("?")[0]
        if p == "/" and self.local():
            return self.send_bytes(200, page("index.html"), "text/html; charset=utf-8")
        if p == "/qr.js" and self.local():
            return self.send_bytes(200, page("qr.js"), "application/javascript")
        if p.startswith("/api/status/") and self.local():
            sid = p.split("/")[-1]
            if sid in sessions:
                return self.send_bytes(200, json.dumps(self.info(sid)).encode(), "application/json")
            return self.send_bytes(404, b"{}", "application/json")
        if p.startswith("/r/"):
            sid = p[3:]
            s = sessions.get(sid)
            if not s: return self.send_bytes(404, b"Expired", "text/plain")
            if len(s["files"]) == 1:
                return self.stream(sid, 0)
            items = "".join('<a class="b" href="/f/%s/%d">%s<small>%s</small></a>' % (
                sid, i, f["name"].replace("<", "&lt;"), human(f["size"])) for i, f in enumerate(s["files"]))
            return self.send_bytes(200, PHONE_PAGE.replace("%ITEMS%", items).encode(), "text/html; charset=utf-8")
        if p.startswith("/f/"):
            _, _, sid, i = p.split("/")
            return self.stream(sid, int(i))
        self.send_bytes(404, b"", "text/plain")

    def stream(self, sid, i):
        s = sessions.get(sid)
        if not s or i >= len(s["files"]):
            return self.send_bytes(404, b"Expired", "text/plain")
        f = s["files"][i]
        size = f["size"]
        start, end = 0, size - 1
        rng = self.headers.get("Range")
        code = 200
        if rng and rng.startswith("bytes="):
            a, _, b = rng[6:].partition("-")
            try:
                if a: start = int(a)
                if b: end = int(b)
                if not a and b: start, end = max(0, size - int(b)), size - 1
                end = min(end, size - 1)
                code = 206
            except ValueError:
                start, end = 0, size - 1
        if start > end or start >= size:
            self.send_response(416); self.send_header("Content-Range", "bytes */%d" % size)
            self.send_header("Content-Length", "0"); self.end_headers(); return
        length = end - start + 1
        name = f["name"]
        ascii_name = name.encode("ascii", "ignore").decode() or "file"
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        if code == 206:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
        self.send_header("Content-Disposition", "attachment; filename=\"%s\"; filename*=UTF-8''%s" % (ascii_name.replace('"', ''), quote(name)))
        self.end_headers()
        try:
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        if start == 0: f["sent"] = 0
        buf = bytearray(CHUNK)
        mv = memoryview(buf)
        left = length
        with open(f["path"], "rb", buffering=0) as fh:
            fh.seek(start)
            while left > 0:
                n = fh.readinto(mv[:min(CHUNK, left)])
                if not n: break
                self.wfile.write(mv[:n])
                left -= n
                f["sent"] = min(size, f["sent"] + n)

class Srv(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    def handle_error(self, *a): pass

def main():
    global PORT
    srv = None
    for p in range(PORT, PORT + 20):
        try:
            srv = Srv(("0.0.0.0", p), H); PORT = p; break
        except OSError:
            continue
    if not srv:
        print("No free port."); return
    print("FlashDrop is running on http://%s:%d  (close this window to stop)" % (IP, PORT))
    threading.Timer(0.6, lambda: webbrowser.open("http://localhost:%d" % PORT)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
