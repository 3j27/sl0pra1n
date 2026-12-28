#!/usr/bin/env python3
"""vphone_kaslr_server.py -- private studio HTTP server for the vPhone KASLR testbed.

Derived from tmp/guava-wide-zero4-test/serve_mb.py (the tree that completed
the chain 4/4 on Guava).  Adds:
  * /eval-cmd.json served from CMD_FILE (atomic replace by the controller)
  * POST /beacon/vk/evalres logged in full to EVALRES (JSONL)
  * /status health JSON
No /stall delay is implemented on purpose: serve_mb.py had none and the
proven wide-multibyte runs completed with that timing.
"""
import http.server
import json
import os
import time
import urllib.parse

ROOT = os.environ.get("VK_ROOT", "/var/tmp/vphone-kaslr-testbed/tree")
WORK = os.environ.get("VK_WORK", "/var/tmp/vphone-kaslr-testbed")
BEACON = os.path.join(WORK, "beacon.log")
HTTPLOG = os.path.join(WORK, "http.log")
EVALRES = os.path.join(WORK, "evalres.jsonl")
CMD_FILE = os.path.join(WORK, "eval-cmd.json")
PORT = int(os.environ.get("VK_PORT", "8250"))
NCJS = b'<script src="/nc-native.js"></script>'
TYPES = {".html": "text/html; charset=utf-8",
         ".js": "application/javascript; charset=utf-8",
         ".json": "application/json; charset=utf-8",
         ".jpg": "image/jpeg", ".png": "image/png",
         ".ico": "image/x-icon", ".svg": "image/svg+xml"}


def stampms():
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % int((t % 1) * 1000)


class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=ROOT, **kw)

    def _has(self, key):
        q = self.path.split("?", 1)[1] if "?" in self.path else ""
        for kv in q.split("&"):
            k, _, v = kv.partition("=")
            if k == key and v in ("1", ""):
                return True
        return False

    def _beacon(self, post=False):
        try:
            with open(BEACON, "a") as f:
                f.write("%s %s %s %s\n" % (stampms(), self.command,
                                           self.client_address[0], self.path))
                f.flush()
        except Exception:
            pass
        if post:
            body = b""
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n > 0:
                    body = self.rfile.read(min(n, 1048576))
            except Exception:
                pass
            path = self.path.split("?", 1)[0]
            if path.startswith("/beacon/vk/evalres"):
                q = {}
                if "?" in self.path:
                    for kv in self.path.split("?", 1)[1].split("&"):
                        k, _, v = kv.partition("=")
                        q[k] = v
                rec = {"ts": stampms(), "id": q.get("id", ""),
                       "ok": q.get("ok", ""), "t": q.get("t", ""),
                       "len": len(body),
                       "body": body.decode("utf-8", "replace")}
                try:
                    with open(EVALRES, "a") as f:
                        f.write(json.dumps(rec) + "\n")
                        f.flush()
                except Exception:
                    pass
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        b = b"GIF89a"
        self.send_response(200)
        self.send_header("Content-Type", "image/gif")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        if self.path.startswith("/beacon"):
            self._beacon(True)
            return
        self.send_error(404, "not found")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/status":
            b = json.dumps({"ok": True, "root": ROOT, "port": PORT,
                            "at": stampms()}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b)
            return
        if path == "/eval-cmd.json":
            try:
                with open(CMD_FILE, "rb") as fh:
                    b = fh.read()
            except OSError:
                b = b'{"id":""}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b)
            return
        if self.path.startswith("/beacon"):
            if path.startswith("/beacon/vk/"):
                q = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "",
                                          keep_blank_values=True)
                rec = {"ts": stampms(), "id": (q.get("id") or [""])[0],
                       "ok": (q.get("ok") or [""])[0],
                       "t": (q.get("t") or [""])[0],
                       "len": len((q.get("v") or [""])[0]),
                       "body": (q.get("v") or [""])[0]}
                try:
                    with open(EVALRES, "a") as f:
                        f.write(json.dumps(rec) + "\n")
                        f.flush()
                except Exception:
                    pass
            self._beacon(False)
            return
        try:
            with open(HTTPLOG, "a") as f:
                f.write("%s %s GET %s\n" % (stampms(), self.client_address[0], self.path))
                f.flush()
        except Exception:
            pass
        fp = os.path.normpath(os.path.join(ROOT, path.lstrip("/")))
        if not fp.startswith(ROOT) or not os.path.isfile(fp):
            self.send_error(404, "not found")
            return
        ctype = TYPES.get(os.path.splitext(fp)[1].lower(), "application/octet-stream")
        with open(fp, "rb") as fh:
            data = fh.read()
        if self._has("nc") and ctype.startswith("text/html"):
            if NCJS not in data:
                i = data.lower().find(b"<body")
                if i >= 0:
                    j = data.find(b">", i)
                    if j > 0:
                        data = data[:j + 1] + NCJS + data[j + 1:]
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
