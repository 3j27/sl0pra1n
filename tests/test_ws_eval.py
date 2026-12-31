#!/usr/bin/env python3
"""Offline tests for the live WebSocket eval channel (/ctl/ws).

No device or Air server is touched: a fresh server.py subprocess listens on an
ephemeral localhost port with a temporary W18_DATA (no auth token).
Covers:
  * RFC6455 frame codec: masked client text/ping/close, unmasked rejection,
    fragmentation rejection, oversized rejection, server frame length encoding
  * DFG page defaults (nc/show/live ON, overrides), /r UA + arw routing
  * real local TLS server: handshake, first-message auth, ping/pong, close
    echo, fragmentation/unmasked/oversize close
  * server -> page -> server request/response and multi-client selection
  * tools/ws_eval.py CLI single/interactive/error/timeout/no-client/TLS

Run: python3 tests/test_ws_eval.py
"""
import base64
import hashlib
import gzip
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import server as S          # noqa: E402
import ws_eval as L          # noqa: E402

N = [0]
FAILS = []


def ok(cond, what, extra=""):
    N[0] += 1
    if cond:
        print("PASS %s" % what)
    else:
        FAILS.append(what)
        print("FAIL %s%s" % (what, (" :: " + str(extra)) if extra else ""))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def fetch(port, path, headers=None):
    ctx = ssl._create_unverified_context()
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=ctx)
    c.request("GET", path, headers=headers or {})
    r = c.getresponse()
    body = r.read()
    hdrs = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, hdrs, body


def wait_tls(port, proc, logf, timeout=20.0):
    ctx = ssl._create_unverified_context()
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            c = http.client.HTTPSConnection("127.0.0.1", port, timeout=2,
                                            context=ctx)
            c.request("GET", "/params/levers")
            c.getresponse().read()
            c.close()
            return True
        except Exception:
            time.sleep(0.15)
    return False


# ---- frame test helpers ---------------------------------------------------

def mask_frame(opcode, payload=b"", fin=True, masked=True):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    b0 = (0x80 if fin else 0) | (opcode & 0x0F)
    n = len(payload)
    mb = 0x80 if masked else 0
    if n < 126:
        head = bytes([b0, mb | n])
    elif n < 65536:
        head = bytes([b0, mb | 126]) + struct.pack("!H", n)
    else:
        head = bytes([b0, mb | 127]) + struct.pack("!Q", n)
    if not masked:
        return head + payload
    mask = os.urandom(4)
    return head + mask + bytes(payload[i] ^ mask[i & 3] for i in range(n))


class CloseFrame(Exception):
    def __init__(self, code, payload):
        Exception.__init__(self, "close %s" % code)
        self.code = code
        self.payload = payload


class RawWS(object):
    def __init__(self, port, protocol=None, path="/ctl/ws", timeout=5.0):
        ctx = ssl._create_unverified_context()
        raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.sock = ctx.wrap_socket(raw, server_hostname="127.0.0.1")
        self.sock.settimeout(timeout)
        self.buf = b""
        self.key = base64.b64encode(os.urandom(16)).decode("ascii")
        lines = [
            "GET %s HTTP/1.1" % path,
            "Host: 127.0.0.1:%d" % port,
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: " + self.key,
            "Sec-WebSocket-Version: 13",
        ]
        if protocol is not None:
            lines.append("Sec-WebSocket-Protocol: " + protocol)
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        head = self._read_until(b"\r\n\r\n")
        text = head.decode("latin-1", "replace")
        self.status_line = text.split("\r\n", 1)[0]
        try:
            self.status = int(self.status_line.split()[1])
        except Exception:
            self.status = 0
        self.headers = {}
        for line in text.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                self.headers[k.strip().lower()] = v.strip()

    def _read_until(self, sep):
        data = b""
        while sep not in data:
            c = self.sock.recv(4096)
            if not c:
                raise EOFError("closed during handshake")
            data += c
        head, self.buf = data.split(sep, 1)
        return head

    def _read_exact(self, n):
        while len(self.buf) < n:
            c = self.sock.recv(max(4096, n - len(self.buf)))
            if not c:
                raise EOFError("closed")
            self.buf += c
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send_raw(self, data):
        self.sock.sendall(data)

    def send_frame(self, opcode, payload=b"", fin=True, masked=True):
        self.sock.sendall(mask_frame(opcode, payload, fin=fin, masked=masked))

    def send_json(self, obj):
        self.send_frame(0x1, json.dumps(obj, separators=(",", ":")).encode())

    def recv_frame(self, timeout=5.0):
        self.sock.settimeout(timeout)
        b1, b2 = self._read_exact(2)
        fin = bool(b1 & 0x80)
        op = b1 & 0x0F
        if b1 & 0x70:
            raise AssertionError("rsv set")
        if b2 & 0x80:
            raise AssertionError("server frame was masked")
        n = b2 & 0x7F
        if n == 126:
            n = struct.unpack("!H", self._read_exact(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", self._read_exact(8))[0]
        payload = self._read_exact(n) if n else b""
        return fin, op, payload

    def recv_json(self, timeout=5.0):
        while True:
            _fin, op, payload = self.recv_frame(timeout=timeout)
            if op == 0x9:
                self.send_frame(0xA, payload)
                continue
            if op == 0xA:
                continue
            if op == 0x8:
                code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 0
                raise CloseFrame(code, payload)
            return json.loads(payload.decode("utf-8"))

    def recv_close(self, timeout=5.0):
        _fin, op, payload = self.recv_frame(timeout=timeout)
        if op != 0x8:
            raise AssertionError("expected close, got op=%s payload=%r" % (op, payload))
        code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 0
        return code, payload

    def close(self):
        try:
            self.send_frame(0x8, struct.pack("!H", 1000))
        except Exception:
            pass
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


def close_code(payload):
    return struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 0


# ---- unit tests -----------------------------------------------------------

def test_frame_codec():
    import io
    # masked client text frame -> parser accepts and unmasks
    r = S._ws_read_frame(io.BytesIO(mask_frame(1, b"hello")))
    ok(r == (True, 1, b"hello"), "frame: masked text roundtrip", r)
    r = S._ws_read_frame(io.BytesIO(mask_frame(9, b"ping")))
    ok(r == (True, 9, b"ping"), "frame: masked ping roundtrip", r)
    r = S._ws_read_frame(io.BytesIO(mask_frame(8, struct.pack("!H", 1000))))
    ok(r == (True, 8, struct.pack("!H", 1000)), "frame: masked close roundtrip", r)
    # server->client frame is unmasked and lengths encode
    f = S._ws_frame(1, b"x" * 200)
    ok(not (f[1] & 0x80) and f[1] == 126 and
       struct.unpack("!H", f[2:4])[0] == 200, "frame: server 16-bit length")
    f = S._ws_frame(1, b"y" * 70000)
    ok(f[1] == 127 and struct.unpack("!Q", f[2:10])[0] == 70000,
       "frame: server 64-bit length")
    # rejection cases
    for name, raw, code in [
        ("unmasked client frame", mask_frame(1, b"x", masked=False), 1002),
        ("fragmented start", mask_frame(1, b"x", fin=False), 1003),
        ("continuation frame", mask_frame(0, b"x", fin=True), 1003),
        ("bad control fin", mask_frame(9, b"x", fin=False), 1002),
        ("oversized frame",
         bytes([0x81, 0x80 | 127]) + struct.pack("!Q", S.LIVE_WS_MAX + 1),
         1009),
    ]:
        try:
            S._ws_read_frame(io.BytesIO(raw))
            ok(False, "frame reject: " + name)
        except S._WsError as e:
            ok(e.code == code, "frame reject: %s -> %d" % (name, code), e.code)


def test_opt_in_static():
    html = open(os.path.join(ROOT, "dfg-stage.html"), encoding="utf-8").read()
    ok("window.__w18LiveHook" in html and html.count("__w18LiveHook") >= 4,
       "opt-in static: page calls hook on fatal/rows paths")
    for bad in ("WebSocket", "w18-live", "/ctl/ws", "ws-eval.js",
                "__w18LiveCfg", "new Image().src = '/ctl"):
        ok(bad not in html,
           "opt-in static: dfg-stage.html does not contain %r" % bad)


# ---- real local TLS server integration ------------------------------------

class FakePage(object):
    def __init__(self, port):
        self.ws = RawWS(port, protocol="w18-live")
        hello = self.ws.recv_json(timeout=5)
        self.client_id = hello["clientId"]
        self.hello = hello
        self.received = []
        self.alive = True
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self):
        while self.alive:
            try:
                _fin, op, payload = self.ws.recv_frame(timeout=30)
            except Exception:
                break
            if op == 0x9:
                try:
                    self.ws.send_frame(0xA, payload)
                except Exception:
                    break
                continue
            if op == 0xA:
                continue
            if op == 0x8:
                break
            if op != 0x1:
                continue
            try:
                msg = json.loads(payload.decode("utf-8"))
            except Exception:
                continue
            if not isinstance(msg, dict) or "expr" not in msg:
                continue
            with self.lock:
                self.received.append(msg)
            expr = msg.get("expr")
            if expr == "throw":
                rep = {"id": msg["id"], "ok": False, "type": "error",
                       "error": "Error: boom\n    at page.js:1:1"}
            elif expr == "hang":
                continue
            else:
                rep = {"id": msg["id"], "ok": True, "type": "number",
                       "value": 42, "text": "42", "truncated": False}
            try:
                self.ws.send_frame(
                    0x1, json.dumps(rep, separators=(",", ":")).encode())
            except Exception:
                break

    def stop(self):
        self.alive = False
        self.ws.close()
        try:
            self.thread.join(2.0)
        except Exception:
            pass


def run_cli(port, *args, stdin=None, insecure=True, timeout=15):
    cmd = [sys.executable, os.path.join(ROOT, "tools", "ws_eval.py"),
           "--url", "https://127.0.0.1:%d" % port]
    if insecure:
        cmd.append("--insecure")
    cmd += list(args)
    env = dict(os.environ)
    for k in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        env.pop(k, None)
    p = subprocess.run(cmd, capture_output=True, text=True, input=stdin,
                       timeout=timeout, env=env)
    return p.returncode, p.stdout, p.stderr


def test_server_integration():
    tmp = tempfile.mkdtemp(prefix="w18-live-srv-", dir=os.path.join(ROOT, "tmp"))
    data = os.path.join(tmp, "data")
    os.makedirs(data)
    pmd = os.path.join(tmp, "fake-pmd")
    with open(pmd, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\nexit 1\n")
    os.chmod(pmd, 0o755)
    port = free_port()
    env = dict(os.environ)
    env.update({
        "W18_ROOT": ROOT, "W18_DATA": data, "W18_PORT": str(port),
        "W18_PMD": pmd, "W18_UDID": "UDID-TEST",
        "W18_CA_PEM": os.path.join(tmp, "no-ca.pem"),
        "W18_CA_KEY": os.path.join(tmp, "no-ca.key"),
        "W18_BORINGFAIL": "0",
    })
    env.pop("W18_CERT", None)
    env.pop("W18_KEY", None)
    logf = os.path.join(tmp, "server.log")
    log = open(logf, "w")
    proc = subprocess.Popen([sys.executable, "-B", os.path.join(ROOT, "server.py")],
                            cwd=ROOT, env=env, stdout=log, stderr=log)
    pages = []
    try:
        ok(wait_tls(port, proc, logf),
           "server: local TLS instance starts on spare port")
        ok(not os.path.exists(os.path.join(data, "live-token")),
           "server: no live-token file is created")

        # ---- DFG page defaults (nc/show/live ON) + explicit overrides ----
        iphone271 = ("Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) "
                     "AppleWebKit/605.1.15 Version/27.2.1 Mobile/15E148 Safari/604.1")
        iphone270 = ("Mozilla/5.0 (iPhone; CPU iPhone OS 27_0 like Mac OS X) "
                     "AppleWebKit/605.1.15 Version/27.0 Mobile/15E148 Safari/604.1")
        # live=0: no token/config/asset, while nc stays ON by default
        st, h, body = fetch(port, "/dfg-stage.html?build=24B156&live=0",
                            {"User-Agent": iphone271})
        ok(st == 200, "page live=0: 200")
        for bad, label in ((b"__w18LiveCfg", "config"),
                           (b"ws-eval.js", "live asset"), (b"w18-live", "subproto"),
                           (b"/ctl/ws", "ws path"), (b"WebSocket", "WebSocket")):
            ok(bad not in body, "page live=0: no %s" % label)
        ok(b"/dfg-arw.js" in body and b"/nc-native-24B156.js" in body,
           "page default: DFG + nc glue injected")
        # default DFG page (no query params): live config/hook/asset + build from UA
        st, h, body = fetch(port, "/dfg-stage.html", {"User-Agent": iphone271})
        ok(st == 200, "page default: 200")
        for want, label in ((b"__w18LiveCfg", "config"),
                            (b"__w18LiveHook", "hook"), (b"ws-eval.js", "live asset"),
                            (b"/ctl/ws", "ws path"),
                            (b"/nc-native-24B156.js", "24B156 glue")):
            ok(want in body, "page default: carries %s" % label)
        st, h, body = fetch(port, "/dfg-stage.html?nc=0&live=0",
                            {"User-Agent": iphone271})
        ok(st == 200 and b'<script src="/nc-native' not in body and
           b"__w18LiveCfg" not in body,
           "page overrides: nc=0 and live=0 disable both")
        st, h, body = fetch(port, "/dfg-stage.html?arw=cssbrotli",
                            {"User-Agent": iphone271})
        ok(st == 302 and h.get("location", "").endswith("/r?arw=cssbrotli"),
           "page arw=cssbrotli redirects to the CSS+Brotli selector", (st, h.get("location")))
        # unified /r selector: UA default + explicit arw override
        st, h, body = fetch(port, "/r", {"User-Agent": iphone271})
        ok(st == 302 and h.get("location", "").endswith("/dfg-stage.html"),
           "/r iPhone 27.2.1 -> DFG stage", (st, h.get("location")))
        st, h, body = fetch(port, "/r?show=0", {"User-Agent": iphone271})
        ok(st == 302 and h.get("location", "").endswith("/dfg-stage.html?show=0"),
           "/r preserves DFG overrides", (st, h.get("location")))
        st, h, body = fetch(port, "/r", {"User-Agent": iphone270})
        ok(st == 302 and S.PAGE in h.get("location", ""),
           "/r iPhone 27.0 -> CSS+Brotli chain", (st, h.get("location")))
        # Real Safari on iOS 27.0 freezes CPU OS 18_7 and carries Version/27.0.
        air_real = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
                    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 "
                    "Mobile/15E148 Safari/604.1")
        st, h, body = fetch(port, "/r", {"User-Agent": air_real})
        ok(st == 302 and S.PAGE in h.get("location", ""),
           "/r real iOS 27.0 Safari UA (CPU OS 18_7 + Version/27.0) -> CSS chain",
           (st, h.get("location")))
        brave_271 = ("Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) "
                     "AppleWebKit/605.1.15 (KHTML, like Gecko) Brave/1 "
                     "Mobile/15E148 Safari/604.1")
        st, h, body = fetch(port, "/r", {"User-Agent": brave_271})
        ok(st == 302 and h.get("location", "").endswith("/dfg-stage.html"),
           "/r iOS 27.2.1 Brave UA (no Version token) -> DFG stage",
           (st, h.get("location")))
        desktop271 = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                      "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15")
        st, h, body = fetch(port, "/r", {"User-Agent": desktop271})
        ok(st == 302 and h.get("location", "").endswith("/dfg-stage.html"),
           "/r desktop-mode Safari Version/27.2 -> DFG stage",
           (st, h.get("location")))
        st, h, body = fetch(port, "/dfg-stage.html", {"User-Agent": desktop271})
        ok(st == 200 and b"/nc-native-24B156.js" in body,
           "desktop-mode Safari Version/27.2 default build 24B156", st)
        desktop270 = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                      "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15")
        st, h, body = fetch(port, "/r", {"User-Agent": desktop270})
        ok(st == 302 and S.PAGE in h.get("location", ""),
           "/r desktop Safari Version/27.0 -> CSS+Brotli chain",
           (st, h.get("location")))
        st, h, body = fetch(port, "/r?arw=dfg", {"User-Agent": iphone270})
        ok(st == 302 and h.get("location", "").endswith("/dfg-stage.html"),
           "/r?arw=dfg overrides UA default", (st, h.get("location")))
        st, h, body = fetch(port, "/r?arw=cssbrotli", {"User-Agent": iphone271})
        ok(st == 302 and S.PAGE in h.get("location", ""),
           "/r?arw=cssbrotli overrides UA default", (st, h.get("location")))
        st, h, body = fetch(port, "/r?arw=bogus", {"User-Agent": iphone271})
        ok(st == 404, "/r?arw=bogus -> 404", st)
        st, h, body = fetch(
            port, "/dfg-stage.html?dfg=1&nc=1&show=1&build=24B156&live=1")
        ok(st == 200, "page live=1: 200")
        for want, label in ((b"__w18LiveCfg", "config"),
                            (b"__w18LiveHook", "hook"), (b"ws-eval.js", "live asset"),
                            (b"/ctl/ws", "ws path")):
            ok(want in body, "page live=1: carries %s" % label)
        st, h, body = fetch(port, "/tools/ws-eval.js")
        ok(st == 200 and "javascript" in h.get("content-type", "") and
           b"serializeValue" in body, "route: /tools/ws-eval.js served")
        st, h, body = fetch(port, "/tools/filebrowser.html",
                            {"Accept-Encoding": "gzip"})
        fb_raw = open(os.path.join(ROOT, "tools", "filebrowser.html"), "rb").read()
        ok(st == 200 and h.get("content-encoding") == "gzip" and
           gzip.decompress(body) == fb_raw and
           h.get("cache-control") == "no-cache" and bool(h.get("etag")),
           "route: static filebrowser gzip + ETag/no-cache",
           (st, h.get("content-encoding"), len(body), len(fb_raw)))
        etag = h.get("etag")
        st2, h2, body2 = fetch(port, "/tools/filebrowser.html",
                               {"Accept-Encoding": "gzip",
                                "If-None-Match": etag})
        ok(st2 == 304 and body2 == b"" and h2.get("etag") == etag,
           "route: static filebrowser revalidates with 304",
           (st2, len(body2), h2.get("etag")))
        st, h, body = fetch(port, "/live-token")
        ok(st == 404, "route: /live-token not served", st)
        st, h, body = fetch(port, "/data/live-token")
        ok(st == 404, "route: /data/live-token not served", st)
        st, h, body = fetch(port, "/ctl/ws")
        ok(st == 426 and h.get("sec-websocket-version") == "13",
           "route: GET /ctl/ws without Upgrade -> 426", (st, h))

        # ---- no-token auth / first-message auth ----
        ws = RawWS(port, protocol="w18-live")
        hello = ws.recv_json()
        ok(ws.status == 101 and hello.get("type") == "hello" and
           hello.get("role") == "page" and hello.get("clientId"),
           "ws: page protocol accepted without token", hello)
        ws.close()
        ws = RawWS(port, protocol=None)
        ok(ws.status == 101, "ws: no protocol upgrades for first-message auth")
        ws.send_json({"type": "auth", "role": "page"})
        auth = ws.recv_json()
        ok(auth.get("type") == "auth" and auth.get("ok") is True and
           auth.get("role") == "page" and auth.get("clientId"),
           "ws: first-message auth accepted without token", auth)
        ws.close()

        # ---- frame behavior on the real server ----
        ws = RawWS(port, protocol="w18-live")
        hello = ws.recv_json()
        ok(hello.get("type") == "hello" and hello.get("role") == "page" and
           hello.get("clientId"), "ws: page hello/clientId", hello)
        ws.send_json({"type": "ping", "id": "hb1"})
        pong = ws.recv_json()
        ok(pong.get("type") == "pong" and pong.get("id") == "hb1",
           "ws: page app ping -> pong reply", pong)
        ws.send_frame(0x9, b"abc")
        _fin, op, payload = ws.recv_frame()
        ok(op == 0xA and payload == b"abc", "ws: ping -> pong echo",
           (op, payload))
        ws.send_frame(0x8, struct.pack("!H", 1000))
        _fin, op, payload = ws.recv_frame()
        ok(op == 0x8 and close_code(payload) == 1000,
           "ws: close echoed", (op, close_code(payload)))
        ws.sock.close()

        ws = RawWS(port, protocol="w18-live")
        ws.recv_json()
        ws.send_frame(0x1, b"{}", fin=False)
        code, _pl = ws.recv_close()
        ok(code == 1003, "ws: fragmented client frame rejected 1003", code)
        ws.sock.close()

        ws = RawWS(port, protocol="w18-live")
        ws.recv_json()
        ws.send_raw(mask_frame(0x1, b"{}", masked=False))
        code, _pl = ws.recv_close()
        ok(code == 1002, "ws: unmasked client frame rejected 1002", code)
        ws.sock.close()

        ws = RawWS(port, protocol="w18-live")
        ws.recv_json()
        ws.send_raw(bytes([0x81, 0x80 | 127]) +
                    struct.pack("!Q", S.LIVE_WS_MAX + 1))
        code, _pl = ws.recv_close()
        ok(code == 1009, "ws: oversized client frame rejected 1009", code)
        ws.sock.close()

        ws = RawWS(port, protocol="w18-live")
        ws.recv_json()
        ws.send_frame(0x2, b"bin")
        code, _pl = ws.recv_close()
        ok(code == 1003, "ws: binary frame rejected 1003", code)
        ws.sock.close()

        # ---- CLI + page request/response, multiple clients ----
        p1 = FakePage(port)
        p2 = FakePage(port)
        pages += [p1, p2]
        rc, out, err = run_cli(port, "--expr", "echo",
                               "--timeout", "2")
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except Exception:
            res = {}
        ok(rc == 0 and res.get("ok") is True and res.get("value") == 42 and
           res.get("type") == "number" and res.get("clientId") == p2.client_id,
           "cli: default targets most-recent page, structured result",
           (rc, out, err))
        with p2.lock:
            got = list(p2.received)
        ok(len(got) == 1 and got[0]["expr"] == "echo" and
           got[0]["timeoutMs"] == 2000,
           "protocol: server sent {id,expr,timeoutMs} to page", got)
        with p1.lock:
            ok(len(p1.received) == 0, "cli: older page did not receive default")

        rc, out, err = run_cli(port, "--client", p1.client_id,
                               "--expr", "echo")
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except Exception:
            res = {}
        ok(rc == 0 and res.get("ok") is True and
           res.get("clientId") == p1.client_id,
           "cli: --client selects a specific page", (rc, out, err))
        with p1.lock:
            ok(len(p1.received) == 1, "protocol: selected page received command")

        rc, out, err = run_cli(port, "--expr", "throw")
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except Exception:
            res = {}
        ok(rc == 1 and res.get("ok") is False and
           "boom" in str(res.get("error")),
           "cli: page error -> nonzero + structured JSON", (rc, out, err))

        rc, out, err = run_cli(port, "--interactive",
                               stdin="echo\n:quit\n")
        lines = [x for x in out.splitlines() if x.strip()]
        try:
            res = json.loads(lines[0]) if lines else {}
        except Exception:
            res = {}
        ok(rc == 0 and len(lines) == 1 and res.get("ok") is True and
           res.get("value") == 42,
           "cli: --interactive sends expression and prints result",
           (rc, out, err))

        rc, out, err = run_cli(port, "--list")
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except Exception:
            res = {}
        ids = [c.get("id") for c in (res.get("clients") or [])]
        ok(rc == 0 and p1.client_id in ids and p2.client_id in ids,
           "cli: --list shows connected page ids", (rc, out, err))

        # timeout path: page never replies; server times out and CLI exits 1
        rc, out, err = run_cli(port, "--expr", "hang",
                               "--timeout", "0.2")
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except Exception:
            res = {}
        ok(rc == 1 and res.get("ok") is False and res.get("error") == "timeout",
           "cli: page timeout -> structured error, nonzero", (rc, out, err))

        # host/port options instead of --url
        env2 = dict(os.environ)
        for k in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
            env2.pop(k, None)
        p = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "ws_eval.py"),
             "--host", "127.0.0.1", "--port", str(port),
             "--insecure", "--expr", "echo"],
            capture_output=True, text=True, timeout=15, env=env2)
        try:
            res = json.loads(p.stdout.strip().splitlines()[-1])
        except Exception:
            res = {}
        ok(p.returncode == 0 and res.get("ok") is True,
           "cli: --host/--port options work", (p.returncode, p.stdout))

        # no connected page -> structured nonzero
        for fp in pages:
            fp.stop()
        pages = []
        deadline = time.time() + 5
        while time.time() < deadline:
            probe = L.LiveWS(host="127.0.0.1", port=port, path="/ctl/ws",
                             secure=True, timeout=2, insecure=True)
            probe.connect()
            try:
                res = probe.list_clients()
                if not any(c.get("role") == "page" for c in
                           (res.get("clients") or [])):
                    break
            finally:
                probe.close()
            time.sleep(0.1)
        rc, out, err = run_cli(port, "--expr", "echo")
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except Exception:
            res = {}
        ok(rc == 1 and res.get("ok") is False and
           res.get("error") == "no-client",
           "cli: no page connected -> no-client nonzero", (rc, out, err))

        # default TLS verification refuses self-signed cert unless --insecure
        rc, out, err = run_cli(port, "--expr", "echo",
                               insecure=False)
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except Exception:
            res = {}
        ok(rc == 2 and res.get("ok") is False and
           "TLS certificate verification failed" in str(res.get("error")) and
           "--insecure" in str(res.get("error")),
           "cli: TLS verify failure explicit, suggests --insecure",
           (rc, out, err))
    finally:
        for fp in pages:
            try:
                fp.stop()
            except Exception:
                pass
        proc.terminate()
        try:
            proc.wait(5)
        except Exception:
            proc.kill()
        log.close()
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    test_frame_codec()
    test_opt_in_static()
    test_server_integration()
    print("PASS=%d FAIL=%d" % (N[0] - len(FAILS), len(FAILS)))
    if FAILS:
        for f in FAILS:
            print("FAILED: " + f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())