#!/usr/bin/env python3
"""ws_eval.py -- evaluate JS in a live=1 DFG page over /ctl/ws.

The server (server.py) exposes the WebSocket eval channel on its existing
HTTPS listener.  It is ON by default on the DFG stage page (disable with
`&live=0`); the unified /r selector picks DFG vs CSS+Brotli from `&arw=` or
the Safari UA:

  https://<host>:8443/r
  https://<host>:8443/dfg-stage.html
  https://<host>:8443/r?arw=dfg&live=0

Then evaluate expressions from this Mac / controller:

  tools/ws_eval.py --insecure --expr 'sys.geteuid()'
  tools/ws_eval.py --insecure --expr 'sys.stat64("/")'
  tools/ws_eval.py --insecure --expr 'window.__pg'
  tools/ws_eval.py --insecure --interactive
  tools/ws_eval.py --insecure --client c2 --expr 'addrof([])'

No auth token is used: the controller identifies itself with
Sec-WebSocket-Protocol: w18-ctl.  TLS verification is on by default: pass
--insecure for the self-signed / boringfail lab certificate, or --cafile for
an explicit CA.  Each expression
runs in the page realm via indirect eval (completion value is the result;
leading `return ...` is wrapped as a function body; async IIFEs returning a
Promise are awaited).  Errors print a structured JSON result and exit nonzero.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_WS_MESSAGE = 1024 * 1024


class LiveError(Exception):
    pass


def _ws_mask_frame(opcode, payload=b""):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    b0 = 0x80 | (int(opcode) & 0x0F)
    n = len(payload)
    if n < 126:
        head = bytes([b0, 0x80 | n])
    elif n < 65536:
        head = bytes([b0, 0x80 | 126]) + struct.pack("!H", n)
    else:
        head = bytes([b0, 0x80 | 127]) + struct.pack("!Q", n)
    mask = os.urandom(4)
    masked = bytes(payload[i] ^ mask[i & 3] for i in range(n))
    return head + mask + masked


class LiveWS(object):
    """Minimal stdlib RFC6455 client for the /ctl/ws controller role."""

    def __init__(self, host="127.0.0.1", port=8443, path="/ctl/ws",
                 secure=True, timeout=10.0, insecure=False, cafile=None):
        self.host = host
        self.port = int(port)
        self.path = path or "/ctl/ws"
        self.secure = bool(secure)
        self.timeout = float(timeout)
        self.insecure = bool(insecure)
        self.cafile = cafile
        self.sock = None
        self._buf = b""
        self._id = 0

    def connect(self):
        try:
            sock = socket.create_connection(
                (self.host, self.port), timeout=max(5.0, self.timeout + 5.0))
        except OSError as exc:
            raise LiveError("connect %s:%d failed: %s"
                            % (self.host, self.port, exc.strerror or exc))
        if self.secure:
            if self.insecure:
                ctx = ssl._create_unverified_context()
            elif self.cafile:
                try:
                    ctx = ssl.create_default_context(cafile=self.cafile)
                except Exception as exc:
                    sock.close()
                    raise LiveError("cannot load CA file %s: %s"
                                    % (self.cafile, exc))
            else:
                ctx = ssl.create_default_context()
            try:
                sock = ctx.wrap_socket(sock, server_hostname=self.host)
            except ssl.SSLCertVerificationError as exc:
                try:
                    sock.close()
                except Exception:
                    pass
                raise LiveError(
                    "TLS certificate verification failed (%s); pass --insecure "
                    "for the self-signed/boringfail lab cert or --cafile <pem>"
                    % (exc.verify_message or exc))
            except Exception as exc:
                try:
                    sock.close()
                except Exception:
                    pass
                raise LiveError("TLS handshake failed: %s" % exc)
        self.sock = sock
        self.sock.settimeout(max(5.0, self.timeout + 5.0))
        self._handshake()
        return self

    def _handshake(self):
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        proto = "w18-ctl"
        lines = [
            "GET %s HTTP/1.1" % self.path,
            "Host: %s:%d" % (
                ("[%s]" % self.host) if ":" in self.host and not
                self.host.startswith("[") else self.host, self.port),
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: " + key,
            "Sec-WebSocket-Version: 13",
        ]
        if proto:
            lines.append("Sec-WebSocket-Protocol: " + proto)
        req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        self.sock.sendall(req)
        head = self._read_until(b"\r\n\r\n", 65536)
        text = head.decode("latin-1", "replace")
        status = text.split("\r\n", 1)[0].strip()
        if " 101 " not in (" " + status + " "):
            raise LiveError("websocket handshake refused: %s" % status[:160])
        hdrs = {}
        for line in text.split("\r\n")[1:]:
            if not line or ":" not in line:
                continue
            k, v = line.split(":", 1)
            hdrs.setdefault(k.strip().lower(), []).append(v.strip())
        accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        got = (hdrs.get("sec-websocket-accept") or [""])[0]
        if got != accept:
            raise LiveError("websocket accept mismatch")
        got_proto = (hdrs.get("sec-websocket-protocol") or [""])[0]
        if got_proto != proto:
            raise LiveError("websocket subprotocol mismatch")

    def _read_until(self, sep, limit=65536):
        data = b""
        while sep not in data:
            if len(data) > limit:
                raise LiveError("websocket handshake too large")
            try:
                chunk = self.sock.recv(4096)
            except (socket.timeout, TimeoutError):
                raise LiveError("timeout during websocket handshake")
            if not chunk:
                raise LiveError("connection closed during handshake")
            data += chunk
        head, self._buf = data.split(sep, 1)
        return head

    def _read_exact(self, n):
        while len(self._buf) < n:
            try:
                chunk = self.sock.recv(max(4096, n - len(self._buf)))
            except (socket.timeout, TimeoutError):
                raise LiveError("timeout waiting for websocket data")
            if not chunk:
                raise LiveError("websocket closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def send_frame(self, opcode, payload=b""):
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        if len(payload) > MAX_WS_MESSAGE:
            raise LiveError("outgoing websocket message too large")
        try:
            self.sock.sendall(_ws_mask_frame(opcode, payload))
        except OSError as exc:
            raise LiveError("websocket send failed: %s" % exc)

    def send_json(self, obj):
        raw = json.dumps(obj, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
        if len(raw) > MAX_WS_MESSAGE:
            raise LiveError("outgoing websocket message too large")
        self.send_frame(0x1, raw)

    def recv_json(self, timeout=None):
        wait = self.timeout if timeout is None else timeout
        deadline = time.monotonic() + max(0.05, wait)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise LiveError("timeout waiting for result")
            try:
                self.sock.settimeout(left)
            except OSError:
                pass
            b1, b2 = self._read_exact(2)
            fin = bool(b1 & 0x80)
            op = b1 & 0x0F
            masked = bool(b2 & 0x80)
            n = b2 & 0x7F
            if b1 & 0x70:
                raise LiveError("websocket protocol error: rsv bits")
            if masked:
                raise LiveError("websocket protocol error: masked server frame")
            if op >= 0x8:
                if not fin or n > 125:
                    raise LiveError("websocket protocol error: bad control frame")
            elif op == 0x0 or not fin:
                raise LiveError("websocket fragmentation rejected")
            elif op not in (0x1, 0x2):
                raise LiveError("websocket protocol error: unknown opcode")
            if n == 126:
                n = struct.unpack("!H", self._read_exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._read_exact(8))[0]
            if n > MAX_WS_MESSAGE:
                raise LiveError("websocket frame too large")
            payload = self._read_exact(n) if n else b""
            if op == 0x9:
                self.send_frame(0xA, payload)
                continue
            if op == 0xA:
                continue
            if op == 0x8:
                code = 0
                reason = ""
                if len(payload) >= 2:
                    code = struct.unpack("!H", payload[:2])[0]
                    reason = payload[2:].decode("utf-8", "replace")
                raise LiveError("websocket closed%s"
                                % ((" (%d %s)" % (code, reason)).rstrip()
                                   if code else ""))
            if op == 0x2:
                raise LiveError("binary websocket frame not supported")
            try:
                text = payload.decode("utf-8")
                return json.loads(text)
            except Exception as exc:
                raise LiveError("invalid JSON from server: %s" % exc)

    def _next_id(self, prefix="req"):
        self._id += 1
        return "%s-%d" % (prefix, self._id)

    def request(self, msg, timeout=None):
        req_id = msg.get("id")
        if req_id is None:
            req_id = self._next_id()
            msg["id"] = req_id
        self.send_json(msg)
        deadline = time.monotonic() + (self.timeout if timeout is None
                                       else timeout) + 5.0
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise LiveError("timeout waiting for server response")
            reply = self.recv_json(left)
            if not isinstance(reply, dict):
                continue
            if (reply.get("id") == req_id and
                    reply.get("type") not in ("hello", "auth")):
                if reply.get("type") == "error" and "ok" not in reply:
                    return {"ok": False, "error": reply.get("error", "error")}
                return reply

    def evaluate(self, expr, timeout=None, client=None):
        t = self.timeout if timeout is None else float(timeout)
        msg = {"type": "eval", "expr": expr,
               "timeoutMs": int(max(0.1, min(120.0, t)) * 1000)}
        if client:
            msg["client"] = client
        return self.request(msg, timeout=t)

    def list_clients(self):
        return self.request({"type": "list"})

    def close(self):
        if self.sock is not None:
            try:
                self.send_frame(0x8, struct.pack("!H", 1000))
            except Exception:
                pass
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


def parse_target(args):
    if args.url:
        u = urlsplit(args.url)
        scheme = (u.scheme or "").lower()
        if scheme not in ("wss", "ws", "https", "http"):
            raise LiveError("unsupported URL scheme: %r" % (u.scheme,))
        secure = scheme in ("wss", "https")
        host = u.hostname or "127.0.0.1"
        port = u.port or (443 if secure else 80)
        path = u.path or "/ctl/ws"
        if path == "/":
            path = "/ctl/ws"
        if u.query:
            path += "?" + u.query
        return host, port, path, secure
    return args.host, args.port, "/ctl/ws", True


def print_json(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":"),
                                ensure_ascii=False) + "\n")
    sys.stdout.flush()


def run_cli(argv=None):
    a = argparse.ArgumentParser(
        description="Evaluate JavaScript in a live=1 DFG page over /ctl/ws.")
    a.add_argument("--url", help="wss://host:port/ctl/ws (or https://host:port)")
    a.add_argument("--host", default=os.environ.get("W18_HOST") or "127.0.0.1")
    a.add_argument("--port", type=int,
                   default=int(os.environ.get("W18_PORT") or 8443))
    a.add_argument("--expr", default=None, help="expression to evaluate")
    a.add_argument("--interactive", action="store_true",
                   help="read one expression per stdin line (REPL)")
    a.add_argument("--timeout", type=float, default=10.0,
                   help="evaluation timeout in seconds (default 10)")
    a.add_argument("--client", default=None,
                   help="target page client id (default: most recent page)")
    a.add_argument("--insecure", action="store_true",
                   help="skip TLS certificate verification (lab cert)")
    a.add_argument("--cafile", default=None, help="PEM CA file to trust")
    a.add_argument("--list", action="store_true",
                   help="list connected page/controller clients")
    args = a.parse_args(argv)

    ws = None
    try:
        host, port, path, secure = parse_target(args)
        ws = LiveWS(host=host, port=port, path=path, secure=secure,
                    timeout=args.timeout,
                    insecure=args.insecure, cafile=args.cafile)
        ws.connect()
        if args.list:
            res = ws.list_clients()
            print_json(res)
            return 0 if res.get("clients") is not None else 1
        if args.interactive:
            if args.expr:
                res = ws.evaluate(args.expr, timeout=args.timeout,
                                  client=args.client)
                print_json(res)
            for line in sys.stdin:
                expr = line.rstrip("\r\n")
                if not expr.strip():
                    continue
                if expr.strip() in (":quit", ":exit", "exit", "quit"):
                    break
                try:
                    res = ws.evaluate(expr, timeout=args.timeout,
                                      client=args.client)
                except LiveError as exc:
                    print_json({"ok": False, "error": str(exc)})
                    continue
                print_json(res)
            return 0
        expr = args.expr
        if expr is None:
            if not sys.stdin.isatty():
                expr = sys.stdin.read()
            if expr is None or not str(expr).strip():
                raise LiveError("no expression given (use --expr or --interactive)")
        res = ws.evaluate(expr, timeout=args.timeout, client=args.client)
        print_json(res)
        return 0 if res.get("ok") else 1
    except LiveError as exc:
        print_json({"ok": False, "error": str(exc)})
        return 2
    except Exception as exc:
        print_json({"ok": False, "error": "internal: %s" % type(exc).__name__})
        return 2
    finally:
        if ws is not None:
            ws.close()


if __name__ == "__main__":
    sys.exit(run_cli())