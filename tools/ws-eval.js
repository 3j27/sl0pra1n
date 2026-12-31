/* ws-eval.js -- live WebSocket eval client for the DFG stage page.
 *
 * Loaded only by the server-injected window.__w18LiveHook after the DFG rows
 * finish (or on the rows/fatal failure path).  With live=0 this file is never
 * requested and no socket/timer exists on the page.
 *
 * Protocol (text JSON frames, server->page):
 *   {"id":"cmdN","expr":"...","timeoutMs":10000}
 * page->server reply:
 *   {"id":"cmdN","ok":true,"type":"...","value":...,"text":"...","truncated":false}
 *   {"id":"cmdN","ok":false,"error":"..."}
 * The page identifies itself with Sec-WebSocket-Protocol: w18-live (no token).
 * Connection health: the page sends {"type":"ping","id":"hbN"} every 5 s and
 * expects {"type":"pong","id":...} back; if no frame arrives for 16 s the
 * socket is dropped and reconnected immediately.  State is mirrored on
 * window.__w18LiveState / window.__w18LiveConnected and via api.state().
 * This file both evaluates expressions and serializes results in the page
 * realm; serialization is bounded and never throws.
 */
(function (root) {
  'use strict';

  var VERSION = 1;
  var MAX_DEPTH = 5;
  var MAX_ITEMS = 128;
  var MAX_KEYS = 128;
  var MAX_STRING = 16384;
  var MAX_STACK = 8192;
  var TOTAL_BUDGET = 262144;
  var MAX_REPLY_JSON = 512 * 1024;
  var DEFAULT_TIMEOUT_MS = 10000;
  var MAX_TIMEOUT_MS = 120000;

  function tagOf(v) {
    try { return Object.prototype.toString.call(v); } catch (e) { return "[object Object]"; }
  }

  function safeName(e) {
    try {
      if (e && typeof e === "object") {
        var n = e.name || (e.constructor && e.constructor.name);
        if (n) return String(n);
      }
      return typeof e;
    } catch (x) { return "Error"; }
  }

  function bigIntText(v) {
    try {
      var neg = v < BigInt(0);
      var s = v.toString(16);
      if (s.charAt(0) === "-") s = s.slice(1);
      return (neg ? "-0x" : "0x") + s;
    } catch (e) { return "0x0"; }
  }

  function symbolText(v) {
    try { return String(v); } catch (e) { return "Symbol()"; }
  }

  function functionText(v) {
    try {
      var n = v && v.name;
      return "[Function" + (n ? " " + String(n) : "") + "]";
    } catch (e) { return "[Function]"; }
  }

  function takeBudget(state, n) {
    n = Number(n) || 0;
    if (state.budget <= 0) { state.truncated = true; return false; }
    if (n > state.budget) {
      state.truncated = true;
      state.budget = 0;
      return false;
    }
    state.budget -= n;
    return true;
  }

  function clipString(value, cap, state) {
    var s;
    try { s = String(value); } catch (e) { return "[Unstringable]"; }
    if (s.length > cap) {
      s = s.slice(0, cap) + "\u2026(+" + (s.length - cap) + ")";
      state.truncated = true;
    }
    if (state.budget <= 0) {
      state.truncated = true;
      return "[BudgetExceeded]";
    }
    if (s.length > state.budget) {
      s = s.slice(0, state.budget);
      state.truncated = true;
      state.budget = 0;
    } else {
      state.budget -= s.length;
    }
    return s;
  }

  function defineKey(out, k, val) {
    try {
      Object.defineProperty(out, k, {
        value: val, enumerable: true, configurable: true, writable: true
      });
    } catch (e) {
      try { if (k !== "__proto__") out[k] = val; } catch (x) {}
    }
  }

  function isWindowLike(v) {
    if (!v || typeof v !== "object") return false;
    if (v === root && typeof root.location !== "undefined") return true;
    try {
      if (v.window === v && v.self === v) return true;
    } catch (e) {}
    try {
      if (v.window === v && v.document && v.location &&
          typeof v.setTimeout === "function") return true;
    } catch (e) {}
    return false;
  }

  function isNodeLike(v) {
    if (!v || typeof v !== "object") return false;
    try {
      return typeof v.nodeType === "number" && typeof v.nodeName === "string";
    } catch (e) { return false; }
  }

  function isErrorLike(v) {
    if (!v || typeof v !== "object") return false;
    try { if (typeof Error !== "undefined" && v instanceof Error) return true; } catch (e) {}
    var tag = tagOf(v);
    if (tag === "[object Error]" || tag === "[object DOMException]") return true;
    try {
      return typeof v.name === "string" && typeof v.message === "string" &&
             typeof v.stack === "string";
    } catch (e) { return false; }
  }

  function windowSummary(v, state) {
    var href = "", title = "";
    try { if (v.location && v.location.href) href = String(v.location.href); } catch (e) {}
    try { if (v.document && v.document.title) title = String(v.document.title); } catch (e) {}
    var s = "[Window" + (href ? " href=" + href : "") +
            (title ? " title=" + title : "") + "]";
    return clipString(s, 1024, state);
  }

  function nodeSummary(v, state) {
    try {
      var nt = v.nodeType;
      if (nt === 9) return "#document";
      if (nt === 3) return "#text";
      if (nt === 8) return "#comment";
      var nm = String(v.nodeName || v.tagName || "node").toLowerCase();
      var id = "";
      var cls = "";
      try { if (v.id) id = String(v.id); } catch (e) {}
      try {
        var c = v.className;
        if (c && typeof c === "object" && typeof c.baseVal === "string") c = c.baseVal;
        if (typeof c === "string") cls = c.trim().replace(/\s+/g, ".");
      } catch (e) {}
      var s = "<" + nm + (id ? "#" + id : "") + (cls ? "." + cls : "") + ">";
      return clipString(s, 512, state);
    } catch (e) { return "[Node]"; }
  }

  function errorInfo(e, state) {
    var name = "Error", message = "", stack = "";
    try { if (e && e.name != null) name = String(e.name); } catch (x) {}
    try {
      if (e && e.message != null) message = String(e.message);
      else message = String(e);
    } catch (x) {}
    try { if (e && e.stack != null) stack = String(e.stack); } catch (x) {}
    name = clipString(name, 200, state);
    message = clipString(message, MAX_STRING, state);
    stack = clipString(stack, MAX_STACK, state);
    var text = clipString(name + ": " + message +
                          (stack ? "\n" + stack : ""), MAX_STRING, state);
    return { name: name, message: message, stack: stack, text: text };
  }

  function describe(value, depth, state, stack) {
    if (value === null) return { type: "null", value: null, text: "null" };
    var t = typeof value;
    if (t === "undefined") return { type: "undefined", value: null, text: "undefined" };
    if (t === "string") {
      var s = clipString(value, MAX_STRING, state);
      return { type: "string", value: s, text: s };
    }
    if (t === "number") {
      if (value !== value || value === Infinity || value === -Infinity) {
        var ns = String(value);
        return { type: "number", value: ns, text: ns };
      }
      return { type: "number", value: value, text: String(value) };
    }
    if (t === "boolean") {
      return { type: "boolean", value: value, text: value ? "true" : "false" };
    }
    if (t === "bigint") {
      var bs = bigIntText(value);
      return { type: "bigint", value: bs, text: bs };
    }
    if (t === "symbol") {
      var ss = clipString(symbolText(value), 1024, state);
      return { type: "symbol", value: ss, text: ss };
    }
    if (t === "function") {
      var fs = clipString(functionText(value), 1024, state);
      return { type: "function", value: fs, text: fs };
    }
    if (t !== "object") {
      return { type: "unknown", value: "[Unserializable]", text: "[Unserializable]" };
    }
    if (stack.indexOf(value) !== -1) {
      return { type: "circular", value: "[Circular]", text: "[Circular]" };
    }
    if (depth > MAX_DEPTH) {
      state.truncated = true;
      return { type: "depth", value: "[MaxDepth]", text: "[MaxDepth]" };
    }
    if (isWindowLike(value)) {
      var ws = windowSummary(value, state);
      return { type: "window", value: ws, text: ws };
    }
    if (isNodeLike(value)) {
      var nd = nodeSummary(value, state);
      return { type: "node", value: nd, text: nd };
    }
    if (isErrorLike(value)) {
      var ei = errorInfo(value, state);
      return {
        type: "error",
        value: { name: ei.name, message: ei.message, stack: ei.stack },
        text: ei.text
      };
    }
    var tag = tagOf(value);
    if (tag === "[object Date]") {
      var ds;
      try { ds = value.toISOString(); } catch (e) { ds = "[Date]"; }
      ds = clipString(ds, 512, state);
      return { type: "date", value: ds, text: ds };
    }
    if (tag === "[object RegExp]") {
      var rs = clipString(String(value), 1024, state);
      return { type: "regexp", value: rs, text: rs };
    }
    if (Array.isArray(value)) {
      return arrayNode(value, depth, state, stack);
    }
    if (typeof ArrayBuffer !== "undefined" && ArrayBuffer.isView &&
        ArrayBuffer.isView(value)) {
      return typedArrayNode(value, depth, state, stack);
    }
    if (tag === "[object Map]") {
      return mapSetNode(value, depth, state, stack, true);
    }
    if (tag === "[object Set]") {
      return mapSetNode(value, depth, state, stack, false);
    }
    return objectNode(value, depth, state, stack);
  }

  function plain(value, depth, state, stack) {
    if (value === undefined) return "undefined";
    var t = typeof value;
    if (t === "bigint") return bigIntText(value);
    if (t === "symbol") return clipString(symbolText(value), 1024, state);
    if (t === "function") return clipString(functionText(value), 1024, state);
    return describe(value, depth, state, stack).value;
  }

  function arrayNode(value, depth, state, stack) {
    var len = 0;
    try { len = value.length >>> 0; } catch (e) { len = 0; }
    var lim = Math.min(len, MAX_ITEMS);
    if (len > MAX_ITEMS) state.truncated = true;
    var out = [];
    stack.push(value);
    try {
      for (var i = 0; i < lim; i++) {
        if (state.budget <= 0) { state.truncated = true; break; }
        var item;
        try {
          var has = (i in value);
          item = has ? plain(value[i], depth + 1, state, stack) : "[Hole]";
        } catch (e) {
          item = "[Throws: " + safeName(e) + "]";
        }
        out.push(item);
      }
    } finally {
      stack.pop();
    }
    return { type: "array", value: out, text: "[Array(" + len + ")]" };
  }

  function typedArrayNode(value, depth, state, stack) {
    var kind = "TypedArray";
    try {
      kind = (value.constructor && value.constructor.name) ||
             tagOf(value).slice(8, -1) || kind;
    } catch (e) {}
    var byteLength = 0;
    try { byteLength = value.byteLength >>> 0; } catch (e) {}
    var len = 0;
    try { if (typeof value.length === "number") len = value.length >>> 0; } catch (e) {}
    var lim = Math.min(len, MAX_ITEMS);
    if (len > MAX_ITEMS) state.truncated = true;
    var vals = [];
    stack.push(value);
    try {
      for (var i = 0; i < lim; i++) {
        if (state.budget <= 0) { state.truncated = true; break; }
        var item;
        try { item = plain(value[i], depth + 1, state, stack); }
        catch (e) { item = "[Throws: " + safeName(e) + "]"; }
        vals.push(item);
      }
    } finally {
      stack.pop();
    }
    var obj = { kind: kind, byteLength: byteLength };
    if (typeof value.length === "number") {
      obj.length = len;
      obj.values = vals;
    }
    var text = "[" + kind + (obj.length !== undefined ? " length=" + len : "") + "]";
    return { type: "typedarray", value: obj, text: text };
  }

  function mapSetNode(value, depth, state, stack, isMap) {
    var size = 0;
    try { size = value.size >>> 0; } catch (e) {}
    var items = [];
    if (size > MAX_ITEMS) state.truncated = true;
    stack.push(value);
    try {
      if (isMap) {
        var it = null;
        try { it = value.entries(); } catch (e) {}
        var n = 0;
        while (it && n < MAX_ITEMS && state.budget > 0) {
          var step = null;
          try { step = it.next(); } catch (e) { break; }
          if (!step || step.done) break;
          var pair = step.value || [];
          items.push([
            plain(pair[0], depth + 1, state, stack),
            plain(pair[1], depth + 1, state, stack)
          ]);
          n++;
        }
        var label = "Map";
        var obj = { kind: label, size: size, entries: items };
        if (size > n) state.truncated = true;
        return { type: "map", value: obj, text: "[Map(" + size + ")]" };
      }
      var sit = null;
      try { sit = value.values(); } catch (e) {}
      var sj = 0;
      while (sit && sj < MAX_ITEMS && state.budget > 0) {
        var sstep = null;
        try { sstep = sit.next(); } catch (e) { break; }
        if (!sstep || sstep.done) break;
        items.push(plain(sstep.value, depth + 1, state, stack));
        sj++;
      }
      if (size > sj) state.truncated = true;
      return { type: "set", value: { kind: "Set", size: size, values: items },
               text: "[Set(" + size + ")]" };
    } finally {
      stack.pop();
    }
  }

  function objectNode(value, depth, state, stack) {
    var keys;
    try { keys = Object.keys(value); }
    catch (e) {
      state.truncated = true;
      return { type: "object", value: "[Unserializable]",
               text: "[Unserializable]" };
    }
    var lim = Math.min(keys.length, MAX_KEYS);
    if (keys.length > MAX_KEYS) state.truncated = true;
    var out = {};
    stack.push(value);
    try {
      for (var i = 0; i < lim; i++) {
        if (state.budget <= 0) { state.truncated = true; break; }
        var k = String(keys[i]);
        k = clipString(k, 512, state);
        var item;
        try { item = plain(value[keys[i]], depth + 1, state, stack); }
        catch (e) { item = "[Throws: " + safeName(e) + "]"; }
        defineKey(out, k, item);
      }
    } finally {
      stack.pop();
    }
    return { type: "object", value: out,
             text: "[Object" + (keys.length ? " keys=" + keys.length : "") + "]" };
  }

  function serializeValue(value) {
    var state = { budget: TOTAL_BUDGET, truncated: false };
    var out;
    try {
      out = describe(value, 0, state, []);
    } catch (e) {
      out = { type: "object", value: "[Unserializable: " + safeName(e) + "]",
              text: "[Unserializable]" };
      state.truncated = true;
    }
    return {
      type: String(out.type || "object"),
      value: out.value === undefined ? null : out.value,
      text: String(out.text === undefined ? "" : out.text),
      truncated: !!(out.truncated || state.truncated)
    };
  }

  function utf8Length(s) {
    try {
      if (typeof TextEncoder !== "undefined") {
        return new TextEncoder().encode(s).length;
      }
    } catch (e) {}
    var n = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) n += 1;
      else if (c < 0x800) n += 2;
      else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length) {
        n += 4; i += 1;
      } else n += 3;
    }
    return n;
  }

  function replyOk(value) {
    var s = serializeValue(value);
    var rep = {
      ok: true,
      type: s.type,
      value: s.value,
      text: s.text,
      truncated: !!s.truncated
    };
    var raw = null;
    try { raw = JSON.stringify(rep); } catch (e) { raw = null; }
    if (raw === null || utf8Length(raw) > MAX_REPLY_JSON) {
      var txt = String(s.text || "").slice(0, 65536);
      return {
        ok: true, type: "string", value: txt, text: txt, truncated: true
      };
    }
    return rep;
  }

  function replyError(e) {
    var state = { budget: TOTAL_BUDGET, truncated: false };
    var info;
    try {
      info = errorInfo(e, state);
    } catch (x) {
      info = { name: "Error", message: "unserializable error", stack: "",
               text: "Error: unserializable error" };
    }
    return {
      ok: false,
      type: "error",
      error: info.text,
      text: info.text
    };
  }

  function evalExprText(expr) {
    /* Expressions and statement lists evaluate in the page realm via
       indirect eval; its completion value is the result.  A leading
       `return ...` is wrapped as a function body for convenience.
       Top-level await is not supported directly: return a Promise from an
       async IIFE, e.g. `(async () => { ... })()`, and it is awaited. */
    var trimmed = String(expr).replace(/^\s+/, "");
    if (/^return(?:\s|\{|\()|^return$/.test(trimmed)) {
      return "(function(){" + expr + "\n})()";
    }
    return expr;
  }

  function evaluate(expr, timeoutMs, done) {
    var finished = false;
    var timer = null;
    var timeout = Number(timeoutMs);
    if (!isFinite(timeout) || timeout <= 0) timeout = DEFAULT_TIMEOUT_MS;
    timeout = Math.min(timeout, MAX_TIMEOUT_MS);
    function finish(rep) {
      if (finished) return;
      finished = true;
      if (timer !== null) {
        try { clearTimeout(timer); } catch (e) {}
        timer = null;
      }
      try { done(rep); } catch (e) {}
    }
    if (typeof expr !== "string") {
      finish({ ok: false, type: "error", error: "expr must be a string",
               text: "expr must be a string" });
      return;
    }
    try {
      timer = setTimeout(function () {
        finish({ ok: false, type: "error", error: "timeout", text: "timeout" });
      }, timeout);
    } catch (e) {}
    var out;
    try {
      out = (0, eval)(evalExprText(expr));
    } catch (e) {
      finish(replyError(e));
      return;
    }
    var isThenable = false;
    try {
      isThenable = !!(out && (typeof out === "object" || typeof out === "function") &&
                      typeof out.then === "function");
    } catch (e) {
      finish(replyError(e));
      return;
    }
    if (isThenable) {
      try {
        out.then(function (v) { finish(replyOk(v)); },
                 function (e) { finish(replyError(e)); });
      } catch (e) {
        finish(replyError(e));
      }
      return;
    }
    finish(replyOk(out));
  }

  var HEARTBEAT_MS = 5000;
  var HEARTBEAT_TIMEOUT_MS = 16000;
  var conn = {
    cfg: null,
    started: false,
    stopped: false,
    ws: null,
    attempt: 0,
    reconnectTimer: null,
    state: "idle",
    connected: false,
    stateSince: 0,
    connectedSince: null,
    lastRxAt: null,
    lastCloseAt: null,
    nextRetryAt: null,
    lastError: null,
    pingTimer: null,
    pingSeq: 0,
    pings: 0,
    pongs: 0,
    drops: 0,
    eventsBound: false
  };

  function stateSnapshot() {
    return {
      available: true,
      state: conn.state,
      connected: conn.connected,
      attempt: conn.attempt,
      stateSince: conn.stateSince || null,
      connectedSince: conn.connectedSince,
      lastRxAt: conn.lastRxAt,
      lastCloseAt: conn.lastCloseAt,
      nextRetryAt: conn.nextRetryAt,
      lastError: conn.lastError,
      pings: conn.pings,
      pongs: conn.pongs,
      drops: conn.drops
    };
  }

  function publishState() {
    var s = stateSnapshot();
    try {
      root.__w18LiveState = s;
      root.__w18LiveConnected = !!s.connected;
    } catch (e) {}
    try {
      if (typeof root.dispatchEvent === "function" &&
          typeof root.CustomEvent === "function") {
        root.dispatchEvent(new root.CustomEvent("w18-live-state", { detail: s }));
      }
    } catch (e) {}
  }

  function setState(state, extra) {
    if (conn.state !== state) conn.stateSince = Date.now();
    conn.state = state;
    conn.connected = state === "connected";
    if (extra) {
      for (var k in extra) {
        if (Object.prototype.hasOwnProperty.call(extra, k)) conn[k] = extra[k];
      }
    }
    publishState();
  }

  function notify(tag, text) {
    try {
      if (typeof root.beacon === "function") root.beacon(tag, text || "");
    } catch (e) {}
  }

  function wsUrl(cfg) {
    var loc = root.location || {};
    var secure = String(loc.protocol || "").toLowerCase() === "https:";
    var host = loc.host || "127.0.0.1";
    var path = (cfg && cfg.path) || "/ctl/ws";
    return (secure ? "wss://" : "ws://") + host + path;
  }

  function clearPing() {
    if (conn.pingTimer !== null) {
      try { clearInterval(conn.pingTimer); } catch (e) {}
      conn.pingTimer = null;
    }
  }

  function startPing(ws) {
    clearPing();
    function tick() {
      if (conn.ws !== ws || conn.stopped) return;
      if (ws.readyState !== 1) return;
      var now = Date.now();
      if (conn.lastRxAt && now - conn.lastRxAt > HEARTBEAT_TIMEOUT_MS) {
        handleDrop(ws, "heartbeat-timeout");
        if (conn.started && !conn.stopped) {
          if (conn.reconnectTimer !== null) {
            try { clearTimeout(conn.reconnectTimer); } catch (e) {}
            conn.reconnectTimer = null;
          }
          conn.attempt = 0;
          connect();
        }
        return;
      }
      conn.pingSeq += 1;
      conn.pings += 1;
      try {
        ws.send(JSON.stringify({ type: "ping", id: "hb" + conn.pingSeq,
                                 ts: now }));
      } catch (e) {
        handleDrop(ws, "ping-send-failed");
      }
    }
    try { conn.pingTimer = setInterval(tick, HEARTBEAT_MS); } catch (e) {}
  }

  function scheduleReconnect() {
    if (conn.stopped) { setState("stopped"); return; }
    conn.attempt += 1;
    var exp = Math.min(conn.attempt - 1, 5);
    var delay = Math.min(10000, 500 * Math.pow(2, exp));
    try { delay += Math.floor(Math.random() * 250); } catch (e) {}
    conn.nextRetryAt = Date.now() + delay;
    setState("reconnecting");
    try {
      conn.reconnectTimer = setTimeout(function () {
        conn.reconnectTimer = null;
        connect();
      }, delay);
    } catch (e) {}
  }

  function handleDrop(ws, reason) {
    if (conn.ws !== ws) return;
    conn.ws = null;
    clearPing();
    conn.lastCloseAt = Date.now();
    if (reason) conn.lastError = String(reason);
    conn.drops += 1;
    try { ws.close(); } catch (e) {}
    if (conn.stopped) { setState("stopped"); return; }
    notify("dfg/live", "disconnected" + (reason ? ":" + reason : ""));
    scheduleReconnect();
  }

  function handleMessage(data) {
    var msg;
    try { msg = JSON.parse(String(data)); } catch (e) { return; }
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "pong") {
      conn.pongs += 1;
      publishState();
      return;
    }
    if (msg.type === "heartbeat") return;
    if (msg.type === "cancel") return;
    if (typeof msg.id !== "string" || typeof msg.expr !== "string") return;
    var timeout = Number(msg.timeoutMs);
    if (!isFinite(timeout) || timeout <= 0) timeout = DEFAULT_TIMEOUT_MS;
    timeout = Math.min(timeout, MAX_TIMEOUT_MS);
    evaluate(msg.expr, timeout, function (rep) {
      rep.id = msg.id;
      var ws = conn.ws;
      if (!ws || ws.readyState !== 1) return;
      var raw;
      try { raw = JSON.stringify(rep); }
      catch (e) {
        raw = JSON.stringify({ id: msg.id, ok: false,
                               error: "serialize failed", type: "error" });
      }
      if (utf8Length(raw) > MAX_REPLY_JSON) {
        var txt = String(rep.text || "").slice(0, 65536);
        raw = JSON.stringify({ id: msg.id, ok: true, type: "string",
                               value: txt, text: txt, truncated: true });
      }
      try { ws.send(raw); } catch (e) {}
    });
  }

  function connect() {
    if (conn.stopped || !conn.cfg) return;
    var W = root.WebSocket;
    if (typeof W !== "function") {
      if (typeof WebSocket === "function") W = WebSocket;
      else {
        conn.lastError = "no-websocket";
        scheduleReconnect();
        return;
      }
    }
    conn.nextRetryAt = null;
    setState(conn.attempt > 0 ? "reconnecting" : "connecting");
    var ws;
    try {
      ws = new W(wsUrl(conn.cfg), ["w18-live"]);
    } catch (e) {
      conn.lastError = String(e && e.message || e);
      scheduleReconnect();
      return;
    }
    conn.ws = ws;
    ws.onopen = function () {
      if (conn.ws !== ws) return;
      conn.attempt = 0;
      conn.nextRetryAt = null;
      conn.lastError = null;
      conn.connectedSince = Date.now();
      conn.lastRxAt = Date.now();
      setState("connected");
      startPing(ws);
      notify("dfg/live", "connected");
    };
    ws.onmessage = function (ev) {
      if (conn.ws !== ws) return;
      conn.lastRxAt = Date.now();
      try { handleMessage(ev && ev.data); } catch (e) {}
    };
    ws.onerror = function () {
      if (conn.ws !== ws) return;
      conn.lastError = "websocket-error";
      publishState();
    };
    ws.onclose = function (ev) {
      if (conn.ws !== ws) return;
      handleDrop(ws, "close" + (ev && ev.code != null ? ":" + ev.code : ""));
    };
  }

  function wakeReconnect() {
    if (!conn.started || conn.stopped) return;
    var ws = conn.ws;
    var stale = !!(ws && ws.readyState === 1 && conn.lastRxAt &&
      (Date.now() - conn.lastRxAt > HEARTBEAT_TIMEOUT_MS));
    if (stale) {
      handleDrop(ws, "heartbeat-timeout");
      if (conn.started && !conn.stopped) {
        if (conn.reconnectTimer !== null) {
          try { clearTimeout(conn.reconnectTimer); } catch (e) {}
          conn.reconnectTimer = null;
        }
        conn.attempt = 0;
        connect();
      }
      return;
    }
    if (!ws || ws.readyState > 1) {
      if (conn.reconnectTimer !== null) {
        try { clearTimeout(conn.reconnectTimer); } catch (e) {}
        conn.reconnectTimer = null;
      }
      if (ws) {
        conn.ws = null;
        try { ws.close(); } catch (e) {}
      }
      conn.attempt = 0;
      connect();
    }
  }

  function bindWakeEvents() {
    if (conn.eventsBound) return;
    conn.eventsBound = true;
    try {
      var d = root.document;
      if (d && typeof d.addEventListener === "function") {
        d.addEventListener("visibilitychange", function () {
          if (!d.hidden) wakeReconnect();
        });
      }
    } catch (e) {}
    try {
      if (typeof root.addEventListener === "function") {
        root.addEventListener("online", wakeReconnect);
        root.addEventListener("pageshow", wakeReconnect);
        root.addEventListener("focus", wakeReconnect);
      }
    } catch (e) {}
  }

  function start(cfg) {
    if (conn.started && !conn.stopped) return;
    bindWakeEvents();
    conn.cfg = cfg || root.__w18LiveCfg || {};
    conn.started = true;
    conn.stopped = false;
    conn.attempt = 0;
    conn.lastError = null;
    conn.connectedSince = null;
    conn.lastRxAt = null;
    conn.lastCloseAt = null;
    conn.nextRetryAt = null;
    conn.drops = 0;
    conn.pingSeq = 0;
    conn.pings = 0;
    conn.pongs = 0;
    conn.state = "idle";
    conn.connected = false;
    connect();
  }

  function stop() {
    conn.stopped = true;
    conn.started = false;
    if (conn.reconnectTimer !== null) {
      try { clearTimeout(conn.reconnectTimer); } catch (e) {}
      conn.reconnectTimer = null;
    }
    clearPing();
    var ws = conn.ws;
    conn.ws = null;
    if (ws) {
      try { ws.close(); } catch (e) {}
    }
    conn.attempt = 0;
    conn.nextRetryAt = null;
    setState("stopped");
  }

  var api = {
    version: VERSION,
    serializeValue: serializeValue,
    evaluate: evaluate,
    start: start,
    stop: stop,
    state: stateSnapshot,
    reconnectNow: wakeReconnect,
    handleMessage: handleMessage,
    wsUrl: wsUrl,
    _internals: {
      heartbeatMs: HEARTBEAT_MS,
      heartbeatTimeoutMs: HEARTBEAT_TIMEOUT_MS,
      describe: describe,
      replyOk: replyOk,
      replyError: replyError,
      constants: {
        MAX_DEPTH: MAX_DEPTH,
        MAX_ITEMS: MAX_ITEMS,
        MAX_KEYS: MAX_KEYS,
        MAX_STRING: MAX_STRING,
        TOTAL_BUDGET: TOTAL_BUDGET,
        MAX_REPLY_JSON: MAX_REPLY_JSON
      }
    }
  };

  root.__W18Live = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof window !== "undefined" ? window : globalThis);