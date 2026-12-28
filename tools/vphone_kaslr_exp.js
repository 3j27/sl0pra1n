/* vphone_kaslr_exp.js -- in-page decmpfs / pageout grooming harness
 * for the vPhone testbed (Guava/Lemon).  Config via window.__vkgCfg; state in
 * window.__vkg.  Works with S=0 (Guava) or any explicit expectedS.
 *
 * Modes:
 *   fresh  -- fresh-file decmpfs draws (fastFresh raw mkstemp + calibrated fd)
 *             with optional writev pressure, worker churn and mid-churn.
 *   reuse  -- one mkstemp session sampled repeatedly (head-lock control).
 *   eA     -- Kimi E-A ordering: dirty prime -> spawn W -> kill -> quiet decay
 *             T -> start sampler -> one short press -> draw with no drip.
 *   pulse  -- GLM pulse shape: dirty prime -> workers -> kill -> optional decay
 *             -> sampler with one initial press and periodic press(3,1) pulses.
 *
 * No reboot, no Air assumptions: baseline checks window.sys.kaslr, __pg.g===1
 * and (if configured) expectedS; disk guard uses sys.statfs on the PluginKit
 * tmp.  Unlink is sandbox-denied, so pressure cleanup uses truncatePath.
 */
var W = window, s = W.sys || W.NCSYS, k = s && s.kaslr;
if (!k) return "no-kaslr";
if (W.__vkg && W.__vkg.running) return "already-running phase=" + W.__vkg.phase;
var cfg = W.__vkgCfg || {};
function num(v, d) { v = Number(v); return isFinite(v) ? v : d; }
var C = {
  mode: String(cfg.mode || "fresh"),
  maxSamples: num(cfg.maxSamples, 120),
  paceMs: num(cfg.paceMs, 150),
  pressureCalls: num(cfg.pressureCalls, 0),
  pressureBufMB: num(cfg.pressureBufMB, 8),
  callsPerPressureFile: num(cfg.callsPerPressureFile, 2),
  workers: num(cfg.workers, 0),
  workerIdleMs: num(cfg.workerIdleMs, 1500),
  waitAfterChurnMs: num(cfg.waitAfterChurnMs, 5000),
  midChurnEvery: num(cfg.midChurnEvery, 0),
  midChurnCount: num(cfg.midChurnCount, 60),
  midChurnIdleMs: num(cfg.midChurnIdleMs, 1500),
  midChurnWaitMs: num(cfg.midChurnWaitMs, 2000),
  keepPressure: cfg.keepPressure === true,
  keepDirty: cfg.keepDirty !== false,
  bfreeFloorGiB: num(cfg.bfreeFloorGiB, 8),
  stopOnChain: cfg.stopOnChain !== false,
  captureHex: cfg.captureHex !== false,
  captureMax: num(cfg.captureMax, 4),
  captureKptr: num(cfg.captureKptr, 8),
  cleanKptrAlert: num(cfg.cleanKptrAlert, 4),
  fastFresh: cfg.fastFresh !== false,
  prefix: cfg.prefix || "vkg",
  expectedS: (cfg.expectedS != null ? String(cfg.expectedS) : null),
  // eA / pulse
  primePresses: num(cfg.primePresses, 4),
  primeMB: num(cfg.primeMB, 8),
  primeCalls: num(cfg.primeCalls, 8),
  decayMs: num(cfg.decayMs, 90000),
  eAPressMB: num(cfg.eAPressMB, 8),
  eAPressCalls: num(cfg.eAPressCalls, 2),
  drawMs: num(cfg.drawMs, 90000),
  pulseEveryMs: num(cfg.pulseEveryMs, 4000),
  pulseMB: num(cfg.pulseMB, 3),
  pulseCalls: num(cfg.pulseCalls, 1),
  pulseUntilMs: num(cfg.pulseUntilMs, 90000),
  pulseMax: num(cfg.pulseMax, 24),
  initialPressMB: num(cfg.initialPressMB, 8),
  initialPressCalls: num(cfg.initialPressCalls, 8),
  initialPressDelayMs: num(cfg.initialPressDelayMs, 3500),
  headEatKB: num(cfg.headEatKB, 0),
  headEatRing: num(cfg.headEatRing, 64),
  holdMB: num(cfg.holdMB, 0),
  preDelayMs: num(cfg.preDelayMs, 0),
  // draw-file eviction (truncate the open draw fd to 1 byte before close)
  truncateDraw: cfg.truncateDraw === true,
  // interleaved mode: workers+press events injected during the draw loop
  interleaveEvery: num(cfg.interleaveEvery, 0),
  interleaveWorkers: num(cfg.interleaveWorkers, num(cfg.workers, 0)),
  interleaveIdleMs: num(cfg.interleaveIdleMs, num(cfg.workerIdleMs, 1500)),
  interleaveWaitMs: num(cfg.interleaveWaitMs, 0),
  interleavePressMB: num(cfg.interleavePressMB, num(cfg.eAPressMB, 8)),
  interleavePressCalls: num(cfg.interleavePressCalls, num(cfg.eAPressCalls, 8)),
  interleaveInitialPressCalls: num(cfg.interleaveInitialPressCalls, num(cfg.interleavePressCalls, num(cfg.eAPressCalls, 8))),
  interleaveInitialPressMB: num(cfg.interleaveInitialPressMB, num(cfg.interleavePressMB, num(cfg.eAPressMB, 8)))
};

function holdState() {
  var st = null;
  try { st = s.status ? s.status() : null; } catch (e) {}
  return {
    w18status: (typeof W.w18status !== "undefined" ? W.w18status : null),
    w18ready: (typeof W.w18ready !== "undefined" ? W.w18ready : null),
    pg: W.__pg ? W.__pg.g : null,
    S: st ? String(st.S) : null
  };
}
function holdWhy(base) {
  var h = holdState();
  if (String(h.w18status) !== String(base.w18status)) return "w18status " + base.w18status + "->" + h.w18status;
  if (String(h.pg) !== String(base.pg)) return "pg " + base.pg + "->" + h.pg;
  if (String(h.S) !== String(base.S)) return "S " + base.S + "->" + h.S;
  return null;
}
var base = holdState();
if (base.pg !== 1) return "baseline-bad " + JSON.stringify(base);
if (base.w18status != null && String(base.w18status) !== "ready")
  return "baseline-bad " + JSON.stringify(base);
if (C.expectedS != null && String(base.S) !== C.expectedS)
  return "baseline-bad expectedS=" + C.expectedS + " " + JSON.stringify(base);

var T = W.__vkg = {
  running: true, done: false, stop: null, err: null, abort: null,
  phase: "start", mode: C.mode, cfg: C, t0: Date.now(),
  log: [], samples: 0, ok: 0, fail: 0, foreign: 0, kptrMax: 0, kptrSum: 0,
  chainPages: 0, chainBest: 0, framePairs: 0, stackPages: 0,
  cleanKptrMax: 0, cleanKptrSum: 0, cleanSampleCount: 0,
  words: [], wordSeen: {}, bandLos: [], bandLosSeen: {}, cleanLos: [],
  chainDetails: [], hits: [], topHits: [], kptrHist: [], drawLog: [],
  distinctFirst32: {}, distinctCount: 0, dupDraws: 0, first32s: [],
  pressureCalls: 0, pressureBytes: 0, pressPaths: [], pressLog: [],
  workers: 0, spawnFail: 0, liveWorkers: [],
  snapHex: [], snapMeta: [], sampleFd: null, fastDraws: 0,
  fastCalibrations: 0, fastFallbacks: 0, tKill: 0, tPressEnd: 0,
  eAPress: null, tStart: 0, bfree: null, lastBfree: null, holdCheck: null,
  headRing: [], headEatKB: 0, pokes: 0, pokeBytes: 0, pulseLog: [],
  truncatedDraws: 0, truncateErrs: 0, interleaveEvents: 0
};
function log(x) {
  T.log.push(new Date().toISOString().slice(11, 19) + " " + x);
  if (T.log.length > 500) T.log.shift();
}
function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
function bfree() {
  try {
    var cr = k.containerPath();
    if (!cr || !cr.ok) return null;
    var st = s.statfs(cr.root + "/tmp");
    if (!st || st.e) return null;
    var bs = Number(st.bsize) || 4096;
    return { bfree: Number(st.bfree), bsize: bs,
             bfreeGiB: +(Number(st.bfree) * bs / 1073741824).toFixed(2) };
  } catch (e) { return null; }
}
function pushWord(lo) {
  if (!lo) return false;
  var v = lo >>> 0;
  if (!v || T.wordSeen[v] || T.words.length >= 2048) return false;
  T.wordSeen[v] = 1; T.words.push(v); return true;
}
function cleanBandCount(v) {
  var n = 0;
  if (!v || v.length < 65536) return 0;
  for (var o = 0; o + 8 <= 65536; o += 8) {
    if (v[o + 5] === 0xfe && v[o + 6] === 0xff && v[o + 7] === 0xff &&
        v[o + 4] < 0x80 &&
        !(v[o] === 0xff && v[o + 1] === 0xff && v[o + 2] === 0xff && v[o + 3] === 0xff)) n++;
  }
  return n;
}
function cleanBandLos(v) {
  var out = [];
  if (!v || v.length < 65536) return out;
  for (var o = 0; o + 8 <= 65536; o += 8) {
    if (v[o + 5] === 0xfe && v[o + 6] === 0xff && v[o + 7] === 0xff &&
        v[o + 4] < 0x80 &&
        !(v[o] === 0xff && v[o + 1] === 0xff && v[o + 2] === 0xff && v[o + 3] === 0xff)) {
      var lo = (v[o] | (v[o + 1] << 8) | (v[o + 2] << 16) | (v[o + 3] << 24)) >>> 0;
      if (lo) out.push(lo);
    }
  }
  return out;
}
function pushBandLo(lo) {
  if (!lo) return false;
  var v = lo >>> 0;
  if (!v) return false;
  pushWord(v);
  if (T.bandLosSeen[v] || T.bandLos.length >= 2048) return false;
  T.bandLosSeen[v] = 1; T.bandLos.push(v); return true;
}
function harvest(v) {
  var out = { pairs: 0, added: 0 };
  if (!v || v.length < 65536) return out;
  for (var p = 0; p < 4; p++) {
    var pb = p * 16384;
    for (var o = 0; o + 16 <= 16384; o += 16) {
      var off = pb + o;
      if (!(v[off + 5] === 0xfe && v[off + 6] === 0xff && v[off + 7] === 0xff &&
            v[off + 4] < 0x80)) continue;
      var tgt = v[off] | ((v[off + 1] & 0x3f) << 8);
      if ((tgt & 15) || tgt <= o || tgt + 8 >= 16384) continue;
      var x30 = off + 8;
      if (v[x30 + 4] !== 0x00) continue;
      var lo = (v[x30] | (v[x30 + 1] << 8) | (v[x30 + 2] << 16) | (v[x30 + 3] << 24)) >>> 0;
      if (!lo) continue;
      out.pairs++;
      if (pushWord(lo)) out.added++;
    }
  }
  if (out.pairs) { T.framePairs += out.pairs; T.stackPages++; }
  return out;
}
function collectChain(r) {
  var st = r && r.stats; if (!st) return;
  var det = st.chainDetails || [];
  for (var i = 0; i < det.length; i++) {
    if (T.chainDetails.length < 16) T.chainDetails.push(det[i]);
    var lk = det[i].links || [];
    for (var j = 0; j < lk.length; j++) {
      var raw = lk[j].retLo != null ? lk[j].retLo : lk[j].ret;
      if (raw == null) continue;
      var lo = typeof raw === "string" ? parseInt(raw.replace(/^0x/i, ""), 16) >>> 0 : (raw >>> 0);
      pushWord(lo);
    }
  }
}
function hexView(v) {
  var o = "";
  for (var i = 0; i < v.length; i++) { var b = v[i]; o += (b < 16 ? "0" : "") + b.toString(16); }
  return o;
}
function cstr(str) {
  str = String(str);
  var out = new Uint8Array(str.length + 1);
  for (var i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}
function makeBuf(mb, seed) {
  var n = Math.max(16, Math.round(mb * 1024 * 1024));
  var ab = new W.ArrayBuffer(n), u32 = new W.Uint32Array(ab), x = (seed >>> 0) || 0x5bf03635;
  for (var i = 0; i < u32.length; i++) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; u32[i] = x || 0x13572468; }
  var dp = k.dataPtr(ab); if (!dp || !dp.data) return null;
  var iov = new Uint8Array(16), dv = new DataView(iov.buffer);
  dv.setBigUint64(0, dp.data, true); dv.setBigUint64(8, BigInt(n), true);
  return { ab: ab, iov: iov, bytes: n };
}
function press(mb, calls, opts) {
  try {
    mb = mb || 8; calls = calls || 1;
    var bf0 = bfree();
    if (bf0 && bf0.bfreeGiB < C.bfreeFloorGiB)
      return { ok: false, e: "disk-guard", bf: bf0 };
    var buf = makeBuf(mb, (T.pressureCalls + 1) * 0x9e3779b9);
    if (!buf) return { ok: false, e: "dataPtr" };
    var mk = k.mkstempFile({ prefix: "vkgpress" });
    if (!mk || !mk.ok) return { ok: false, e: "mkstemp", r: mk };
    var res = [];
    for (var c = 0; c < calls; c++) {
      var r = s.b2.call("writev", { x0: BigInt(mk.fd), x1: "h+0x1800", x2: 1n },
        { prepare: function (ctx) { return ctx.writeBytes(0x1800, buf.iov); } });
      res.push(r && r.ok ? (r.captured ? r.captured.raw : "ok") : (r && r.e) || "fail");
    }
    var st = k.fstat(mk.fd);
    try { k.closeFds(mk.fds); } catch (eC) {}
    var rec = { ok: true, mb: mb, calls: calls, path: mk.path,
      size: st && st.ok ? Number(st.size) : null, res: res,
      t: Date.now(), t_sinceKill: T.tKill ? Date.now() - T.tKill : null,
      kind: (opts && opts.kind) || "press",
      bfree: bfree() };
    T.pressPaths.push(mk.path);
    if (T.pressPaths.length > 400) T.pressPaths.shift();
    T.pressLog.push(rec);
    T.lastBfree = rec.bfree;
    if (T.pressLog.length > 200) T.pressLog.shift();
    if (rec.size) { T.pressureBytes += rec.size; T.pressureCalls += calls; }
    return rec;
  } catch (e) { return { ok: false, e: String(e && e.message || e) }; }
}
function rawMkstemp(template) {
  var b = cstr(template);
  return s.b2.call("mkstempDprotected", { x0: "h+0x1000", x1: 1n, x2: 0n },
    { prepare: function (c) { return c.writeBytes(0x1000, b); } });
}
function calibrateSampleFd() {
  var cr = k.containerPath();
  if (!cr || !cr.ok) return null;
  var tmpl = cr.root + "/tmp/" + (C.prefix || "vkg") + "XXXXXX";
  var before = {};
  for (var fd = 3; fd <= 32; fd++) {
    var f0 = k.fstat(fd);
    if (f0 && f0.ok) before[fd] = f0.inoHex || "1";
  }
  var mr = rawMkstemp(tmpl);
  if (!mr || !mr.ok) return null;
  var found = null;
  for (var fd2 = 3; fd2 <= 32; fd2++) {
    var f1 = k.fstat(fd2);
    if (f1 && f1.ok && (!before[fd2] || before[fd2] !== (f1.inoHex || "1"))) {
      if (f1.mode === 33152 || f1.size === 0) { found = fd2; break; }
    }
  }
  if (found != null) { try { k.closeFd(found); } catch (e) {} }
  T.fastCalibrations++;
  return found;
}
function fastSample() {
  var r = { ok: false };
  if (T.sampleFd == null) {
    T.sampleFd = calibrateSampleFd();
    if (T.sampleFd == null) return r;
    log("fast sample fd=" + T.sampleFd);
  }
  var cr = k.containerPath();
  if (!cr || !cr.ok) { r.e = "container"; return r; }
  var tmpl = cr.root + "/tmp/" + (C.prefix || "vkg") + "XXXXXX";
  var fd = T.sampleFd, created = false;
  try {
    var mr = rawMkstemp(tmpl);
    if (!mr || !mr.ok) { r.e = "mkstemp"; return r; }
    created = true;
    var sx = k.setXattr(fd, {});
    if (!sx.ok) { r.e = "xattr:" + sx.e; return r; }
    var sc = k.setCompressed(fd, {});
    if (!sc.ok) { r.e = "flag:" + sc.e; return r; }
    var rd = k.readOnce(fd, {});
    if (!rd.ok) { r.e = "pread:" + rd.e; return r; }
    r.ok = true; r.stats = k.analyze(rd.view, {}); r.view = rd.view;
    if (C.truncateDraw) {
      var tr = k.ftruncateFd(fd, 1);
      if (tr && tr.ok) { T.truncatedDraws++; r.truncated = true; }
      else { T.truncateErrs++; r.truncErr = (tr && tr.e) || "fail"; }
    }
    return r;
  } catch (e) { r.e = "throw:" + String(e && e.message || e); return r; }
  finally { if (created) { try { k.closeFd(fd); } catch (eC) {} } }
}
function standardFresh() {
  var r = { ok: false };
  var mk = k.mkstempFile({ prefix: C.prefix || "vkg" });
  if (!mk || !mk.ok) { r.e = "mkstemp:" + ((mk && mk.e) || ""); return r; }
  try {
    var sx = k.setXattr(mk.fd, {});
    if (!sx.ok) r.e = "xattr:" + sx.e;
    else {
      var sc = k.setCompressed(mk.fd, {});
      if (!sc.ok) r.e = "flag:" + sc.e;
      else {
        var rd = k.readOnce(mk.fd, {});
        if (!rd.ok) r.e = "pread:" + rd.e;
        else { r.ok = true; r.stats = k.analyze(rd.view, {}); r.view = rd.view; }
      }
    }
  } catch (e) { r.e = "throw:" + String(e && e.message || e); }
  try { k.closeFds(mk.fds); } catch (eC) {}
  return r;
}
function reuseSample(sess) {
  try {
    var r = k.sampleOn(sess, {});
    if (!r.ok) return r;
    if (!r.stats && k.state && k.state.view) r.stats = k.analyze(k.state.view, {});
    r.view = k.state && k.state.view ? k.state.view : null;
    return r;
  } catch (e) { return { ok: false, e: String(e && e.message || e) }; }
}
function recordSample(i, r, tPressEnd) {
  T.samples++;
  if (!r.ok || !r.stats) {
    T.fail++; T.failE = r.e || "fail";
    log("sample-fail " + i + " " + T.failE);
    return;
  }
  T.ok++;
  var st = r.stats;
  T.foreign += st.foreign || 0;
  T.kptrSum += st.kptrCount || 0;
  if ((st.kptrCount || 0) > T.kptrMax) T.kptrMax = st.kptrCount || 0;
  var view = r.view || (k.state && k.state.view);
  var ck = cleanBandCount(view);
  T.cleanKptrSum += ck;
  if (ck > T.cleanKptrMax) T.cleanKptrMax = ck;
  if (ck > 0) {
    T.cleanSampleCount++;
    var clos = cleanBandLos(view);
    if (T.cleanLos.length < 64) T.cleanLos.push(clos.slice(0, 8).map(function (x) { return "0x" + x.toString(16); }));
    for (var bi = 0; bi < clos.length; bi++) pushBandLo(clos[bi]);
  }
  if (Array.isArray(st.bandLos)) {
    for (var sb = 0; sb < st.bandLos.length; sb++) {
      var sbv = st.bandLos[sb];
      var sbn = typeof sbv === "string" ? parseInt(sbv.replace(/^0x/i, ""), 16) : sbv;
      if (isFinite(sbn)) pushBandLo(sbn >>> 0);
    }
  }
  var f32 = String(st.first32 || "");
  if (f32 && !T.distinctFirst32[f32]) { T.distinctFirst32[f32] = 1; T.distinctCount++; }
  else T.dupDraws++;
  if (T.first32s.length < 20) T.first32s.push(f32);
  var now = Date.now();
  var tKill = T.tKill || T.t0;
  var rec = { s: i, t: now, t_sinceKill: now - tKill,
    t_sincePressEnd: tPressEnd ? now - tPressEnd : null,
    t_mod5s: Math.round(now % 5000),
    k: st.kptrCount || 0, ck: ck, nz: st.nonzero || 0, f: st.foreign || 0,
    cp: st.chainPages || 0, cb: st.chainBest || 0, f32: f32 };
  if (st.chainPages) {
    var cdl = (st.chainDetails || []).map(function (cd) {
      return { page: cd.page, off: cd.off, len: cd.len,
               links: (cd.links || []).map(function (l) { return l.retLo || l.ret; }) };
    });
    rec.links = cdl;
  }
  T.drawLog.push(rec);
  if (T.drawLog.length > 1200) T.drawLog.shift();
  if ((st.kptrCount || 0) >= 1 && T.kptrHist.length < 160) T.kptrHist.push(rec);
  if ((st.kptrCount || 0) > 0 || ck > 0) {
    T.topHits.push(rec);
    if (T.topHits.length > 24) T.topHits.shift();
  }
  if (ck >= C.cleanKptrAlert || ((st.kptrCount || 0) > 0 && ck > 0))
    log("CLEANKPTR sample " + i + " ck=" + ck + " kptr=" + st.kptrCount + " nz=" + st.nonzero);
  if (st.chainPages) {
    T.chainPages += st.chainPages;
    if (st.chainBest > T.chainBest) T.chainBest = st.chainBest;
    T.hits.push(rec);
    log("CHAIN sample " + i + " chainPages=" + st.chainPages + " chainBest=" + st.chainBest +
        " kptr=" + st.kptrCount + " ck=" + ck);
  }
  collectChain(r);
  var hp = harvest(view);
  if (hp.pairs) log("FRAMEPAIRS sample " + i + " pairs=" + hp.pairs + " added=" + hp.added + " kptr=" + st.kptrCount);
  if (C.captureHex && T.snapHex.length < C.captureMax &&
      ((st.kptrCount || 0) >= C.captureKptr || st.chainPages || ck >= C.cleanKptrAlert)) {
    var hxv = hexView(view);
    var sm = { s: i, t: now, kptr: st.kptrCount || 0, clean: ck,
      chainPages: st.chainPages || 0, chainBest: st.chainBest || 0,
      foreign: st.foreign || 0, first32: st.first32,
      chainDetails: st.chainDetails || [], bytes698: st.bytes698 };
    T.snapHex.push(hxv); T.snapMeta.push(sm);
    log("CAPTURED hex sample " + i + " idx=" + (T.snapHex.length - 1) + " ck=" + ck + " kptr=" + st.kptrCount);
  }
  if (i === 1 || i % 10 === 0 || hp.pairs || st.chainPages || ck > 0)
    log("sample " + i + "/" + C.maxSamples + " ok=" + T.ok + " fail=" + T.fail +
        " foreign=" + T.foreign + " kptrMax=" + T.kptrMax + " cleanMax=" + T.cleanKptrMax +
        " cleanSum=" + T.cleanKptrSum + " nz=" + st.nonzero +
        " distinct=" + T.distinctCount + " dup=" + T.dupDraws +
        " chainPages=" + T.chainPages + " framePairs=" + T.framePairs +
        " tKill=" + (T.tKill ? now - T.tKill : null));
}
function closeWorkers() {
  for (var i = 0; i < T.liveWorkers.length; i++) { try { T.liveWorkers[i].terminate(); } catch (e) {} }
  T.liveWorkers = [];
}
function sweep() {
  var swept = 0, errors = 0, freed = 0, errs = [];
  for (var i = 0; i < T.pressPaths.length; i++) {
    var p = T.pressPaths[i];
    try {
      var st = s.stat64(p);
      var sz = st && !st.e && st.size != null ? Number(st.size) : 0;
      if (sz <= 1048576) continue;
      var r = k.truncatePath(p, 1);
      if (r && r.ok) { swept++; freed += Math.max(0, sz - 1); }
      else { errors++; if (errs.length < 8) errs.push({ path: p, e: r && r.e, errno: r && r.errno }); }
    } catch (e) { errors++; if (errs.length < 8) errs.push({ path: p, e: String(e) }); }
  }
  var bf = bfree();
  return { swept: swept, errors: errors, errs: errs,
    freedGiB: +(freed / 1073741824).toFixed(3), bfree: bf };
}
function closeAll(doSweep) {
  closeWorkers();
  if (T.sess) { try { T.sess.close(); } catch (e) {} T.sess = null; }
  if (doSweep || (!C.keepPressure && !C.keepDirty)) return sweep();
  return null;
}
function finish(reason) {
  if (T.done) return;
  T.done = true; T.running = false; T.stop = reason; T.elapsedMs = Date.now() - T.t0;
  try { T.sweepResult = closeAll(false); } catch (e) {}
  T.holdCheck = holdState();
  T.bfree = bfree();
  log("FINISH " + reason + " samples=" + T.samples + " ok=" + T.ok + " fail=" + T.fail +
      " kptrMax=" + T.kptrMax + " cleanMax=" + T.cleanKptrMax +
      " chainPages=" + T.chainPages + " chainBest=" + T.chainBest +
      " framePairs=" + T.framePairs + " words=" + T.words.length +
      " bandLos=" + T.bandLos.length + " distinct=" + T.distinctCount +
      " dup=" + T.dupDraws + " hold=" + JSON.stringify(T.holdCheck));
}
async function churn(count, idleMs) {
  var src = "self.onmessage=function(e){ if(e.data==='ping') self.postMessage('pong'); };";
  var url = W.URL.createObjectURL(new W.Blob([src], { type: "text/javascript" }));
  var ws = [];
  for (var i = 0; i < count; i++) {
    try { var w = new W.Worker(url); w.postMessage("ping"); ws.push(w); T.liveWorkers.push(w); }
    catch (e) { T.spawnFail++; break; }
  }
  await sleep(idleMs);
  for (var j = 0; j < ws.length; j++) { try { ws[j].terminate(); } catch (e) {} }
  T.liveWorkers = [];
  try { W.URL.revokeObjectURL(url); } catch (e2) {}
  T.workers += ws.length;
  return ws.length;
}
async function prime(calls, mb, kind) {
  if (calls <= 0) return true;
  T.phase = "prime";
  for (var c = 0; c < calls; c++) {
    var hw = holdWhy(base); if (hw) { T.abort = hw; finish("hold-during-prime"); return false; }
    var r = press(mb, 1, { kind: kind || "prime" });
    if (!r.ok) { T.abort = r.e; log("PRIME-ABORT " + JSON.stringify(r)); finish("prime-fail"); return false; }
    log("prime " + (c + 1) + "/" + calls + " size=" + r.size + " bfree=" + (r.bfree && r.bfree.bfreeGiB));
    await sleep(0);
  }
  return true;
}
function maybeHeadEat() {
  if (C.headEatKB <= 0) return;
  try {
    var n = C.headEatKB * 1024 / 4;
    var u = new W.Uint32Array(n);
    for (var i = 0; i < n; i += 16) u[i] = (Date.now() + i) | 1;
    T.headRing.push(u);
    T.headEatKB += C.headEatKB;
    if (T.headRing.length > C.headEatRing) T.headRing.shift();
  } catch (e) {}
}
async function runSampling(startT, tPressEnd, pulseCfg) {
  T.phase = "sample";
  T.running = true; T.tStart = startT;
  var start = Date.now();
  var nextPulse = pulseCfg ? start + pulseCfg.initialDelayMs : 0;
  var pulseCount = 0;
  for (var i = 1; i <= C.maxSamples; i++) {
    if (!T.running) break;
    var hw = holdWhy(base); if (hw) { T.abort = hw; finish("hold-sample-" + i); return; }
    if (C.midChurnEvery > 0 && i > 1 && (i - 1) % C.midChurnEvery === 0) {
      log("mid churn " + C.midChurnCount + " at sample " + i);
      await churn(C.midChurnCount, C.midChurnIdleMs);
      await sleep(C.midChurnWaitMs);
      hw = holdWhy(base); if (hw) { T.abort = hw; finish("hold-midchurn-" + i); return; }
    }
    if (pulseCfg) {
      var now = Date.now();
      if (pulseCount === 0 && now >= nextPulse && now - start >= pulseCfg.initialDelayMs) {
        var ipmb = pulseCfg.initialPressMB != null ? pulseCfg.initialPressMB : C.initialPressMB;
        var ipcalls = pulseCfg.initialPressCalls != null ? pulseCfg.initialPressCalls : C.initialPressCalls;
        var pr0 = press(ipmb, ipcalls, { kind: "initial_press" });
        T.eAPress = pr0; T.tPressEnd = Date.now(); tPressEnd = T.tPressEnd;
        pulseCount++;
        T.pulseLog.push({ i: pulseCount, kind: "initial", t: T.tPressEnd, t_sinceKill: T.tPressEnd - (T.tKill || T.t0), ok: !!pr0.ok, size: pr0.size, bfree: pr0.bfree });
        log("INITIAL_PRESS ok=" + pr0.ok + " size=" + pr0.size + " dur=" + (T.tPressEnd - now));
        nextPulse = T.tPressEnd + C.pulseEveryMs;
      } else if (!pulseCfg.noPulses && pulseCount > 0 && pulseCount < C.pulseMax &&
                 now >= nextPulse && (now - start) < C.pulseUntilMs) {
        var pp = press(C.pulseMB, C.pulseCalls, { kind: "pulse" });
        var tnow = Date.now();
        pulseCount++;
        T.pulseLog.push({ i: pulseCount, kind: "pulse", t: tnow, t_sinceKill: tnow - (T.tKill || T.t0), ok: !!pp.ok, size: pp.size, bfree: pp.bfree });
        if (pp.ok && pp.size) T.pokeBytes += pp.size;
        log("PULSE " + pulseCount + " ok=" + pp.ok + " size=" + pp.size);
        nextPulse = tnow + C.pulseEveryMs;
      }
    }
    if (C.interleaveEvery > 0 && (i === 1 || (i - 1) % C.interleaveEvery === 0)) {
      T.phase = "interleave";
      var firstEv = (T.interleaveEvents === 0);
      T.interleaveEvents++;
      if (C.interleaveWorkers > 0) {
        var nwi = await churn(C.interleaveWorkers, C.interleaveIdleMs);
        T.tKill = Date.now();
        log("interleave " + T.interleaveEvents + " sample=" + i + " workers=" + nwi + " spawnFail=" + T.spawnFail);
        if (C.interleaveWaitMs > 0) await sleep(C.interleaveWaitMs);
      } else {
        T.tKill = Date.now();
      }
      var iw = holdWhy(base); if (iw) { T.abort = iw; finish("hold-interleave-" + i); return; }
      var ipmb2 = firstEv ? C.interleaveInitialPressMB : C.interleavePressMB;
      var ipc2 = firstEv ? C.interleaveInitialPressCalls : C.interleavePressCalls;
      var ipr = press(ipmb2, ipc2, { kind: "interleave_press" });
      T.eAPress = ipr; T.tPressEnd = Date.now(); tPressEnd = T.tPressEnd;
      T.pulseLog.push({ i: T.interleaveEvents, kind: "interleave", sample: i,
        t: T.tPressEnd, t_sinceKill: T.tPressEnd - T.tKill,
        ok: !!ipr.ok, size: ipr.size, bfree: ipr.bfree });
      log("INTERLEAVE_PRESS n=" + T.interleaveEvents + " sample=" + i +
          " ok=" + ipr.ok + " size=" + ipr.size +
          " t_sinceKill=" + (T.tPressEnd - T.tKill));
      T.phase = "sample";
    }
    maybeHeadEat();
    var r;
    if (C.mode === "reuse") {
      if (!T.sess) { T.sess = k.openSession({ prefix: C.prefix }); if (!T.sess || !T.sess.ok) { finish("sess-fail"); return; } }
      r = reuseSample(T.sess);
    } else if (C.fastFresh) {
      r = fastSample();
      if (r.ok) T.fastDraws++;
      else if (T.sampleFd != null) {
        T.sampleFd = calibrateSampleFd();
        if (T.sampleFd != null) { T.fastFallbacks++; r = fastSample(); }
      }
    } else {
      r = standardFresh();
    }
    recordSample(i, r, tPressEnd);
    if (!r.ok && T.fail >= 5) { finish("too-many-fails"); return; }
    if (C.stopOnChain && T.chainPages > 0 && T.chainBest >= 3) {
      finish("chain-found s=" + i + " best=" + T.chainBest); return;
    }
    if (C.drawMs > 0 && (pulseCfg || C.interleaveEvery > 0) && Date.now() - start >= C.drawMs) { finish("draw-ms"); return; }
    await sleep(C.paceMs);
  }
  finish("max-samples");
}
async function run() {
  try {
    await sleep(0);
    T.lastBfree = bfree();
    log("baseline ok " + JSON.stringify(base) + " cfg=" + JSON.stringify(C));
    T.phase = "prepare";
    if (C.mode === "fresh" || C.mode === "reuse") {
      if (C.pressureCalls > 0) {
        // each pressureCalls unit is one writev call; group callsPerPressureFile only affects fd reuse (we close each file)
        if (!(await prime(C.pressureCalls, C.pressureBufMB, "prime"))) return;
      }
      if (C.holdMB > 0) {
        var chunks = [], got = 0, x = 0x9e3779b9;
        while (got < C.holdMB) {
          var n = Math.min(16, C.holdMB - got);
          var u = new W.Uint32Array(n * 1024 * 1024 / 4);
          for (var i = 0; i < u.length; i += 4096) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; u[i] = x; }
          chunks.push(u); got += n;
        }
        T.holdChunks = chunks;
        log("hold allocated=" + got + " MB");
        await sleep(500);
      }
      if (C.workers > 0) {
        T.phase = "churn";
        var nw = await churn(C.workers, C.workerIdleMs);
        T.tKill = Date.now();
        log("workers spawned+terminated=" + nw + " spawnFail=" + T.spawnFail + " wait=" + C.waitAfterChurnMs + "ms");
        await sleep(C.waitAfterChurnMs);
      }
      if (C.preDelayMs > 0) {
        T.phase = "decay";
        log("preDelay " + C.preDelayMs + "ms before sampling (no B2 traffic)");
        await sleep(C.preDelayMs);
        var hwp = holdWhy(base); if (hwp) { T.abort = hwp; finish("hold-after-predelay"); return; }
      }
      var tStart = Date.now();
      await runSampling(tStart, 0, null);
      return;
    }
    if (C.mode === "eA") {
      // Kimi E-A: dirty prime floor -> spawn W -> idle 2s -> kill -> quiet decay T
      // -> sampler (paceMs) + one short press -> draw drawMs, no drip.
      if (C.primePresses > 0) {
        for (var p = 0; p < C.primePresses; p++) {
          var hw0 = holdWhy(base); if (hw0) { T.abort = hw0; finish("hold-during-prime"); return; }
          var pr = press(C.primeMB, C.primeCalls, { kind: "prime" });
          if (!pr.ok) { T.abort = pr.e; finish("prime-fail"); return; }
          log("prime " + (p + 1) + "/" + C.primePresses + " size=" + pr.size + " bfree=" + (pr.bfree && pr.bfree.bfreeGiB));
          await sleep(0);
        }
      }
      if (C.workers > 0) {
        T.phase = "churn";
        var nw2 = await churn(C.workers, C.workerIdleMs);
        T.tKill = Date.now();
        log("workers spawned+terminated=" + nw2 + " spawnFail=" + T.spawnFail);
      } else T.tKill = Date.now();
      T.phase = "decay";
      log("quiet decay " + C.decayMs + "ms AFTER burst (no B2 traffic)");
      await sleep(C.decayMs);
      var hw1 = holdWhy(base); if (hw1) { T.abort = hw1; finish("hold-after-decay"); return; }
      log("decay done bfree=" + JSON.stringify(bfree()));
      var tS = Date.now();
      await runSampling(tS, 0, {
        initialDelayMs: 0,
        initialPressMB: C.eAPressMB,
        initialPressCalls: C.eAPressCalls,
        noPulses: true
      });
      return;
    }
    if (C.mode === "interleaved") {
      if (C.primePresses > 0) {
        for (var p3 = 0; p3 < C.primePresses; p3++) {
          var hw3 = holdWhy(base); if (hw3) { T.abort = hw3; finish("hold-during-prime"); return; }
          var pr3 = press(C.primeMB, C.primeCalls, { kind: "prime" });
          if (!pr3.ok) { T.abort = pr3.e; finish("prime-fail"); return; }
          log("prime " + (p3 + 1) + "/" + C.primePresses + " size=" + pr3.size);
          await sleep(0);
        }
      }
      var tS3 = Date.now();
      await runSampling(tS3, 0, null);
      return;
    }
    if (C.mode === "pulse") {
      if (C.primePresses > 0) {
        for (var p2 = 0; p2 < C.primePresses; p2++) {
          var pr2 = press(C.primeMB, C.primeCalls, { kind: "prime" });
          if (!pr2.ok) { T.abort = pr2.e; finish("prime-fail"); return; }
          log("prime " + (p2 + 1) + "/" + C.primePresses + " size=" + pr2.size + " bfree=" + (pr2.bfree && pr2.bfree.bfreeGiB));
          await sleep(0);
        }
      }
      if (C.decayMs > 0) {
        T.phase = "decay";
        log("quiet decay " + C.decayMs + "ms (no B2 traffic)");
        await sleep(C.decayMs);
      }
      if (C.workers > 0) {
        T.phase = "churn";
        var nw3 = await churn(C.workers, C.workerIdleMs);
        T.tKill = Date.now();
        log("workers spawned+terminated=" + nw3 + " spawnFail=" + T.spawnFail);
        if (C.waitAfterChurnMs > 0) await sleep(C.waitAfterChurnMs);
      } else T.tKill = Date.now();
      var tS2 = Date.now();
      await runSampling(tS2, 0, {
        initialDelayMs: C.initialPressDelayMs,
        initialPressMB: C.initialPressMB,
        initialPressCalls: C.initialPressCalls
      });
      return;
    }
    finish("unknown-mode");
  } catch (e) {
    T.err = String(e && (e.stack || e.message) || e);
    log("ERR " + T.err); finish("throw");
  }
}
T.stopNow = function (reason) { try { finish(reason || "manual-stop"); } catch (e) {} return T.stop; };
T.sweepNow = function () { try { return JSON.stringify(sweep()); } catch (e) { return "ERR:" + e; } };
T.exportData = function () {
  return { mode: T.mode, cfg: T.cfg, running: T.running, done: T.done,
    stop: T.stop, err: T.err, abort: T.abort, phase: T.phase, elapsedMs: T.elapsedMs,
    samples: T.samples, ok: T.ok, fail: T.fail, failE: T.failE,
    foreign: T.foreign, kptrMax: T.kptrMax, kptrSum: T.kptrSum,
    chainPages: T.chainPages, chainBest: T.chainBest,
    framePairs: T.framePairs, stackPages: T.stackPages,
    cleanKptrMax: T.cleanKptrMax, cleanKptrSum: T.cleanKptrSum,
    cleanSampleCount: T.cleanSampleCount,
    words: T.words.slice(0, 2048), bandLos: T.bandLos.slice(0, 2048),
    cleanLos: T.cleanLos.slice(0, 64), chainDetails: T.chainDetails.slice(0, 16),
    hits: T.hits.slice(0, 16), topHits: T.topHits.slice(0, 24),
    kptrHist: T.kptrHist.slice(-80), drawLog: T.drawLog.slice(-1200),
    distinctCount: T.distinctCount, dupDraws: T.dupDraws, first32s: T.first32s.slice(0, 20),
    pressureCalls: T.pressureCalls, pressureBytes: T.pressureBytes,
    pressLog: T.pressLog.slice(-60), workers: T.workers, spawnFail: T.spawnFail,
    tKill: T.tKill, tPressEnd: T.tPressEnd, eAPress: T.eAPress,
    fastDraws: T.fastDraws, fastCalibrations: T.fastCalibrations,
    fastFallbacks: T.fastFallbacks, sampleFd: T.sampleFd,
    truncatedDraws: T.truncatedDraws, truncateErrs: T.truncateErrs,
    interleaveEvents: T.interleaveEvents,
    pulseLog: T.pulseLog.slice(-60), pokes: T.pokes, pokeBytes: T.pokeBytes,
    bfree: T.bfree, holdCheck: T.holdCheck, sweepResult: T.sweepResult,
    snapMeta: T.snapMeta.slice(), snapHexLens: T.snapHex.map(function (h) { return h.length; }),
    logTail: T.log.slice(-60) };
};
T.status = function () {
  var now = Date.now();
  return { running: T.running, done: T.done, phase: T.phase, mode: T.mode,
    elapsedMs: T.t0 ? now - T.t0 : 0, samples: T.samples, ok: T.ok, fail: T.fail,
    failE: T.failE, foreign: T.foreign, kptrMax: T.kptrMax,
    cleanKptrMax: T.cleanKptrMax, cleanKptrSum: T.cleanKptrSum,
    chainPages: T.chainPages, chainBest: T.chainBest, framePairs: T.framePairs,
    wordsLen: T.words.length, bandLosLen: T.bandLos.length,
    distinct: T.distinctCount, dup: T.dupDraws,
    stopReason: T.stop, err: T.err, abort: T.abort,
    tKill: T.tKill, tSinceKill: T.tKill ? now - T.tKill : null,
    tPressEnd: T.tPressEnd, tSincePressEnd: T.tPressEnd ? now - T.tPressEnd : null,
    pressCount: T.pressLog.length, pressBytes: T.pressureBytes,
    workers: T.workers, bfree: T.lastBfree, snapCount: T.snapHex.length,
    fastDraws: T.fastDraws, truncatedDraws: T.truncatedDraws,
    truncateErrs: T.truncateErrs, interleaveEvents: T.interleaveEvents,
    snapMeta: T.snapMeta.slice(), logTail: T.log.slice(-25),
    histTail: T.drawLog.slice(-8), pulseTail: T.pulseLog.slice(-8) };
};
T.cleanupNow = function () {
  var r = closeAll(true);
  return JSON.stringify({ sweep: r, bfree: bfree() });
};
run();
return "started mode=" + C.mode + " cfg=" + JSON.stringify(C);
