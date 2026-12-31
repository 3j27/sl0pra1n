/* test_halfboard_asb: Node vm mock checks for the Halfboard ASB Target Flags
 * commpage reader (tools/halfboard_inject.js) and static HTML wiring
 * (tools/halfboard.html).  No device, no browser, no network.
 *
 * Run: node tests/test_halfboard_asb.js
 */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const INJ_PATH = path.join(ROOT, 'tools', 'halfboard_inject.js');
const HTML_PATH = path.join(ROOT, 'tools', 'halfboard.html');
const injSrc = fs.readFileSync(INJ_PATH, 'utf8');
const html = fs.readFileSync(HTML_PATH, 'utf8');
const DEMO_PATH = path.join(ROOT, 'tools', 'browser-demo.html');
const demoHtml = fs.existsSync(DEMO_PATH) ? fs.readFileSync(DEMO_PATH, 'utf8') : '';

const BASE = 0xFFFFFC000n;
const SIG = 0x656761706d6d6f63n; /* "commpage" LE qword */
const USER = 0x8acf5210b466b05n;
const ADDR_USER = 0xc7df4666456a598bn;
const KERN = 0x93e78adcded4d3d5n;
const ADDR_KERN = 0xd16c5b76ad99bccfn;

let pass = 0, fail = 0;
function ok(cond, name, detail) {
  if (cond) { pass++; console.log('ok   ' + name + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL ' + name + (detail ? ' — ' + detail : '')); }
}

function makeWorld(opts) {
  opts = opts || {};
  const comm = new Map();
  comm.set(0x0n, opts.sig != null ? opts.sig : SIG);
  comm.set(0x320n, opts.user != null ? opts.user : USER);
  comm.set(0x328n, opts.addrUser != null ? opts.addrUser : ADDR_USER);
  comm.set(0x330n, opts.kern != null ? opts.kern : KERN);
  comm.set(0x338n, opts.addrKern != null ? opts.addrKern : ADDR_KERN);
  function commByte(addr) {
    const off = addr - BASE;
    if (off < 0n) return 0;
    const base = off - (off & 7n);
    const q = comm.get(base);
    if (q == null) return 0;
    return Number((q >> BigInt(8 * Number(off - base))) & 0xffn);
  }

  const CELL = 0x90000000n;
  const DATA = 0x91000000n;
  let scratchU8 = null;
  let scratchDataView = null;
  let memmoveCalls = [];

  const sandbox = {
    console: console,
    navigator: { userAgent: opts.userAgent || 'halfboard-asb-test' },
    document: {
      getElementById: function () { return null; },
      title: 'test'
    },
    location: { href: 'https://127.0.0.1:8443/' },
    setInterval: function () { return 1; },
    clearInterval: function () {},
    setTimeout: function () { return 1; },
    clearTimeout: function () {},
    addEventListener: function () {},
    fetch: function () { throw new Error('fetch must not be called in test'); }
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;

  sandbox.__pg = opts.pg !== undefined ? opts.pg : { g: 1, S: 0x1b7a4000n };
  sandbox.w18status = undefined;
  if (opts.link) sandbox.__w18LiveState = opts.link;

  sandbox.addrof = function (o) {
    if (o && o.BYTES_PER_ELEMENT === 1 && o.buffer && typeof o.byteLength === 'number') {
      scratchU8 = o;
      return CELL;
    }
    return 0x20000000n;
  };

  function commRead(a) {
    const v = comm.get(BigInt(a) - BASE);
    return v == null ? null : v;
  }
  sandbox.read64Any = function (a) {
    if (BigInt(a) === CELL + 0x10n) return DATA;
    if (opts.dfg) return commRead(a);
    return null;
  };
  if (opts.dfg) {
    sandbox.DFG = { ready: true, mode: 'dfg', read64Any: function () {},
      addrof: function () {}, write64Any: function () {} };
  }
  sandbox.__rr = opts.rrOnly ? function (a) {
    if (BigInt(a) === CELL + 0x10n) return DATA;
    return null;
  } : undefined;
  if (opts.rrOnly) sandbox.read64Any = function () { return null; };
  sandbox.read64 = function () { return null; };
  sandbox.write64Any = function () { return true; };

  sandbox.sys = {
    status: function () { return { S: '0x1b7a4000', h: '0x1', b: '0x2', slots: [], bad: [] }; },
    memmove: function (dst, src, count) {
      memmoveCalls.push({ dst: BigInt(dst), src: BigInt(src), count: Number(count) });
      if (opts.memmoveFail) return { e: 'jscgate', at: 'memcopy' };
      if (BigInt(dst) !== DATA + 8n || !scratchU8) return { e: 'dst' };
      const dv = new DataView(scratchU8.buffer);
      /* the injector must plant valid IndexingHeaders at data+0 / data+0x40 */
      if (dv.getBigUint64(0, true) !== 0x2000000020000000n ||
          dv.getBigUint64(0x40, true) !== 0x2000000020000000n) {
        return { e: 'no-hdr' };
      }
      const n = Number(count);
      const srcB = BigInt(src);
      for (let i = 0; i < n; i++) scratchU8[8 + i] = commByte(srcB + BigInt(i));
      return { ok: true, xe: '', kind: 'memmove', read: [] };
    }
  };
  if (opts.noMemmove) delete sandbox.sys.memmove;
  if (opts.coreipc) sandbox.sys.coreipc = opts.coreipc;

  if (opts.build !== undefined) sandbox.BUILD = opts.build;
  if (opts.ncBuild !== undefined) sandbox.__ncBuild = opts.ncBuild;
  if (opts.tableKey !== undefined) sandbox.__ncTableKey = opts.tableKey;
  const ctx = vm.createContext(sandbox);
  if (opts.lexicalBuild !== undefined) {
    vm.runInContext('const BUILD = ' + JSON.stringify(opts.lexicalBuild) + ';', ctx);
  }
  vm.runInContext(injSrc, ctx, { filename: 'tools/halfboard_inject.js' });
  return {
    sandbox: sandbox,
    host: sandbox.__halfHost,
    get calls() { return memmoveCalls; },
    get u8() { return scratchU8; }
  };
}

/* 1. Live path: sys.memmove reads signature + all four ASB qwords. */
const w1 = makeWorld();
ok(!!w1.host && typeof w1.host.getTargetFlags === 'function', 'injector exposes __halfHost.getTargetFlags');
const tf = w1.host.getTargetFlags();
ok(tf.ok === true, 'getTargetFlags ok on live mock', JSON.stringify(tf));
ok(tf.user === '0x8acf5210b466b05', 'USR value +0x320', tf.user);
ok(tf.addrUser === '0xc7df4666456a598b', 'USR target address +0x328', tf.addrUser);
ok(tf.kern === '0x93e78adcded4d3d5', 'KERN value +0x330', tf.kern);
ok(tf.addrKern === '0xd16c5b76ad99bccf', 'KERN target address +0x338', tf.addrKern);
ok(tf.base === '0xfffffc000', 'base 0xfffffc000', tf.base);
ok(typeof tf.build === 'string' && tf.build.length > 0, 'build populated');
ok(/gate open/.test(String(tf.note)) && /sys\.memmove/.test(String(tf.note)), 'note names gate + sys.memmove', tf.note);
ok(w1.calls.length === 1 && w1.calls[0].src === BASE && w1.calls[0].count === 0x340,
  'one sys.memmove from commpage base covering 0x340 bytes', JSON.stringify(w1.calls.map(c => ({ src: '0x' + c.src.toString(16), count: c.count }))));
ok(w1.u8 && w1.u8[8] === 0x63 && w1.u8[9] === 0x6f, 'scratch buffer holds copied signature bytes');

/* 1b. DFG path: direct read64Any reads the commpage with no sys.memmove. */
const wDfg = makeWorld({ dfg: true, noMemmove: true });
const tfDfg = wDfg.host.getTargetFlags();
ok(tfDfg.ok === true, 'DFG direct getTargetFlags ok without sys.memmove', JSON.stringify(tfDfg));
ok(tfDfg.user === '0x8acf5210b466b05' && tfDfg.addrUser === '0xc7df4666456a598b' &&
   tfDfg.kern === '0x93e78adcded4d3d5' && tfDfg.addrKern === '0xd16c5b76ad99bccf',
  'DFG direct read returns all four ASB qwords', JSON.stringify(tfDfg));
ok(/gate open/.test(String(tfDfg.note)) && /read64Any/.test(String(tfDfg.note)) &&
   !/sys\.memmove/.test(String(tfDfg.note)),
  'DFG note names gate + read64Any, not sys.memmove', tfDfg.note);
ok(wDfg.calls.length === 0, 'DFG direct read never calls sys.memmove');
const stDfg = wDfg.host.getStatus();
ok(stDfg.dfg === true && stDfg.chainReady === true && stDfg.chainStatus === 'ready' &&
   stDfg.stage === 'dfg' && stDfg.gate === true,
  'DFG status reports chain ready from DFG adapter + open gate',
  JSON.stringify({dfg: stDfg.dfg, ready: stDfg.chainReady, cs: stDfg.chainStatus, stage: stDfg.stage}));

/* 1b2. Once sys.memmove is fixed, DFG target flags prefer it again. */
const wDfgMem = makeWorld({ dfg: true });
const tfDfgMem = wDfgMem.host.getTargetFlags();
ok(tfDfgMem.ok === true && /sys\.memmove/.test(String(tfDfgMem.note)) &&
   !/read64Any/.test(String(tfDfgMem.note)) && wDfgMem.calls.length === 1,
  'DFG target flags prefer working sys.memmove', tfDfgMem.note);

/* 1c. DFG direct read still works as fallback when sys.memmove refuses. */
const wDfg2 = makeWorld({ dfg: true, memmoveFail: true });
const tfDfg2 = wDfg2.host.getTargetFlags();
ok(tfDfg2.ok === true && tfDfg2.kern === '0x93e78adcded4d3d5' &&
   wDfg2.calls.length === 1,
  'DFG direct read falls back when sys.memmove refuses');

/* 1d. DFG signature mismatch still fails closed. */
const wDfgBad = makeWorld({ dfg: true, sig: 0n });
const tfDfgBad = wDfgBad.host.getTargetFlags();
ok(tfDfgBad.ok === false && /read64Any/.test(String(tfDfgBad.note)) &&
   /signature mismatch/.test(String(tfDfgBad.note)) && tfDfgBad.user === null,
  'DFG direct read fails safe on bad signature', tfDfgBad.note);

/* 2. read64Any returns null -> __rr fallback for the scratch cell field. */
const w2 = makeWorld({ rrOnly: true });
const tf2 = w2.host.getTargetFlags();
ok(tf2.ok === true && tf2.addrKern === '0xd16c5b76ad99bccf', 'hbRead64 falls back to __rr when read64Any returns null', tf2.note);

/* 3. Mapping gate closed (__pg.g !== 1) refuses before any memmove. */
const w3 = makeWorld({ pg: { g: 0, S: 0x1b7a4000n } });
const tf3 = w3.host.getTargetFlags();
ok(tf3.ok === false && /mapping gate closed/.test(String(tf3.note)) && w3.calls.length === 0,
  'gate closed fails safe with no read', tf3.note);

/* 4. Signature mismatch fails safe, values null. */
const w4 = makeWorld({ sig: 0n });
const tf4 = w4.host.getTargetFlags();
ok(tf4.ok === false && /signature mismatch/.test(String(tf4.note)) &&
   tf4.user === null && tf4.kern === null && tf4.addrUser === null && tf4.addrKern === null,
  'signature mismatch fails safe', tf4.note);

/* 5. No sys.memmove fails safe without calling read64Any on the commpage. */
const w5 = makeWorld({ noMemmove: true });
const tf5 = w5.host.getTargetFlags();
ok(tf5.ok === false && /sys\.memmove/.test(String(tf5.note)) && tf5.user === null,
  'missing sys.memmove fails safe with actionable note', tf5.note);

/* 5b. Link state (WS eval) is exposed read-only and copied into status. */
const wLink = makeWorld({ link: { available: true, state: 'reconnecting',
  connected: false, attempt: 2, lastError: 'close:1006', pings: 3, pongs: 2,
  drops: 1, stateSince: 1000, connectedSince: 900, lastRxAt: 800,
  lastCloseAt: 700, nextRetryAt: 5000 } });
const lk = wLink.host.getLinkState();
ok(lk.ok === true && lk.available === true && lk.connected === false &&
   lk.state === 'reconnecting' && lk.attempt === 2 &&
   lk.lastError === 'close:1006' && lk.pings === 3 && lk.pongs === 2 &&
   lk.drops === 1 && lk.source === '__w18LiveState' &&
   /WS eval reconnecting/.test(String(lk.note)),
  'getLinkState reports reconnecting WS link state', JSON.stringify(lk));
const stLink = wLink.host.getStatus();
ok(stLink.link && stLink.link.available === true &&
   stLink.link.connected === false && stLink.link.state === 'reconnecting',
  'getStatus carries WS link state', JSON.stringify(stLink.link));
const wLink2 = makeWorld({ link: { available: true, state: 'connected',
  connected: true, connectedSince: 1234, attempt: 0, pings: 5, pongs: 5 } });
const lk2 = wLink2.host.getLinkState();
ok(lk2.ok === true && lk2.connected === true && lk2.state === 'connected' &&
   lk2.pings === 5 && lk2.pongs === 5, 'getLinkState reports connected WS link',
  JSON.stringify(lk2));
const wNoLink = makeWorld();
const lk3 = wNoLink.host.getLinkState();
ok(lk3.ok === false && lk3.available === false &&
   lk3.connected === null && /no live WebSocket state/.test(String(lk3.note)),
  'getLinkState fails closed when page has no WS state', JSON.stringify(lk3));

/* 6. sys.memmove gate/refusal fails safe. */
const w6 = makeWorld({ memmoveFail: true });
const tf6 = w6.host.getTargetFlags();
ok(tf6.ok === false && /sys\.memmove commpage read failed/.test(String(tf6.note)) && tf6.user === null,
  'sys.memmove refusal fails safe', tf6.note);

/* 6b. getDeviceInfo derives OS/build/model/chip from lexical BUILD. */
const wBuild = makeWorld({ lexicalBuild: { key: '27.0', profile: { source: '24A437 iPhone18,4 (static)' } } });
const di = wBuild.host.getDeviceInfo();
ok(di.ok === true && di.osVersion === '27.0' && di.osBuild === '24A437' &&
   di.osDisplay === '27.0 (24A437)' && di.deviceModel === 'iPhone18,4' &&
   di.chip === 'A19 Pro' && di.deviceDisplay === 'A19 Pro',
  'getDeviceInfo derives OS/build/model/chip from lexical BUILD',
  JSON.stringify({ os: di.osDisplay, build: di.osBuild, model: di.deviceModel, chip: di.chip, dev: di.deviceDisplay }));

/* 6c. window.BUILD fallback produces the same fields. */
const wWinBuild = makeWorld({ build: { key: '27.0', profile: { source: '24A437 iPhone18,4 (static)' } } });
const dw = wWinBuild.host.getDeviceInfo();
ok(dw.ok === true && dw.osDisplay === '27.0 (24A437)' && dw.osBuild === '24A437' &&
   dw.deviceModel === 'iPhone18,4' && dw.chip === 'A19 Pro' && dw.deviceDisplay === 'A19 Pro',
  'getDeviceInfo reads window.BUILD fallback', JSON.stringify({ os: dw.osDisplay, model: dw.deviceModel, chip: dw.chip }));

/* 6d. UA fallback when BUILD is absent; never throws. */
const wUa = makeWorld({ userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Mobile/15E148 Safari/604.1' });
const du = wUa.host.getDeviceInfo();
ok(du.ok === true && du.osVersion === '26.4' && du.osBuild === '' && du.osDisplay === '26.4' &&
   du.deviceModel === '' && du.chip === '' && du.deviceDisplay === '',
  'getDeviceInfo falls back to UA OS version when BUILD absent', JSON.stringify({ os: du.osDisplay, build: du.osBuild, dev: du.deviceDisplay }));

/* 6e. Malformed BUILD is parsed defensively without throwing. */
const wBadBuild = makeWorld({ lexicalBuild: { key: 27, profile: { source: 'weird' }, profileKey: null } });
const dbad = wBadBuild.host.getDeviceInfo();
ok(dbad.ok === true && dbad.osVersion === '27' && dbad.osBuild === '' &&
   dbad.deviceModel === '' && dbad.chip === '' && dbad.deviceDisplay === '',
  'getDeviceInfo handles malformed BUILD gracefully', JSON.stringify({ os: dbad.osDisplay, build: dbad.osBuild, model: dbad.deviceModel }));

/* 6e2. DFG metadata fallback: no BUILD, table key + __ncBuild + UA give
 * OS/build/chip A20 Pro. */
const wDfgMeta = makeWorld({
  userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Brave/1 Mobile/15E148 Safari/604.1',
  ncBuild: '24B156', tableKey: 'A20|24B156'
});
const ddfg = wDfgMeta.host.getDeviceInfo();
ok(ddfg.ok === true && ddfg.osVersion === '27.2.1' &&
   ddfg.osBuild === '24B156' && ddfg.osDisplay === '27.2.1 (24B156)' &&
   ddfg.chip === 'A20 Pro' && ddfg.deviceDisplay === 'A20 Pro',
  'getDeviceInfo DFG fallback derives OS/build + A20 Pro chip from table key',
  JSON.stringify({ os: ddfg.osDisplay, build: ddfg.osBuild, chip: ddfg.chip, dev: ddfg.deviceDisplay }));

/* 6e3. Safari 27.2.1 Version token may omit patch; CPU OS token or known build
 * recovers the full 27.2.1 version. */
const wSaf271 = makeWorld({
  userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1',
  ncBuild: '24B156', tableKey: 'A20|24B156'
});
const d271 = wSaf271.host.getDeviceInfo();
ok(d271.ok === true && d271.osVersion === '27.2.1' && d271.osDisplay === '27.2.1 (24B156)',
  'getDeviceInfo refines Version/27.2 with CPU OS 27_2_1 to 27.2.1',
  JSON.stringify({ os: d271.osDisplay, v: d271.osVersion }));
const wSafFrozen = makeWorld({
  userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1',
  ncBuild: '24B156', tableKey: 'A20|24B156'
});
const dFrozen = wSafFrozen.host.getDeviceInfo();
ok(dFrozen.ok === true && dFrozen.osVersion === '27.2.1' && dFrozen.osDisplay === '27.2.1 (24B156)',
  'getDeviceInfo recovers 27.2.1 from known 24B156 build when UA only has Version/27.2',
  JSON.stringify({ os: dFrozen.osDisplay, v: dFrozen.osVersion }));
const wSaf270 = makeWorld({
  userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1',
  ncBuild: '24A437', tableKey: 'A19 Pro|24A437'
});
const d270 = wSaf270.host.getDeviceInfo();
ok(d270.ok === true && d270.osVersion === '27.0' && d270.osDisplay === '27.0 (24A437)',
  'getDeviceInfo keeps Version/27.0 over frozen CPU OS 18_7',
  JSON.stringify({ os: d270.osDisplay, v: d270.osVersion }));

/* 6f. Halfboard CoreIPC host adapter: whitelist only, file: refused. */
const coreCalls = [];
const fakeCore = {
  title: function (text) {
    coreCalls.push({ m: 'title', args: Array.prototype.slice.call(arguments) });
    return { ok: true, name: '0x0baf', delivered: true, wake: { ok: true }, sendAttempts: 1 };
  },
  urlbar: function (url) {
    coreCalls.push({ m: 'urlbar', args: Array.prototype.slice.call(arguments) });
    return { ok: true, name: '0x0bb3', delivered: true, wake: { ok: true }, sendAttempts: 1 };
  },
  clipboardString: function (text) {
    coreCalls.push({ m: 'clipboardString', args: Array.prototype.slice.call(arguments) });
    return { ok: true, name: '0x0f3f', delivered: true, wake: { ok: true }, sendAttempts: 1 };
  },
  clipboardURL: function (url, titleText) {
    coreCalls.push({ m: 'clipboardURL', args: Array.prototype.slice.call(arguments) });
    return { ok: true, name: '0x0f40', delivered: true, wake: { ok: true }, sendAttempts: 1 };
  },
  send: function (msg, opts) {
    coreCalls.push({ m: 'send', msg: msg, opts: opts });
    return { ok: true, name: '0x0baf', delivered: true, sendAttempts: 1, wake: { ok: true } };
  },
  sendRaw: function (msg, opts) {
    coreCalls.push({ m: 'sendRaw', msg: msg, opts: opts });
    return { ok: true, name: '0x0baf', delivered: true, sendAttempts: 1, wake: { ok: true } };
  },
  armActivation: function () {
    coreCalls.push({ m: 'armActivation', args: Array.prototype.slice.call(arguments) });
    return { ok: true, active: true, build: '24A437' };
  },
  fullscreen: function (sel) {
    coreCalls.push({ m: 'fullscreen', args: Array.prototype.slice.call(arguments) });
    return { ok: true, fullscreenElement: true, sel: sel };
  },
  audio: function () {
    coreCalls.push({ m: 'audio', args: Array.prototype.slice.call(arguments) });
    return { ok: true, state: 'running', sampleRate: 48000 };
  },
  sleepDisabler: function (on, reason) {
    coreCalls.push({ m: 'sleepDisabler', args: Array.prototype.slice.call(arguments) });
    return { ok: true, id: '0xabc', active: on === 'on', reason: reason || null };
  },
  haptic: function () {
    coreCalls.push({ m: 'haptic', args: Array.prototype.slice.call(arguments) });
    return { ok: true, name: '0x0bfb', delivered: true };
  },
  allowMotion: function () {
    coreCalls.push({ m: 'allowMotion', args: Array.prototype.slice.call(arguments) });
    return { ok: true, oldState: 2 };
  },
  motionEnable: function () {
    coreCalls.push({ m: 'motionEnable', args: Array.prototype.slice.call(arguments) });
    return { ok: true, listening: true, events: 0 };
  },
  motionStatus: function () {
    coreCalls.push({ m: 'motionStatus', args: Array.prototype.slice.call(arguments) });
    return { ok: true, listening: true, events: 0 };
  },
  fpsProbe: function () {
    coreCalls.push({ m: 'fpsProbe', args: Array.prototype.slice.call(arguments) });
    return { ok: true, nominalFPS: 60, engaged: 1 };
  },
  fpsSet: function (n) {
    coreCalls.push({ m: 'fpsSet', args: Array.prototype.slice.call(arguments) });
    return { ok: true, fps: n, experimental: true };
  }
};
const wc = makeWorld({ coreipc: fakeCore });
ok(wc.host && typeof wc.host.coreipcCall === 'function', 'injector exposes __halfHost.coreipcCall');
ok(wc.host.coreipcStatus().ok === true && wc.host.coreipcStatus().available === true,
  'coreipcStatus reports fake coreipc available');
const cu = wc.host.coreipcCall('urlbar', ['https://example.com/']);
ok(cu.ok === true && cu.name === '0x0bb3' && coreCalls.length === 1 &&
   coreCalls[0].m === 'urlbar' && coreCalls[0].args[0] === 'https://example.com/',
  'coreipcCall urlbar forwards URL and returns helper result', JSON.stringify(cu));
const cf = wc.host.coreipcCall('urlbar', ['file:///etc/passwd']);
const cf2 = wc.host.coreipcCall('urlbar', ['  FILE:///etc/passwd']);
ok(cf.ok === false && cf.e === 'file-url-refused' && cf2.ok === false && cf2.e === 'file-url-refused' &&
   coreCalls.length === 1, 'coreipcCall refuses file: URL before helper', JSON.stringify(cf));
const ct = wc.host.coreipcCall('title', ['Title']);
const cs = wc.host.coreipcCall('clipboardString', ['CLIP']);
const cl = wc.host.coreipcCall('clipboardURL', ['https://oe.test/', 'OE']);
ok(ct.ok === true && ct.name === '0x0baf' && cs.ok === true && cs.name === '0x0f3f' &&
   cl.ok === true && cl.name === '0x0f40' && coreCalls.length === 4 &&
   coreCalls[1].m === 'title' && coreCalls[1].args[0] === 'Title' &&
   coreCalls[2].m === 'clipboardString' && coreCalls[2].args[0] === 'CLIP' &&
   coreCalls[3].m === 'clipboardURL' && coreCalls[3].args[0] === 'https://oe.test/' &&
   coreCalls[3].args[1] === 'OE',
  'coreipcCall forwards title/clipboardString/clipboardURL args');
const cbad = wc.host.coreipcCall('send', [{ name: 0x0baf }]);
const cbad2 = wc.host.coreipcCall('sendRaw', [{ name: 0x0baf }]);
const cbad3 = wc.host.coreipcCall('grantPaths', [['/etc']]);
const cargs = wc.host.coreipcCall('title', ['a', 'b']);
ok(cbad.ok === false && cbad.e === 'body' &&
   cbad2.ok === false && cbad2.e === 'body' &&
   cbad3.ok === false && cbad3.e === 'unsupported-method' &&
   cargs.ok === false && cargs.e === 'args' && coreCalls.length === 4,
  'coreipcCall rejects missing body/non-whitelisted helpers/extra args without calling coreipc');
const rawSend = wc.host.coreipcCall('send', [{ name: '0x0baf', dest: '0x27', payload: '0x00' }, { dry: true }]);
const rawSendRaw = wc.host.coreipcCall('sendRaw', [{ body: '0x0000baf0000000027000000000000000' }, { connection: 'net' }]);
ok(rawSend.ok === true && rawSend.name === '0x0baf' && rawSendRaw.ok === true &&
   coreCalls.length === 6 &&
   coreCalls[4].m === 'send' && coreCalls[4].msg.name === '0x0baf' && coreCalls[4].msg.dest === '0x27' &&
   coreCalls[4].msg.payload === '0x00' && coreCalls[4].opts.dry === true &&
   coreCalls[5].m === 'sendRaw' && coreCalls[5].msg.body === '0x0000baf0000000027000000000000000' &&
   coreCalls[5].opts.connection === 'net',
  'coreipcCall forwards send/sendRaw raw message objects + safe options', JSON.stringify({ s: coreCalls[4], sr: coreCalls[5] }));
const nfBase = coreCalls.length;
const nfArm = wc.host.coreipcCall('armActivation', []);
const nfFs = wc.host.coreipcCall('fullscreen', ['body']);
const nfAu = wc.host.coreipcCall('audio', []);
const nfSlOn = wc.host.coreipcCall('sleepDisabler', ['on', 'game']);
const nfSlOff = wc.host.coreipcCall('sleepDisabler', ['off']);
const nfHap = wc.host.coreipcCall('haptic', []);
const nfAm = wc.host.coreipcCall('allowMotion', []);
const nfMe = wc.host.coreipcCall('motionEnable', []);
const nfMs = wc.host.coreipcCall('motionStatus', []);
const nfFp = wc.host.coreipcCall('fpsProbe', []);
const nfFset = wc.host.coreipcCall('fpsSet', ['0x78']);
ok(nfArm.ok === true && nfFs.ok === true && nfFs.sel === 'body' &&
   nfAu.ok === true && nfSlOn.ok === true && nfSlOn.reason === 'game' &&
   nfSlOff.ok === true && nfHap.ok === true && nfAm.ok === true &&
   nfMe.ok === true && nfMs.ok === true && nfFp.ok === true &&
   nfFset.ok === true && nfFset.fps === 120 &&
   coreCalls.length === nfBase + 11 &&
   coreCalls[nfBase].m === 'armActivation' && coreCalls[nfBase].args.length === 0 &&
   coreCalls[nfBase + 1].m === 'fullscreen' && coreCalls[nfBase + 1].args[0] === 'body' &&
   coreCalls[nfBase + 2].m === 'audio' &&
   coreCalls[nfBase + 3].m === 'sleepDisabler' && coreCalls[nfBase + 3].args[0] === 'on' &&
   coreCalls[nfBase + 3].args[1] === 'game' &&
   coreCalls[nfBase + 4].m === 'sleepDisabler' && coreCalls[nfBase + 4].args[0] === 'off' &&
   coreCalls[nfBase + 5].m === 'haptic' && coreCalls[nfBase + 6].m === 'allowMotion' &&
   coreCalls[nfBase + 7].m === 'motionEnable' && coreCalls[nfBase + 8].m === 'motionStatus' &&
   coreCalls[nfBase + 9].m === 'fpsProbe' &&
   coreCalls[nfBase + 10].m === 'fpsSet' && coreCalls[nfBase + 10].args[0] === 120,
  'coreipcCall forwards whitelisted native-feel helpers (fpsSet parses 0x78 -> 120)',
  JSON.stringify(coreCalls.slice(nfBase)));
const nfBadBase = coreCalls.length;
const nfBadFs = wc.host.coreipcCall('fullscreen', [123]);
const nfBadSl = wc.host.coreipcCall('sleepDisabler', ['maybe']);
const nfBadSlR = wc.host.coreipcCall('sleepDisabler', ['on']);
const nfBadFps = wc.host.coreipcCall('fpsSet', [999]);
const nfBadFpsS = wc.host.coreipcCall('fpsSet', ['nope']);
const nfBadArm = wc.host.coreipcCall('armActivation', ['x']);
ok(nfBadFs.ok === false && nfBadFs.e === 'args' &&
   nfBadSl.ok === false && nfBadSl.e === 'args' &&
   nfBadSlR.ok === false && nfBadSlR.e === 'args' &&
   nfBadFps.ok === false && nfBadFps.e === 'args' &&
   nfBadFpsS.ok === false && nfBadFpsS.e === 'args' &&
   nfBadArm.ok === false && nfBadArm.e === 'args' &&
   coreCalls.length === nfBadBase,
  'coreipcCall rejects invalid native-feel args without calling helpers',
  JSON.stringify([nfBadFs, nfBadSl, nfBadSlR, nfBadFps, nfBadFpsS, nfBadArm]));
const wNoCore = makeWorld({});
const noCore = wNoCore.host.coreipcCall('title', ['x']);
ok(noCore.ok === false && noCore.e === 'unsupported' && /inject/i.test(String(noCore.note)) &&
   /native-call\/sys_extras\.js/.test(String(noCore.note)),
  'coreipcCall missing coreipc fails closed with inject hint', noCore.note);

/* 7. Static HTML wiring checks. */
ok(/id="wTf"[^>]*data-live="0"/.test(html), 'widget starts with data-live="0"');
ok(/function demoTargetFlags\(\)[\s\S]*?addrUser:\s*"0xc7df4666456a598b"[\s\S]*?addrKern:\s*"0xd16c5b76ad99bccf"/.test(html),
  'demo target flags carry sample target addresses (not commpage addresses)');
ok(/if \(!isHosted\(\)\) \{[\s\S]*?demoTargetFlags\(\)[\s\S]*?\} else if \(!tf\) \{/.test(html),
  'hosted mode never falls back to demo values on missing/failed host read');
ok(/box\.title = "ASB Target Flags @ "[\s\S]*?addr /.test(html), 'widget title includes target addresses');
ok(/<div class="w-tf-cap">ASB Target Flags<\/div>/.test(html) &&
   />USER</.test(html) && />KERN</.test(html) && !/>KERNEL</.test(html),
  'widget labels the ASB Target Flags block USER/KERN');
ok(/if \(r && r\.ok\) \{ tfCache = r; return r; \}/.test(html) &&
   /return r \|\| null; \/\* failures are retried/.test(html),
  'successful live read cached, failures retried');
ok(/ASB Target Flags", tf \? \(tf\.ok \? \(fmtFlagHex\(tf\.user\) \+ " \/ " \+ fmtFlagHex\(tf\.kern\) \+ " · addr " \+ fmtFlagHex\(tf\.addrUser\)/.test(html),
  'Settings shows all four values');
ok(/id="wS"[^>]*title="[^"]*slide[^"]*gate/i.test(html) && /id="wS"[^>]*aria-label="[^"]*slide[^"]*gate/i.test(html),
  'widget S has boot-slide gate tooltip + aria-label');
ok(/id="wBoot"/.test(html) && /function bootLabel\(mode\)[\s\S]*BOOT GOOD[\s\S]*BOOT BAD[\s\S]*BOOT UNKNOWN/.test(html) &&
   /hostCallAsync\("netFetch", \["\/status"\], null\)/.test(html) &&
   /boot_mode/.test(html),
  'boot indicator derives GOOD/BAD from honest /status boot_mode (not guessed)');
ok(/function bootInferGoodFromStatus\(j\)[\s\S]*doc\.indexOf\("LANDED"\)[\s\S]*rv\.indexOf\("READY"\)[\s\S]*rec === "none"/.test(html) &&
   /function bootInferGoodFromLive\(st\)[\s\S]*st\.chainReady && st\.gate && st\.complete/.test(html) &&
   /function bootResolve\(mode, j, st\)[\s\S]*if \(state === "unknown"\)/.test(html) &&
   /inferred GOOD from /.test(html),
  'boot fallback requires unknown + landed/ready or live chainReady+gate+complete evidence');
ok(/\+\s*" calls"\)/.test(html) && !/\+ " syscalls"/.test(html) && !/syscalls"/.test(html),
  'footer count says calls, not syscalls');
ok(!/class="dots"/.test(html) && !/\.dots\s*\{/.test(html), 'decorative home page dots removed');
ok(/if \(id === "files"\) \{ launchNativeFiles\(\); return; \}/.test(html) &&
   !/Preview Sample Folder/.test(html) && !/How it is wired/.test(html),
  'Native Files launches directly without intermediate stub/sample view');
ok(/pre\.out\.logbox \{ max-height: none; overflow: visible; \}/.test(html),
  'Log/Evidence boxes have no nested scrollbars');
ok(/\.appcontent\.console-mode/.test(html) && /Safari Web Inspector/.test(html) &&
   /"sys\.status\(\)", "typeof sys"/.test(html) && !/window\.sys\.status\(\)/.test(html),
  'Console full-screen layout, Safari note, and simplified sys snippets');
ok(!/setUniversalAccess/.test(html) && !/addrOf\(window\)\s*\+\s*0xf20n/.test(html) && !/0xf20n/.test(html) &&
   !/172\.16\.0\.20/.test(html),
  'old Cross-origin unvalidated SecurityOrigin/window+0xf20 write path and hardcoded target removed');
ok(/var UA_UNIVERSAL_ACCESS_OFFSET = 0x38n;/.test(html) &&
   /function uaInspectOrigin\(\)/.test(html) && /function withUniversalAccess\(fn\)/.test(html) &&
   /function uaProtocolFallback\(exp, docUrl\)/.test(html) &&
   /SecurityOriginPolicy pointer invalid/.test(html) && /Document URL mismatch/.test(html) &&
   /SecurityOrigin protocol mismatch/.test(html) && /SecurityOrigin host mismatch/.test(html) &&
   /SecurityOrigin port mismatch/.test(html) && /refcount implausible/.test(html) &&
   /protocolUnreadable: false/.test(html) && /originRefUnreadable: false/.test(html) &&
   /policyRefUnreadable: false/.test(html) && /variantIndexUnreadable: false/.test(html) &&
   /oldQUnreadable: false/.test(html) && /hostPtr: null/.test(html) &&
   /domainHeaderUnreadable: false/.test(html) &&
   /headerPreOpRestoreWrite: null/.test(html) &&
   /universalAccess header pre-op restore verification failed/.test(html) &&
   /universalAccess header re-forge failed/.test(html) &&
   /var UA_HEADER_FORGE_Q = 0x0000000100000001n;/.test(html) &&
   /function uaAllowedBoolQ\(v\)/.test(html) && /0x0001010000000000n/.test(html) &&
   /info\.oldQUnreadable = true;/.test(html) && /info\.oldQ = null;/.test(html) &&
   /header forge host pointer unsuitable/.test(html) &&
   /header forge domain header mismatch/.test(html) &&
   /domainHeaderUnreadable = true/.test(html) &&
   /header forge filePath not null/.test(html) &&
   /header forge write failed/.test(html) && /header forge readback mismatch/.test(html) &&
   /unreadable after header forge/.test(html) && /unexpected value/.test(html) &&
   /header restore verification failed/.test(html) &&
   /Document URL origin mismatch/.test(html) &&
   /var newQ = oldQ \| 1n;/.test(html) && /bitOk = \(wOk === true\) && \(rr === oldQ\)/.test(html) &&
   /universalAccess restore verification failed/.test(html) &&
   /universalAccess already set; refusing to toggle/.test(html),
  'validated universalAccess helper checks chain/refcounts/doc URL/protocol/host/port, tolerates unreadable padded/protocol qwords with doc-origin fallback, forges +0x30 header for out-of-window +0x38, sets only low bit, restores bit then header and verifies all readbacks');
ok(/var APP_TITLES = \{[^}]*files:[^}]*sys:\s*"Syscalls"[^}]*browser:\s*"Browser",\s*coreipc:\s*"CoreIPC",\s*settings:\s*"Settings",\s*kernel:\s*"Kernel"[^}]*\}/.test(html) &&
   /<button class="app" type="button" data-app="coreipc"[\s\S]*?<span class="label">CoreIPC<\/span>\s*<\/button>\s*<button class="app" type="button" data-app="settings"/.test(html) &&
   /<button class="app" type="button" data-app="settings"[\s\S]*?<span class="label">Settings<\/span>\s*<\/button>\s*<button class="app" type="button" data-app="kernel"[\s\S]*?<span class="label">Kernel<\/span>\s*<\/button>/.test(html) &&
   !/data-app="(sop|strings|spy|clipboard|net|exfil|snapshot|beacon|device)"/.test(html) &&
   !/Device &amp; Settings|Device & Settings/.test(html),
  'home registry/grid exposes 9 visible apps with Kernel on the next row after CoreIPC/Settings (hidden apps removed)');
ok(/data-app="kernel" aria-label="Kernel" title="Kernel">\s*<span class="icon icon-kernel">/.test(html) &&
   /\.icon-kernel \{ background: linear-gradient\(180deg, #ffd36b 0%, #e09a1f 52%, #8b5406 100%\); \}/.test(html) &&
   /function renderKernel\(\)/.test(html) && /function afterKernel\(\)/.test(html) &&
   /else if \(id === "kernel"\) renderKernel\(\);/.test(html) &&
   /else if \(id === "kernel"\) afterKernel\(\);/.test(html) &&
   !/class="dockbtn"[^>]*data-app="kernel"/.test(html),
  'Kernel grid icon gradient + app render/hook wiring follow Halfboard app style');
ok(/<button class="app" type="button" data-app="coreipc" aria-label="CoreIPC" title="CoreIPC">\s*<span class="icon icon-coreipc">/.test(html) &&
   /\.icon-coreipc \{ background: linear-gradient\(180deg, #c09bff 0%, #7b55e8 52%, #40269e 100%\); \}/.test(html) &&
   /\.cipc-lead \{/.test(html) && /pre\.out\.cipc-out \{/.test(html),
  'CoreIPC grid icon gradient + app CSS follow Halfboard icon/card style');
ok(/function renderCoreIPC\(\)/.test(html) && /function afterCoreIPC\(\)/.test(html) &&
   /else if \(id === "coreipc"\) renderCoreIPC\(\);/.test(html) &&
   /else if \(id === "coreipc"\) afterCoreIPC\(\);/.test(html) &&
   /id="cipcUrl"[^>]*value="https:\/\/sl0p\.ra1n"/.test(html) &&
   /id="cipcSendUrl"/.test(html) && /id="cipcSendTitle"/.test(html) &&
   /id="cipcSendClipStr"/.test(html) && /id="cipcSendClipUrl"/.test(html) &&
   /id="cipcResult"/.test(html) && /id="cipcBadge"/.test(html) &&
   /id="cipcStatus"/.test(html) && /id="cipcRefresh"/.test(html) &&
   /Set URL <span class="mono">0x0bb3<\/span>/.test(html) &&
   /Set Title <span class="mono">0x0baf<\/span>/.test(html) &&
   /0x0f3f/.test(html) && /0x0f40/.test(html) &&
   /id="cipcRawMode"/.test(html) && /id="cipcRawName"/.test(html) && /id="cipcRawDest"/.test(html) &&
   /id="cipcRawHex"/.test(html) && /id="cipcRawDry"/.test(html) && /id="cipcRawConn"/.test(html) &&
   /id="cipcSendRaw"/.test(html) && /id="cipcSendMsg"/.test(html) &&
   /function cipcDoRaw\(/.test(html) && /function cipcParseUInt\(/.test(html) && /function cipcNormalizeHex\(/.test(html) &&
   !/Side effects, not navigation:/.test(html) &&
   !/Nothing is sent until you press a button/.test(html),
  'CoreIPC app UI leads Set URL, includes title/clipboard/raw cards, result card, no side-effect paragraph');
ok(/var AUTO_COREIPC_URL = "https:\/\/sl0p\.ra1n";/.test(html) &&
   /var AUTO_COREIPC_DELAY_MS = 5000;/.test(html) &&
   /function autoCoreIpcUrl\(/.test(html) &&
   /setTimeout\(autoCoreIpcUrl, AUTO_COREIPC_DELAY_MS\);/.test(html) &&
   /autoUrlTarget: AUTO_COREIPC_URL/.test(html),
  'CoreIPC app auto-sends 0x0bb3 to https://sl0p.ra1n 5s after Halfboard boot');
ok(/function cipcValidateUrl\(raw, label\)/.test(html) && /file-url-refused/.test(html) &&
   /0x0bb3 kills the sender on a file: URL; never send file: early/.test(html) &&
   /if \(\/\^file:\/i\.test\(s\)\)/.test(html) &&
   /hostCallArgs\("coreipcCall", \[method, args\], undefined\)/.test(html) &&
   /Standalone demo — no held page/.test(html) &&
   /window\.sys\.coreipc<\/span> is absent\. Inject/.test(html),
  'CoreIPC app validates URLs, refuses file: in UI, calls whitelisted host adapter, honest standalone/absent states');
ok(/var HB_COREIPC_ALLOWED = \{[\s\S]*?title: 1[\s\S]*?armActivation: 0[\s\S]*?fullscreen: 1[\s\S]*?sleepDisabler: 2[\s\S]*?fpsSet: 1[\s\S]*?send: 2, sendRaw: 2[\s\S]*?\};/.test(injSrc) &&
   /function hbCoreIpcCall\(method, args\)/.test(injSrc) &&
   /Object\.prototype\.hasOwnProperty\.call\(HB_COREIPC_ALLOWED, method\)/.test(injSrc) &&
   /coreipcCall: hbCoreIpcCall/.test(injSrc) &&
   /file-url-refused/.test(injSrc) &&
   /0x0bb3 kills the sender on a file: URL; never send file: early/.test(injSrc) &&
   /var isRaw = \(method === "send" \|\| method === "sendRaw"\)/.test(injSrc) &&
   !/HB_COREIPC_ALLOWED = \{[^}]*\bregisterBlob\b/.test(injSrc),
  'halfboard_inject exposes whitelisted coreipcCall incl. raw send/sendRaw (no memory) with file: refusal');
ok(!/data-app="objects"/.test(html) && !/objects:\s*"Objects"/.test(html) && !/\.icon-objects\s*\{/.test(html) &&
   /<div class="card" id="obCard">/.test(html) && /<div id="obBody"><\/div>/.test(html),
  'Objects browser is embedded inside Memory (no 8th grid app/icon)');
var memRenderSrc = html.slice(html.indexOf('function renderMemory()'), html.indexOf('function afterMemory()'));
ok(/renderObjects\(\);/.test(memRenderSrc) && !/How it works/.test(memRenderSrc) &&
   /id="memAddr"/.test(memRenderSrc) && /id="memReadBtn"/.test(memRenderSrc) && /id="memWriteBtn"/.test(memRenderSrc),
  'Memory render keeps 64-bit read/write card and embeds Objects (old How it works removed)');
ok(/function afterMemory\(\)[\s\S]*?afterObjects\(\);/.test(html) &&
   /function renderObjects\(\) \{\s*return openObjectsPanel\(\{\}\);/.test(html) &&
   /if \(activeApp !== 'memory'\) return;/.test(html),
  'Memory after-open refreshes embedded Objects session');
var obStart = html.indexOf('Memory / Objects browser (read-only object graph)');
var obEnd = html.indexOf('end Memory / Objects browser (read-only object graph)');
var obSrc = obStart >= 0 && obEnd > obStart ? html.slice(obStart, obEnd) : '';
ok(obSrc.length > 20000 &&
   /const OB_SCHEMA = \{/.test(obSrc) && /const OB_DERIVE = \{/.test(obSrc) && /const OB_CHECKS = \[/.test(obSrc) &&
   /function createStubMemoryProvider\(/.test(obSrc) && /function createLiveMemoryProvider\(/.test(obSrc) &&
   /function obRead\(ctx, addr\)/.test(obSrc) && /function obAction\(provider, fn, opts\)/.test(obSrc) &&
   /function renderObjects\(\)/.test(obSrc) && /function afterObjects\(\)/.test(obSrc) &&
   /function obSyncMemAddr\(addr\)/.test(obSrc) && /document\.getElementById\('memAddr'\)/.test(obSrc) &&
   /obSession = obNewSession\(obChooseProvider\(\)\);/.test(obSrc),
  'OB module embedded with schema/resolvers/checks/read layer/providers/UI and #memAddr sync', obSrc.length);
ok(/name: 'Document'/.test(obSrc) && /name: 'LocalFrame'/.test(obSrc) && /name: 'Page'/.test(obSrc) &&
   /name: 'Chrome'/.test(obSrc) && /name: 'WebPage'/.test(obSrc) && /name: 'WebProcess'/.test(obSrc) &&
   /name: 'UI \/ parent connection'/.test(obSrc) && /name: 'Networking connection'/.test(obSrc) &&
   /name: 'GPU connection'/.test(obSrc) && /name: 'SharedMemory \(GPU stream\)'/.test(obSrc) &&
   /name: 'ImageBufferSet map'/.test(obSrc) &&
   /\bimageBufferSet: \{/.test(obSrc) && /\bsharedMemory: \{/.test(obSrc) &&
   /\bpage: \{/.test(obSrc) && /\bframe: \{/.test(obSrc) &&
   !/0x1[0-9a-f]{8}/.test(obSrc.slice(obSrc.indexOf('const OB_SCHEMA'), obSrc.indexOf('const OB_DERIVE'))),
  'OB schema includes required DOM/process/IPC/GPU/buffer objects without hardcoded heap addresses');
ok(['write64Any(', 'fakeobj(', 'writeBytes(', 'write64(', 'writeField('].every(function(t){ return obSrc.indexOf(t) < 0; }) &&
   obSrc.indexOf('host.retarget(') >= 0 && obSrc.indexOf('host.restorePtr(') >= 0 &&
   /finally \{ obDisarm\(ctx\); \}/.test(obSrc) && /restoreFailed/.test(obSrc) &&
   /winArmed/.test(obSrc),
  'OB source is read-only: no target write primitives; only verified carrier retarget/restore + finally disarm');
ok(/obSession = obNewSession\(obChooseProvider\(\)\);\s*obSelectObject\(id, \{ render: true, resetFollow: true, notifyUnresolved: true \}\);/.test(obSrc) &&
   /if \(!isHosted\(\)\) \{[\s\S]*?stub\.demo = true;[\s\S]*?return stub;[\s\S]*?return createLiveMemoryProvider\(\);/.test(obSrc) &&
   /function obProviderLabel\(p\)/.test(obSrc) && /'no memory primitives'/.test(obSrc),
  'OB providers: standalone demo stub explicit; hosted live or fail-closed none; Rescan re-chooses');
ok(/objects: \{[\s\S]*?schema: OB_SCHEMA, kinds: OB_KINDS, checks: OB_CHECKS,[\s\S]*?createStubMemoryProvider: createStubMemoryProvider, createLiveMemoryProvider: createLiveMemoryProvider,[\s\S]*?chooseProvider: obChooseProvider, open: openObjectsPanel, render: renderObjects,[\s\S]*?select: obSelectObject, snapshot: obSnapshot, hexLines: obHexLines, asciiOf: obAsciiOf,[\s\S]*?qwordHex: obQwordHex, decodePtr: obDecodePtr, isAddr: obIsAddr, action: obAction,[\s\S]*?read: obRead, ptr: obPtr, obj: obObj, readHex: obReadHex, followAddr: obFollowAddr,[\s\S]*?followField: obFollowField, hexNav: obHexNav, hexJump: obHexJumpInput,[\s\S]*?scanIbs: obScanIbs, state: function \(\) \{ return obSession; \}, resetFollow: obResetFollow/.test(html),
  '__halfState.objects exposes schema/providers/render/select/snapshot/hex/follow/IBS hooks');
ok(/\.ob-root \{[\s\S]*?--line:[\s\S]*?min-width: 0; display: flex;/.test(html) &&
   /\.ob-root input\.ob-jump \{/.test(html) && /\.ob-shell \{[\s\S]*?grid-template-columns: 248px minmax\(0, 1fr\)/.test(html) &&
   /@media \(max-width: 640px\) \{[\s\S]*?\.ob-shell \{ grid-template-columns: minmax\(0, 1fr\); \}/.test(html) &&
   (html.match(/id="obBody"/g) || []).length === 1 && (html.match(/id="obJump"/g) || []).length === 1,
  'OB CSS scoped under .ob-root with mobile single-column layout and unique IDs');
ok(/data-app="sys"[^>]*aria-label="Syscalls"[^>]*title="Syscalls"[\s\S]*?<span class="label">Syscalls<\/span>/.test(html) &&
   !/>Syscall<\/span>/.test(html) && !/Syscall Console/.test(html),
  'Syscall app is plural Syscalls in grid label/aria/title/heading');
ok(/data-app="settings" aria-label="Settings" title="Settings">\s*<span class="icon icon-settings">/.test(html) &&
   /class="dockbtn" type="button" data-app="settings" aria-label="Settings" title="Settings">\s*<span class="icon icon-settings">/.test(html) &&
   !/class="dockbtn"[^>]*data-app="sys"/.test(html) && !/\.icon-device\s*\{/.test(html),
  'grid + dock Settings use gray gear icon; dock is Files/Log/Console/Settings');
ok(!/africanrain/i.test(html) && /x-sl0pra1n-demo: 1/.test(html) &&
   /\/beacon\/sl0pra1n-exfil/.test(html) && /last: "sl0pra1n\/demo"/.test(html),
  'branding uses lowercase sl0pra1n (digit 1) in all active strings');
ok(/\.w-tf-row \.k \{[\s\S]*?flex: 0 0 30px; width: 30px; min-width: 30px;/.test(html) &&
   /\.w-tf-row \.v \{[\s\S]*?font-family: ui-monospace, "SF Mono", Menlo, Monaco, Consolas, "Liberation Mono", monospace;[\s\S]*?letter-spacing: 0;[\s\S]*?font-variant-numeric: tabular-nums;[\s\S]*?font-feature-settings: "tnum" 1;[\s\S]*?overflow: visible; text-overflow: clip;/.test(html) &&
   !/\.w-tf-row \.v \{[^}]*text-overflow: ellipsis/.test(html),
  'ASB target flag labels fixed width and explicit mono tabular values not clipped');
ok(/\.w-foot \{[\s\S]*?white-space: normal; overflow: visible; text-overflow: clip;[\s\S]*?overflow-wrap: anywhere;/ .test(html) &&
   !/\.w-foot \{[^}]*text-overflow: ellipsis/.test(html),
  'footer wraps and overflows instead of truncating with ellipsis');
ok(/\.widget-status \{[^}]*overflow: visible;/.test(html),
  'status widget allows overflow so full footer/target info is visible');
ok(/function refreshConnectionUI\(st\)[\s\S]*?hostCall\("getLinkState", null\)[\s\S]*?connected \? "LIVE" : "OFFLINE"[\s\S]*?badge\.className = "pill " \+ cls;/.test(html) &&
   /function updateClock\(\)[\s\S]*?refreshConnectionUI\(lastStatus\);/.test(html) &&
   /\.pill\.off \{[^}]*color: #ff8b85;/.test(html),
  'chain status badge reflects live WebSocket connected/offline and ticks');
ok(/Link \(WS eval\)/.test(html) && /lk\.connected \? "connected"/.test(html),
  'settings shows WS eval link state row');
ok(/out\.chainKind = isDfg \? "dfg" : "css\+brotli"/.test(injSrc) &&
   /var chainLabel = st\.chainKind && st\.chainKind !== "—" \? st\.chainKind : st\.stage/.test(html),
  'status widget foot labels chain kind dfg / css+brotli');
ok(/getLinkState: hbGetLinkState/.test(injSrc) &&
   /function hbGetLinkState\(\)[\s\S]*?__w18LiveState[\s\S]*?connected === true/.test(injSrc) &&
   /out\.link = hbGetLinkState\(\);/.test(injSrc),
  'injector exposes read-only getLinkState from __w18LiveState');
ok(html.includes('var isDfg = !!(lastStatus && lastStatus.dfg);') &&
   html.includes('el.hidden = isDfg;') &&
   html.includes('el.style.display = isDfg ? "none" : "";') &&
   html.includes('if (isDfg) return;') &&
   html.includes('if (lastStatus && lastStatus.dfg) {'),
  'boot verdict widget is hidden on the DFG path');
ok(html.includes('var uptimeBaseMs = 0;') &&
   html.includes('function refreshUptimeUI()') &&
   html.includes('refreshUptimeUI();') &&
   html.includes('uptimeBaseMs = Number(st.uptimeMs) || 0;') &&
   html.includes('uptimeBaseAt = Date.now();'),
  'uptime widget ticks from real clock while the clock updates');
ok(/function fmtFlagHex\(v\)[\s\S]*?padStart\(16, "0"\)/.test(html) &&
   /id="wTfUsr">0x08acf5210b466b05</.test(html) &&
   /id="wTfKern">0x93e78adcded4d3d5</.test(html),
  'ASB target flags display zero-padded 64-bit hex so USER/KERN have equal width');
ok(/function renderSys\(\)/.test(html) && /<select id="hbSysfn">/.test(html) &&
   /<h2 style="margin:0">Syscalls \(window\.sys\)<\/h2>/.test(html) &&
   /function renderSysArgs\(fn\)/.test(html) && /function readSysArgs\(fn\)/.test(html) &&
   /formatSysCall\(fn, parsed\.args\)/.test(html) &&
   /No arguments — calls/.test(html),
  'Syscalls app uses method select + dynamic argument inputs with no-arg path');
ok(/class="safari-chrome"/.test(html) && /input id="brUrl" class="safari-addr"/.test(html) &&
   /id="brCookies"[^>]*>Read cookies</.test(html) &&
   /input id="brUrl"[^>]*value="https:\/\/"/.test(html) && /placeholder="https:\/\/example\.com"/.test(html) &&
   /id="brFrame"[^>]*sandbox="allow-same-origin allow-forms"/.test(html) &&
   !/allow-popups/.test(html) && !/allow-top-navigation/.test(html) &&
   !/allow-modals|allow-downloads/.test(html),
  'Browser chrome uses https:// default and safe same-origin initial sandbox without popups/top-nav');
ok(/input\.safari-addr \{[^}]*font-size: 16px/.test(html) &&
   /\.ob-root input\.ob-jump \{[^}]*font: 16px/.test(html),
  'iOS Safari text inputs use >=16px font to avoid focus auto-zoom');
ok(/function previewSandboxFor\(url\)[\s\S]*?if \(isSameOriginUrl\(url\) && browserSafeSameOriginPath\(url\)\) return "allow-same-origin allow-forms";[\s\S]*?return "";/.test(html) &&
   !/allow-same-origin[^"']*allow-scripts|allow-scripts[^"']*allow-same-origin/.test(html),
  'Browser sandbox hardened: allowlisted same-origin only, cross-origin/other paths sandbox empty');
ok(/ready · enter a URL/.test(html) && /\[demo\] local preview only/.test(html) &&
   !/iOS 7 Safari-style preview/.test(html) && !/preview scripts disabled/.test(html),
  'Browser uses concise initial status and long iOS7/status line is gone');
ok(/var browserState = \{[\s\S]*?lastUrl: "", resolvedUrl: "", loadSeq: 0, loadTimer: null, loaded: false, mode: "",[\s\S]*?previewSource: "", fetchedInfo: null[\s\S]*?\};/.test(html) &&
   /if \(browserState && browserState\.loadTimer\)/.test(html) &&
   /function resolvePreviewUrl\(u\)/.test(html) && /candidate = "https:\/\/" \+ raw;/.test(html) &&
   /function browserSafeSameOriginPath\(url\)/.test(html) &&
   /function browserLocalNoticeDoc\(title, lines\)/.test(html) &&
   /function browserShowLocalNotice\(seq, title, lines, note\)/.test(html) &&
   /function browserBuildTextPreviewDoc\(finalUrl, body, contentType, status, statusText\)/.test(html) &&
   /Cross-origin preview unavailable/.test(html) &&
   /u\.pathname !== "\/tools\/browser-demo\.html"/.test(html) &&
   /hb_demo=alpha; Path=\/; SameSite=Lax/.test(html) && /; Secure/.test(html),
  'Browser tracks load state/timer, resolves URLs safely, blocks heavy same-origin embeds, sets demo cookie only on demo path');
ok(/function browserLoadCrossOriginFetched/.test(html) && /function browserLoadCrossOriginFallback/.test(html) &&
   /withUniversalAccess\(function \(\)/.test(html) && /credentials: "include"/.test(html) &&
   /cache: "no-store"/.test(html) && /redirect: "follow"/.test(html) &&
   /BROWSER_FETCH_MAX_BYTES = 1024 \* 1024/.test(html) &&
   /function browserBuildRichPreviewDoc\(finalUrl, body, contentType\)/.test(html) &&
   /function browserBuildTextPreviewDoc\(finalUrl, body, contentType, status, statusText\)/.test(html) &&
   /replaceBrowserFrame\(htmlLike \? "allow-same-origin allow-forms" : ""\)/.test(html) &&
   /previewSource = htmlLike \? "srcdoc-rich" : "srcdoc-text"/.test(html) &&
   /rendered HTML \(scripts blocked; images\/CSS\/fonts allowed\)/.test(html) &&
   /img-src https: http: data: blob:/.test(html) && /script-src/.test(html) &&
   /browserShowLocalNotice\(seq, "Cross-origin preview unavailable"/.test(html) &&
   /Open tab/.test(html) && !/allow-scripts allow-forms/.test(html) && !/fallback iframe/.test(html),
  'Browser cross-origin fetch renders capped rich HTML (images/CSS allowed, scripts blocked) or text; failures show local notice + Open tab, no live iframe');
ok(/source: iframe\.contentDocument\.cookie \(same-origin, read-only\)/.test(html) &&
   /direct cookie read unavailable \(blank\/blocked or no document\)/.test(html) &&
   /cross-origin SOP blocked direct iframe\.contentDocument access/.test(html) &&
   /Read cookies is read-only: no SecurityOrigin patch during this read/.test(html) &&
   /source: fetched srcdoc preview document \(same-origin with held page; NOT target origin\)/.test(html) &&
   /cookies read \(held origin\)/.test(html) &&
   /source: fetched srcdoc DOM \(parsed from fetched HTML text; origin = held origin, not target\)/.test(html) &&
   /page-rendered DOM text/.test(html) && /not a cookie jar/.test(html) &&
   /function browserPeepholeText\(url\)/.test(html),
  'Browser cookie/DOM read keeps same-origin demo, labels fetched srcdoc held-origin cookies/DOM honestly, and falls back read-only');
const peepSrc = html.slice(html.indexOf('var FRAME_WALK_MAX_DEPTH'), html.indexOf('/* ---------- String Lab app ---------- */'));
ok(/FRAME_WALK_MAX_DEPTH = 64/.test(peepSrc) && /DOM_TEXT_MAX = 16384/.test(peepSrc) &&
   /function parentFrameOf/.test(peepSrc) && /normalizeFrameUrl\(dfi\.url\) !== want/.test(peepSrc) &&
   /dfi\.local !== 0/.test(peepSrc) && /frameOfDoc\(d\) === f/.test(peepSrc) &&
   /parentFrameOf\(df\) !== myFrame/.test(peepSrc) && /remote\/out-of-process frame/.test(peepSrc) &&
   !/indexOf\(want\)/.test(peepSrc) && !/w64\(|write64Any|setUniversalAccess|\+\s*0x38n/.test(peepSrc),
  'peephole helpers harden exact URL/local/roundtrip/parent/depth/text caps and stay read-only');
ok(demoHtml.length > 0 && /<title>Browser demo — same-origin cookies<\/title>/.test(demoHtml) &&
   /hb_demo=alpha/.test(demoHtml) && /iframe\.contentDocument\.cookie/.test(demoHtml) &&
   /HttpOnly/.test(demoHtml) && !/<script/i.test(demoHtml) && !/https?:\/\//.test(demoHtml),
  'browser-demo.html exists as script-free static same-origin cookie demo');
ok(/function renderDevice\(\)/.test(html) && /id="devList"/.test(html) &&
   /id="devReboot"/.test(html) && /id="setState"/.test(html) &&
   /parent\.__halfHost/.test(html) &&
   !/function renderSettings\(/.test(html) && !/id="setRefresh"/.test(html) &&
   !/id="devRefresh"/.test(html) && !/id="setClose"/.test(html) &&
   !/Close sl0pra1n/.test(html) && !/post-chain launching pad/.test(html) &&
   !/id="setHome"/.test(html) && /icon-settings about-icon/.test(html) &&
   /Version 4\.0 · Post-chain launcher/.test(html),
  'Settings app keeps Device Info, Chain State, Host API; spiel/What is shown/Close/Session removed');

ok(/id="wClockDeviceInfo"/.test(html) && /id="wClockOs">27\.0 \(24A437\)</.test(html) &&
   /id="wClockChip">A19 Pro · iPhone18,4</.test(html) && /id="wXmasIcons"/.test(html) &&
   /function isChristmasDay\(/.test(html) && /getMonth\(\) === 11 && d\.getDate\(\) === 25/.test(html) &&
   /class="clock-body"/.test(html) &&
   /\.widget-clock \{ flex-direction: column; align-items: stretch;/.test(html) &&
   /\.clock-device-info \{ text-align: center;/.test(html) &&
   /\.clock-body \{ flex: 1 1 auto; min-height: 0; display: flex; align-items: center; justify-content: space-between; gap: 7px; \}/.test(html),
  'clock widget has top-centered OS/device header above clock body');
ok(/function refreshClockDeviceInfo\(/.test(html) && /hostCall\("getDeviceInfo", null\)/.test(html) &&
   /refreshClockDeviceInfo\(\);/.test(html) && /out\.osDisplay = "27\.0 \(24A437\)"/.test(html) &&
   /out\.chip = "A19 Pro"/.test(html) && /devKv\("OS \/ build", deviceOsDisplay\(d\)/.test(html) &&
   /devKv\("Device \/ chip", deviceRowDetail\(d\)/.test(html),
  'clock header refreshes from getDeviceInfo/fallback and Settings shows OS/build + Device/chip');
ok(/var HB_CHIP_BY_MODEL = \{[\s\S]*?"iPhone18,4": "A19 Pro"[\s\S]*?"iPhone19,3": "A20 Pro"[\s\S]*?\};/.test(injSrc) &&
   /function hbParseBuildInfo\(\)[\s\S]*?typeof BUILD !== "undefined"/.test(injSrc) &&
   /window\.__ncBuild/.test(injSrc) && /window\.__ncTableKey/.test(injSrc) &&
   /HB_CHIP_BY_TABLE/.test(injSrc) &&
   /function hbGetDeviceInfo\(\)[\s\S]*?Version\\\/\(/.test(injSrc) &&
   /osDisplay = osVersion \+ " \(" \+ osBuild \+ "\)"/.test(injSrc) &&
   /out\.deviceDisplay = deviceDisplay/.test(injSrc),
  'injector getDeviceInfo extracts BUILD/table-key/UA OS + device/chip fields defensively');

const STAGE = fs.readFileSync(path.join(ROOT, 'dfg-stage.html'), 'utf8');
const FB = fs.readFileSync(path.join(ROOT, 'tools', 'filebrowser.html'), 'utf8');
ok(html.includes('function kaslrUiModeSupported(id)') &&
   html.includes('Number(m[2]) >= 2))) return false;') &&
   html.includes("'<option value=\"lzbitmap\" disabled>LZBITMAP") &&
   html.includes('if (!kaslrUiModeSupported(kaslrMode))'),
  'KASLR UI disables LZBITMAP on iOS 27.2+ and keeps LZFSE default');
ok(/universalAccess toggle\/restore OK/.test(html) &&
   /fetch does not complete/.test(html),
  'Browser diagnostics distinguish universalAccess toggle/restore from fetch/network failure');
ok(/function browserIsBrave\(\)/.test(html) &&
   /function braveCoreIpcNoteHtml\(\)/.test(html) &&
   /id="cipcBraveNote"/.test(html) &&
   /Does not work in Brave/.test(html) &&
   /filters cross-origin same-document URL changes/.test(html) &&
   /Set Title and clipboard still work/.test(html) &&
   /footBase = fparts\.join\(" · "\)/.test(html),
  'Halfboard adds dynamic Brave URL-bar warning and preserves footer separator after KASLR mode');
ok(/function autoCoreIpcUrlEnabled\(\)/.test(html) &&
   /if \(autoCoreIpcUrlEnabled\(\)\) setTimeout\(autoCoreIpcUrl/.test(html) &&
   /autourl=1/.test(html) && /AUTO_COREIPC_DELAY_MS = 5000/.test(html) &&
   /autoUrlEnabled: autoCoreIpcUrlEnabled/.test(html),
  'CoreIPC auto URL timer is opt-in (disabled by default) after 27.2.1 Crash');
ok(/function resolveLiveTmp\(\)/.test(STAGE) &&
   /s\.kaslr\.containerPath\(\)/.test(STAGE) && /__ncTmpRoot = tmpRoot/.test(STAGE) &&
   /body\{padding-top:var\(--nc-fb-top\)!important;\}/.test(STAGE) &&
   /refitFbFrame\(\)/.test(STAGE) && /orientationchange/.test(STAGE) &&
   /window\.__ncBuild=parent\.__ncBuild/.test(STAGE),
  'DFG stage derives live container tmp, matches old body padding, and refits on resize');
ok(/fbHtmlCache/.test(STAGE) && /function fetchBrowserHtml\(\)/.test(STAGE) &&
   /cache: 'no-cache'/.test(STAGE) && /function prefetchBrowserHtml\(\)/.test(STAGE) &&
   /setTimeout\(prefetchBrowserHtml, 800\)/.test(STAGE) &&
   /__ncPrefetchBrowser = prefetchBrowserHtml/.test(STAGE),
  'DFG stage caches/prefetches filebrowser HTML for fast reopen');
ok(/function legacyGrantUnsupported\(\)/.test(FB) && /legacyGrantNote\(\)/.test(FB) &&
   /function coreipcBlobAvailable\(\) \{\s*if \(legacyGrantUnsupported\(\)\) return false;/.test(FB) &&
   /async function autoGrantSandboxPath[\s\S]*?legacyGrantUnsupported\(\)/.test(FB) &&
   /fixed in iOS 27\.2\+/.test(FB) &&
   /if \(!legacyUnsup\) \{\s*add\(\{ label: 'Grant Read Extension/.test(FB) &&
   /els\.blobReadBtn\.hidden = legacyUnsup/.test(FB),
  'Filebrowser disables/hides iOS<=27.0-only blob/grant paths and skips grant polling on 27.2+');

console.log('test_halfboard_asb: ' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
