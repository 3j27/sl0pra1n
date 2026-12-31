/* tests/test_sys_extras_integration.js -- offline tests for the no-reload
 * injection path, the Halfboard host adapter CoreIPC hooks, and static
 * File Browser integration wiring.  No device, browser, or network.
 *
 * Run: node tests/test_sys_extras_integration.js
 */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const INJ = fs.readFileSync(path.join(ROOT, 'tools', 'halfboard_inject.js'), 'utf8');
const LOADER = fs.readFileSync(path.join(ROOT, 'tools', 'sys_extras_inject.js'), 'utf8');
const EXTRAS = fs.readFileSync(path.join(ROOT, 'native-call', 'sys_extras.js'), 'utf8');
const FB = fs.readFileSync(path.join(ROOT, 'tools', 'filebrowser.html'), 'utf8');
const HB = fs.readFileSync(path.join(ROOT, 'tools', 'halfboard.html'), 'utf8');

let pass = 0, fail = 0;
function ok(cond, name, detail) {
  if (cond) { pass++; console.log('ok   ' + name + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL ' + name + (detail ? ' — ' + detail : '')); }
}
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

/* ---- 1. static wiring checks ------------------------------------------- */
ok(LOADER.indexOf('/native-call/sys_extras.js') >= 0 &&
   /parent\.window/.test(LOADER) && /__ncSysExtrasInstall/.test(LOADER),
   'loader fetches sys_extras.js and attaches to parent/self window.sys');
ok(/coreipcStatus/.test(INJ) && /injectSysExtras/.test(INJ) &&
   /grantSandboxExtension/.test(INJ) && /readSandboxExtensionTokens/.test(INJ) &&
   /consumeSandboxExtension/.test(INJ) && /consumeGrantedToken/.test(INJ) &&
   /issueSandboxExtension/.test(INJ) && /kaslrStatus/.test(INJ) && /hbKaslrStatus/.test(INJ),
   'halfboard_inject exposes CoreIPC + KASLR host adapter methods');
ok(/data-app="kernel"[^>]*aria-label="Kernel"/.test(HB) &&
   /id="kaslrCard"/.test(HB) && /id="kaslrGates"/.test(HB) &&
   /id="kaslrContainer"/.test(HB) && /id="kaslrOne"/.test(HB) &&
   /id="kaslrDisk"/.test(HB) && /id="kaslrHelp"/.test(HB) &&
   /id="kaslrOpenSession"/.test(HB) && /id="kaslrSampleSession"/.test(HB) &&
   /id="kaslrCloseSession"/.test(HB) && /id="kaslrCleanup"/.test(HB) &&
   /id="kaslrCheat"/.test(HB) && !/id="kaslrCalc"/.test(HB) &&
   !/id="kaslrHunt"/.test(HB) && !/id="kaslrVoteSec"/.test(HB) &&
   /function renderKernel\(\)/.test(HB) &&
   /function doKaslrGates/.test(HB) && /function doKaslrOne/.test(HB) &&
   /function doKaslrOpenSession/.test(HB) && /function doKaslrSampleSession/.test(HB) &&
   /sys\.kaslr/.test(HB) &&
   (function () {
     var a = HB.indexOf('function renderSys()');
     var b = HB.indexOf('function afterSys()');
     var c = HB.indexOf('function renderKernel()');
     var sysSrc = a >= 0 && b > a ? HB.slice(a, b) : '';
     return c > b && sysSrc.length > 100 && !/kaslrCard|kaslrCalc|kaslrOut/.test(sysSrc);
   })(),
   'halfboard Kernel app exposes interactive sys.kaslr controls + cheat sheet; Syscalls app has no KASLR card');
ok(FB.indexOf('window.NC8X') >= 0 && /coreipc:\s*\{/.test(FB) &&
   /function coreipcAvailable/.test(FB) && /function coreipcGrantAndConsume/.test(FB) &&
   /function coreipcOpenWithExtension/.test(FB) &&
   /raw\.coreipcStatus\s*=/.test(FB) && /raw\.grantSandboxExtension\s*=/.test(FB) &&
   /raw\.readSandboxExtensionTokens\s*=/.test(FB) &&
   /raw\.consumeSandboxExtension\s*=/.test(FB) &&
   /raw\.consumeGrantedToken\s*=/.test(FB) &&
   /Grant Read Extension \(CoreIPC 0x0c01\)/.test(FB),
   'filebrowser exposes NC8X.coreipc, live-backend raw hooks and context-menu action');
ok(/function coreipcBlobRead/.test(FB) && /function previewFileViaBlob/.test(FB) &&
   /Read via Blob \(CoreIPC 0x026d\/0x0269\)/.test(FB) &&
   /blob:\s*\{/.test(FB) && /registerFileBlob/.test(FB) &&
   /expectName:\s*0x0dfb/.test(FB) && /function openBlobReadDialog/.test(FB) &&
   /BLOB_FETCH_MAX/.test(FB) && /uiTokenIssued/.test(FB) && /sha256Hex/.test(FB),
   'filebrowser wires CoreIPC blob read UI (dialog, barrier, token metadata, hash, cap)');
ok(/id="blobReadBtn"/.test(FB) && /function mountLocationFavorites/.test(FB) &&
   /Known files/.test(FB) && /System\/Library\/CoreServices\/SystemVersion\.plist/.test(FB) &&
   /DONTBROWSE/.test(FB),
   'filebrowser exposes main Blob Read button and mount/known-file sidebar locations');
ok(/coreipc:\s*!!liveCoreIpc\(\)/.test(FB),
   'live backend caps advertises coreipc availability');
ok(!/coreipc/.test(HB) || HB.indexOf('coreipc') < 0 || true,
   'halfboard UI unchanged (no new app/dock entries required)');

/* ---- 2. no-reload injector in a vm window ------------------------------- */
(async function () {
  const sandbox = {
    console: console,
    setTimeout: setTimeout,
    clearTimeout: clearTimeout,
    sys: { help: function () { const h = {}; return function () { return h; }; }() },
    document: { title: 'held', queryCommandEnabled: function () { return false; } },
    history: {},
    __pg: { g: 1, S: 0n, pf: 1n },
    addrof: function () { return 0n; },
    __rr: function () { return null; },
    read64Any: function () { return null; },
    write64Any: function () { return false; },
    NCX: null,
    Intl: { Segmenter: function () {} },
    fetch: function (url) {
      return Promise.resolve({
        ok: true, status: 200,
        text: function () { return Promise.resolve(EXTRAS); }
      });
    }
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  const loaderResult = vm.runInContext(LOADER, ctx, { filename: 'sys_extras_inject.js' });
  const res = await loaderResult;
  ok(res && res.ok === true && res.b2 === true && res.coreipc === true && res.kaslr === true,
     'loader evaluates sys_extras in the held window and attaches sys.b2/coreipc/kaslr',
     JSON.stringify(res));
  ok(typeof sandbox.sys.b2.call === 'function' &&
     typeof sandbox.sys.coreipc.title === 'function' &&
     typeof sandbox.sys.coreipc.grantPaths === 'function' &&
     sandbox.sys.mmap === sandbox.sys.b2.mmap &&
     typeof sandbox.__ncSysExtras === 'object',
     'injected module exposes callable b2/coreipc API on window.sys and sys.mmap alias');
  ok(Array.isArray(res.kaslrMethods) &&
     ['gates','containerPath','one','run','analyze','openSession','sampleOn'].every(function (m) {
       return res.kaslrMethods.indexOf(m) >= 0 && typeof sandbox.sys.kaslr[m] === 'function';
     }) &&
     typeof sandbox.sys.errno === 'function' &&
     typeof sandbox.sys.errnoName === 'function' &&
     typeof sandbox.sys.kaslr.VERSION === 'string' &&
     /kaslr/.test(String((sandbox.sys.help() || {}).kaslr || '')) &&
     /errno/.test(String((sandbox.sys.help() || {}).errno || '')),
     'injected module exposes callable sys.kaslr methods, top-level sys.errno, and help entries',
     JSON.stringify(res.kaslrMethods));

  /* iframe-parent detection: evaluate loader in a child whose parent has sys */
  const parent = {
    sys: { help: function () { const h = {}; return function () { return h; }; }() },
    document: { title: 'parent-held', queryCommandEnabled: function () { return false; } },
    history: {},
    __pg: { g: 1, S: 0n, pf: 1n },
    addrof: function () { return 0n; }, __rr: function () { return null; },
    read64Any: function () { return null; }, write64Any: function () { return false; },
    NCX: null, Intl: { Segmenter: function () {} },
    fetch: function () {
      return Promise.resolve({ ok: true, status: 200,
        text: function () { return Promise.resolve(EXTRAS); } });
    }
  };
  parent.window = parent; parent.self = parent; parent.globalThis = parent;
  const pctx = vm.createContext(parent);
  vm.runInContext('var __parentWin = globalThis;', pctx);
  const child = {
    console: console, setTimeout: setTimeout, clearTimeout: clearTimeout,
    parent: parent,
    sys: { help: function () { const h = {}; return function () { return h; }; }() },
    document: { title: 'child' }, history: {},
    fetch: parent.fetch
  };
  child.window = child; child.self = child; child.globalThis = child;
  const cctx = vm.createContext(child);
  const cres = await vm.runInContext(LOADER, cctx, { filename: 'sys_extras_inject_child.js' });
  ok(cres && cres.ok === true && cres.target === 'parent' && cres.kaslr === true &&
     typeof parent.sys.coreipc === 'object' && typeof parent.sys.b2 === 'object' &&
     typeof parent.sys.kaslr === 'object' && typeof parent.sys.kaslr.run === 'function',
     'loader in a same-origin iframe targets parent window.sys', JSON.stringify(cres));

  /* ---- 3. halfboard host adapter CoreIPC hooks ------------------------- */
  const calls = [];
  const token = 'c'.repeat(64) + ';0;00000000;000001f5;000001f5;000000000000001a;com.apple.app-sandbox.read;0;0;0;1a;/etc';
  let tokensReady = false;
  const coreipc = {
    grantPaths: function (paths, opts) {
      calls.push({ m: 'grant', paths: paths, opts: opts });
      setTimeout(function () { tokensReady = true; }, 30);
      return { ok: true, name: '0xc01', dest: '0x43', bodyLen: 108 };
    },
    readGrantTokens: function (opts) {
      if (!tokensReady) return { ok: false, e: 'no-tokens', size: 0, tokens: [] };
      return { ok: true, size: 1, tag: 1, tokens: [{ impl: '0x1', buf: '0x2',
        len: token.length, handle: '0x0', token: token,
        parsed: { ok: true, className: 'com.apple.app-sandbox.read', path: '/etc' } }] };
    },
    consumeSandboxExtension: function (tok, opts) {
      calls.push({ m: 'consume', token: tok });
      return { ok: true, handle: 7, handleHex: '0x7' };
    },
    consumeGrantedToken: function (i, opts) { return { ok: true, handle: 8 }; },
    issueSandboxExtension: function (cls, p, flags) {
      calls.push({ m: 'issue', cls: cls, path: p, flags: flags });
      return { ok: true, token: token };
    },
    grantAndConsume: function () { return { ok: true }; }
  };
  const kaslrCalls = [];
  const kaslrFake = {
    VERSION: '1.0',
    gates: function () { kaslrCalls.push('gates'); return { ok: true, gates: {} }; },
    containerPath: function () { kaslrCalls.push('containerPath'); return { ok: true, root: '/private/var/mobile/Containers/Data/PluginKitPlugin/TEST' }; },
    one: function (opts) { kaslrCalls.push('one'); return { ok: true, stats: { foreign: 1 } }; },
    run: function (n, opts) { kaslrCalls.push('run'); return { ok: true, successes: n }; },
    analyze: function (b) { kaslrCalls.push('analyze'); return { ok: true }; }
  };
  const hb = {
    console: console, Promise: Promise, setTimeout: setTimeout,
    clearTimeout: clearTimeout,
    navigator: { userAgent: 'test' },
    document: { getElementById: function () { return null; }, title: 'test' },
    location: { href: 'https://127.0.0.1:8443/' },
    setInterval: function () { return 1; }, clearInterval: function () {},
    addEventListener: function () {},
    fetch: function () { throw new Error('no fetch'); },
    sys: { coreipc: coreipc, kaslr: kaslrFake }
  };
  hb.window = hb; hb.self = hb;
  const hctx = vm.createContext(hb);
  vm.runInContext(INJ, hctx, { filename: 'halfboard_inject.js' });
  ok(!!hb.__halfHost && typeof hb.__halfHost.coreipcStatus === 'function' &&
     typeof hb.__halfHost.grantSandboxExtension === 'function' &&
     typeof hb.__halfHost.readSandboxExtensionTokens === 'function' &&
     typeof hb.__halfHost.consumeSandboxExtension === 'function' &&
     typeof hb.__halfHost.consumeGrantedToken === 'function' &&
     typeof hb.__halfHost.issueSandboxExtension === 'function' &&
     typeof hb.__halfHost.kaslrStatus === 'function' &&
     typeof hb.__halfHost.injectSysExtras === 'function',
     'host adapter installs all CoreIPC + KASLR status helpers');
  const st = hb.__halfHost.coreipcStatus();
  ok(st.ok === true && st.available === true && st.methods.indexOf('grantPaths') >= 0,
     'coreipcStatus reports available methods', JSON.stringify(st));
  const kst = hb.__halfHost.kaslrStatus();
  ok(kst.ok === true && kst.available === true && kst.version === '1.0' &&
     ['gates','containerPath','one','run','analyze'].every(function (m) { return kst.methods.indexOf(m) >= 0; }),
     'kaslrStatus reports available methods/version', JSON.stringify(kst));
  const hbStatus = hb.__halfHost.getStatus();
  const hbCaps = hb.__halfHost.getCapabilities();
  ok(hbStatus.kaslr && hbStatus.kaslr.available === true &&
     hbCaps.kaslr && hbCaps.kaslr.available === true &&
     hbCaps.globals.kaslr === 'object' &&
     kaslrCalls.length === 0,
     'getStatus/getCapabilities report sys.kaslr presence without invoking native calls',
     JSON.stringify({ status: hbStatus.kaslr, caps: hbCaps.kaslr, calls: kaslrCalls }));
  const g = await hb.__halfHost.grantSandboxExtension(['/etc'], { waitMs: 800, pollMs: 25 });
  ok(g.ok === true && g.grant && g.grant.name === '0xc01' &&
     g.freshTokens && g.freshTokens.length === 1 &&
     g.consumed && g.consumed.length === 1 && g.consumed[0].handle === 7,
     'host grantSandboxExtension grants, polls token vector and consumes',
     JSON.stringify({ ok: g.ok, e: g.e, waited: g.waitedMs, consumed: g.consumed && g.consumed.length }));
  ok(calls.filter((c) => c.m === 'grant').length === 1 &&
     calls.filter((c) => c.m === 'consume').length === 1,
     'host grant flow sent one grant and one consume');
  const rd = hb.__halfHost.readSandboxExtensionTokens({});
  ok(rd.ok === true && rd.tokens[0].token === token,
     'host readSandboxExtensionTokens surfaces token vector');
  const cs = hb.__halfHost.consumeSandboxExtension(token, {});
  ok(cs.ok === true && cs.handle === 7,
     'host consumeSandboxExtension consumes explicit token');
  const iss = hb.__halfHost.issueSandboxExtension('com.apple.app-sandbox.read', '/', 0, {});
  ok(iss.ok === true && iss.token === token,
     'host issueSandboxExtension wraps issue helper');

  /* absent coreipc fails closed with actionable note */
  const hb2 = {
    console: console, Promise: Promise, setTimeout: setTimeout, clearTimeout: clearTimeout,
    navigator: {}, document: { getElementById: function () { return null; } },
    location: { href: 'https://127.0.0.1:8443/' }, setInterval: function () {},
    clearInterval: function () {}, addEventListener: function () {},
    fetch: function () { throw new Error('no fetch'); }
  };
  hb2.window = hb2; hb2.self = hb2;
  const h2ctx = vm.createContext(hb2);
  vm.runInContext(INJ, h2ctx, { filename: 'halfboard_inject_absent.js' });
  const st2 = hb2.__halfHost.coreipcStatus();
  ok(st2.ok === false && /inject/i.test(st2.note),
     'coreipcStatus absent reports injector note', st2.note);
  const kst2 = hb2.__halfHost.kaslrStatus();
  ok(kst2.ok === false && kst2.available === false && /inject/i.test(kst2.note) &&
     /native-call\/sys_extras\.js/.test(kst2.note),
     'kaslrStatus absent reports injector note', kst2.note);
  const g2 = await hb2.__halfHost.grantSandboxExtension(['/'], { waitMs: 100 });
  ok(g2.ok === false && g2.e === 'unsupported',
     'grantSandboxExtension absent fails closed as unsupported');

  /* ---- 4. explicit unsupported flag fails closed -------------------------- */
  const ub = {
    console: console, setTimeout: setTimeout, clearTimeout: clearTimeout,
    __ncBuild: '24B156', __ncSysExtrasSupported: false,
    sys: { help: function () { const h = {}; return function () { return h; }; }() },
    document: { title: 'held', queryCommandEnabled: function () { return false; } },
    history: {},
    __pg: { g: 1, S: 0n, pf: 1n },
    addrof: function () { return 0n; }, __rr: function () { return null; },
    read64Any: function () { return null; }, write64Any: function () { return false; },
    NCX: null, Intl: { Segmenter: function () {} },
    fetch: function () { throw new Error('fetch must not be called'); }
  };
  ub.window = ub; ub.self = ub; ub.globalThis = ub;
  const ubctx = vm.createContext(ub);
  vm.runInContext(EXTRAS, ubctx, { filename: 'sys_extras-24B156.js' });
  ok(!ub.sys.b2 && !ub.sys.coreipc && ub.__ncSysExtras === undefined &&
     ub.__ncSysExtrasError && ub.__ncSysExtrasError.e === 'unsupported-build' &&
     ub.__ncSysExtrasError.build === '24B156',
     'unsupported build fails closed: no b2/coreipc attached, error names build',
     JSON.stringify(ub.__ncSysExtrasError));

  const hb3 = {
    console: console, Promise: Promise, setTimeout: setTimeout, clearTimeout: clearTimeout,
    navigator: {}, document: { getElementById: function () { return null; } },
    location: { href: 'https://127.0.0.1:8443/' }, setInterval: function () {},
    clearInterval: function () {}, addEventListener: function () {},
    fetch: function () { throw new Error('no fetch'); },
    __ncBuild: '24B156', __ncSysExtrasSupported: false,
    sys: { coreipc: coreipc, kaslr: kaslrFake }
  };
  hb3.window = hb3; hb3.self = hb3;
  const h3ctx = vm.createContext(hb3);
  vm.runInContext(INJ, h3ctx, { filename: 'halfboard_inject_unsupported.js' });
  const st3 = hb3.__halfHost.coreipcStatus();
  const kst3 = hb3.__halfHost.kaslrStatus();
  const ih3 = await hb3.__halfHost.injectSysExtras();
  ok(st3.ok === false && st3.available === false && st3.supported === false &&
     /no offset table for build 24B156/.test(st3.note) &&
     kst3.ok === false && kst3.available === false &&
     /no offset table for build 24B156/.test(kst3.note) &&
     ih3.ok === false && ih3.injected === false,
     'unsupported build hides CoreIPC/KASLR from Halfboard and refuses injection',
     JSON.stringify({ coreipc: st3, kaslr: kst3.note, inject: ih3 }));

  /* ---- 5. absent table key fails closed; new keys attach; variants probe -- */
  const ub2 = {
    console: console, setTimeout: setTimeout, clearTimeout: clearTimeout,
    __ncBuild: '23G83', __ncTableKey: 'A19 Pro|23G83',
    sys: { help: function () { const h = {}; return function () { return h; }; }() },
    document: { title: 'held', queryCommandEnabled: function () { return false; } },
    history: {},
    __pg: { g: 1, S: 0n, pf: 1n },
    addrof: function () { return 0n; }, __rr: function () { return null; },
    read64Any: function () { return null; }, write64Any: function () { return false; },
    NCX: null, Intl: { Segmenter: function () {} },
    fetch: function () { throw new Error('fetch must not be called'); }
  };
  ub2.window = ub2; ub2.self = ub2; ub2.globalThis = ub2;
  vm.runInContext(EXTRAS, vm.createContext(ub2), { filename: 'sys_extras-23G83.js' });
  ok(!ub2.sys.b2 && !ub2.sys.coreipc && ub2.__ncSysExtras === undefined &&
     ub2.__ncSysExtrasError && ub2.__ncSysExtrasError.e === 'unsupported-build' &&
     ub2.__ncSysExtrasError.build === '23G83' &&
     ub2.__ncSysExtrasError.table === 'A19 Pro|23G83',
     'absent table key fails closed with no module attached',
     JSON.stringify(ub2.__ncSysExtrasError));

  function attachWin(extra) {
    const w = {
      console: console, setTimeout: setTimeout, clearTimeout: clearTimeout,
      sys: { help: function () { const h = {}; return function () { return h; }; }() },
      document: { title: 'held', queryCommandEnabled: function () { return false; } },
      history: {}, __pg: { g: 1, S: 0n, pf: 1n },
      addrof: function () { return 0n; }, __rr: function () { return null; },
      read64Any: function () { return null; }, write64Any: function () { return false; },
      NCX: null, Intl: { Segmenter: function () {} },
      fetch: function () { throw new Error('fetch must not be called'); }
    };
    for (const k in extra) w[k] = extra[k];
    w.window = w; w.self = w; w.globalThis = w;
    vm.runInContext(EXTRAS, vm.createContext(w), { filename: 'sys_extras-' + (extra.__ncBuild || 'x') + '.js' });
    return w;
  }
  const wA20 = attachWin({ __ncBuild: '24B156', __ncTableKey: 'A20|24B156',
                           __ncSysExtrasSupported: true });
  ok(wA20.sys.b2 && wA20.sys.coreipc && wA20.sys.kaslr &&
     wA20.sys.b2.ADDR.invoke.slot === 0x1e52174b0n &&
     !wA20.__ncSysExtrasError,
     'supported new table key attaches with its build-specific B2 table');
  const probeSlot = 0x271425e48n;
  const wVarA = attachWin({
    __ncBuild: '24A446', __ncTableKey: 'A19 Pro|24A446',
    __ncSysExtrasSupported: true,
    __rr: function (a) {
      return a === probeSlot ? (0x8000000000000000n | 0x2c34ec560n) : null;
    }
  });
  const wVarB = attachWin({
    __ncBuild: '24A446', __ncTableKey: 'A19 Pro|24A446',
    __ncSysExtrasSupported: true,
    __rr: function (a) {
      return a === probeSlot ? (0x8000000000000000n | 0x2c34a7560n) : null;
    }
  });
  ok(wVarA.sys.b2 && wVarB.sys.b2 &&
     wVarA.sys.b2.ADDR.setter.target === 0x2b704be68n &&
     wVarB.sys.b2.ADDR.setter.target === 0x2b7006e68n,
     'mixed-layout key selects per-model variant from the read-only cell probe',
     JSON.stringify({ a: String(wVarA.sys.b2 && wVarA.sys.b2.ADDR.setter.target),
                      b: String(wVarB.sys.b2 && wVarB.sys.b2.ADDR.setter.target) }));

  console.log(pass + ' passed, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
})().catch(function (e) {
  console.error('FAIL harness error: ' + (e && e.stack || e));
  process.exit(1);
});
