/* test_ws_eval.js -- offline tests for tools/ws-eval.js.
 *
 * Covers the page-realm result serializer (BigInt, undefined, functions,
 * Symbols, Errors with stack, circular refs, depth/length/key caps, typed
 * arrays, DOM-ish nodes, window summary, throwing getters/proxies) and the
 * indirect-eval evaluator (expressions, statements, leading return, Promise
 * results, errors, timeout, and natural access to page globals).  No browser,
 * device, or network is used.
 *
 * Run: node tests/test_ws_eval.js
 */
'use strict';
const path = require('path');
const LIVE = require(path.join(__dirname, '..', 'tools', 'ws-eval.js'));

let pass = 0;
let fail = 0;
function ok(cond, name, extra) {
  if (cond) {
    pass++;
    console.log('ok   ' + name);
  } else {
    fail++;
    console.log('FAIL ' + name + (extra !== undefined ? ' :: ' + extra : ''));
  }
}
function J(v) {
  try { return JSON.stringify(v); } catch (e) { return '<json-fail:' + e + '>'; }
}

/* ---- serializer edge cases -------------------------------------------- */
(function () {
  let r = LIVE.serializeValue(0x1234n);
  ok(r.type === 'bigint' && r.value === '0x1234' && r.text === '0x1234',
     'serialize: BigInt -> 0x hex string', J(r));
  r = LIVE.serializeValue(-26n);
  ok(r.type === 'bigint' && r.value === '-0x1a', 'serialize: negative BigInt',
     J(r));

  r = LIVE.serializeValue(undefined);
  ok(r.type === 'undefined' && r.value === null && r.text === 'undefined',
     'serialize: undefined type/text', J(r));

  r = LIVE.serializeValue(null);
  ok(r.type === 'null' && r.value === null && r.text === 'null',
     'serialize: null', J(r));

  r = LIVE.serializeValue(NaN);
  ok(r.type === 'number' && r.value === 'NaN' && r.text === 'NaN',
     'serialize: non-finite number is safe', J(r));

  function namedFn() {}
  r = LIVE.serializeValue(namedFn);
  ok(r.type === 'function' && /Function/.test(r.value) &&
     /namedFn/.test(r.value), 'serialize: function summarized', J(r));

  const sym = Symbol('liveSym');
  r = LIVE.serializeValue(sym);
  ok(r.type === 'symbol' && r.value === 'Symbol(liveSym)',
     'serialize: Symbol', J(r));

  const err = new Error('boom');
  r = LIVE.serializeValue(err);
  ok(r.type === 'error' && r.value && r.value.name === 'Error' &&
     r.value.message === 'boom' && typeof r.value.stack === 'string' &&
     r.value.stack.indexOf('boom') >= 0 &&
     r.text.indexOf('Error: boom') === 0 && r.text.indexOf('at ') >= 0,
     'serialize: Error with name/message/stack', J(r));

  const circ = { a: 1 };
  circ.self = circ;
  r = LIVE.serializeValue(circ);
  ok(r.type === 'object' && r.value.a === 1 &&
     r.value.self === '[Circular]' && J(r).indexOf('"self":"[Circular]"') >= 0,
     'serialize: circular object marked, JSON safe', J(r));
  const carr = [];
  carr.push(carr);
  r = LIVE.serializeValue(carr);
  ok(r.type === 'array' && r.value[0] === '[Circular]',
     'serialize: circular array marked', J(r));

  let deep = { leaf: 'ok' };
  for (let i = 0; i < 12; i++) deep = { v: deep };
  r = LIVE.serializeValue(deep);
  ok(r.truncated === true && J(r).indexOf('[MaxDepth]') >= 0,
     'serialize: depth cap + truncated flag', J(r));

  const arr = new Array(1000).fill(7);
  r = LIVE.serializeValue(arr);
  ok(r.type === 'array' && r.value.length <=
     LIVE._internals.constants.MAX_ITEMS && r.truncated === true,
     'serialize: array length cap + truncated', r.value.length);

  const bigObj = {};
  for (let i = 0; i < 300; i++) bigObj['k' + i] = i;
  r = LIVE.serializeValue(bigObj);
  ok(Object.keys(r.value).length <= LIVE._internals.constants.MAX_KEYS &&
     r.truncated === true, 'serialize: object key cap + truncated',
     Object.keys(r.value).length);

  r = LIVE.serializeValue(new Uint8Array([1, 2, 3, 255]));
  ok(r.type === 'typedarray' && r.value.kind === 'Uint8Array' &&
     r.value.length === 4 && J(r.value.values) === '[1,2,3,255]',
     'serialize: typed array values', J(r));
  r = LIVE.serializeValue(new BigInt64Array([1n, -2n]));
  ok(r.type === 'typedarray' && r.value.kind === 'BigInt64Array' &&
     R(r) === '["0x1","-0x2"]', 'serialize: bigint typed array elements', J(r));
  function R(x) { return JSON.stringify(x.value.values); }

  r = LIVE.serializeValue({ nodeType: 1, nodeName: 'DIV', id: 'out',
                            className: 'a b' });
  ok(r.type === 'node' && r.value === '<div#out.a.b>',
     'serialize: DOM-ish element summary', J(r));
  r = LIVE.serializeValue({ nodeType: 9, nodeName: '#document' });
  ok(r.type === 'node' && r.value === '#document',
     'serialize: document node summary', J(r));

  const win = {
    document: { title: 'DFG' },
    location: { href: 'https://host:8443/dfg-stage.html?live=1' },
    setTimeout: function () {}
  };
  win.window = win;
  win.self = win;
  r = LIVE.serializeValue(win);
  ok(r.type === 'window' && r.value.indexOf('[Window') === 0 &&
     r.value.indexOf('https://host:8443') >= 0 &&
     r.value.indexOf('title=DFG') >= 0,
     'serialize: window summarized without traversal', J(r));

  const getterThrow = {};
  Object.defineProperty(getterThrow, 'bad', {
    enumerable: true,
    get: function () { throw new Error('getter'); }
  });
  let threw = false;
  try { r = LIVE.serializeValue(getterThrow); } catch (e) { threw = true; }
  ok(!threw && r.type === 'object' &&
     r.value.bad === '[Throws: Error]',
     'serialize: throwing getter recovered', J(r));

  const revoked = Proxy.revocable({}, {});
  revoked.revoke();
  threw = false;
  try { r = LIVE.serializeValue(revoked.proxy); } catch (e) { threw = true; }
  ok(!threw && r && typeof r.type === 'string' && r.truncated === true,
     'serialize: revoked proxy never throws', J(r));

  r = LIVE.serializeValue({ x: 1, y: undefined, z: 2n });
  ok(r.value.y === 'undefined' && r.value.z === '0x2',
     'serialize: nested undefined/BigInt plain markers', J(r));
})();

/* ---- evaluator --------------------------------------------------------- */
function evalAsync(expr, timeoutMs) {
  return new Promise(function (resolve) {
    LIVE.evaluate(expr, timeoutMs || 2000, resolve);
  });
}

(async function () {
  globalThis.__ws_eval_test_obj = { hello: 'world' };
  globalThis.sys = { geteuid: function () { return 501; } };

  let r = await evalAsync('1 + 1');
  ok(r.ok === true && r.type === 'number' && r.value === 2 &&
     r.text === '2' && r.truncated === false,
     'eval: expression value', J(r));

  r = await evalAsync('var __livetmp = 3; __livetmp * 4');
  ok(r.ok === true && r.value === 12,
     'eval: statement list completion value', J(r));

  r = await evalAsync('return 7');
  ok(r.ok === true && r.value === 7, 'eval: leading return wrapped', J(r));

  r = await evalAsync('sys.geteuid()');
  ok(r.ok === true && r.value === 501, 'eval: page globals visible', J(r));

  r = await evalAsync('__ws_eval_test_obj');
  ok(r.ok === true && r.type === 'object' &&
     r.value.hello === 'world', 'eval: indirect eval in global realm', J(r));

  r = await evalAsync('Promise.resolve("async-ok")');
  ok(r.ok === true && r.value === 'async-ok',
     'eval: Promise result awaited', J(r));

  r = await evalAsync('(async function(){ return 41 + 1; })()');
  ok(r.ok === true && r.value === 42, 'eval: async IIFE awaited', J(r));

  r = await evalAsync('(function(){ throw new Error("kaboom"); })()');
  ok(r.ok === false && r.type === 'error' &&
     String(r.error).indexOf('Error: kaboom') >= 0 &&
     String(r.error).indexOf('at ') >= 0,
     'eval: thrown Error reported with stack', J(r));

  r = await evalAsync('nonexistent_symbol_xyz()');
  ok(r.ok === false && r.type === 'error' &&
     /ReferenceError/.test(String(r.error)),
     'eval: ReferenceError reported', J(r));

  r = await evalAsync('new Promise(function(){})', 30);
  ok(r.ok === false && r.type === 'error' && r.error === 'timeout',
     'eval: async timeout', J(r));

  r = await evalAsync('1000000n');
  ok(r.ok === true && r.type === 'bigint' && r.value === '0xf4240',
     'eval: BigInt reply', J(r));

  delete globalThis.sys;
  delete globalThis.__ws_eval_test_obj;

  /* ---- connection state / reconnect / heartbeat plumbing ------------- */
  const OrigWS = globalThis.WebSocket;
  class FakeWS {
    constructor(url, protocols) {
      this.url = url;
      this.protocols = protocols;
      this.readyState = 0;
      this.sent = [];
      FakeWS.last = this;
    }
    send(s) { this.sent.push(String(s)); }
    close() {
      this.readyState = 3;
      if (typeof this.onclose === 'function' && !this._closedEmit) {
        this._closedEmit = true;
        this.onclose({ code: 1000 });
      }
    }
  }
  globalThis.WebSocket = FakeWS;
  try {
    LIVE.start({ path: '/ctl/ws' });
    let ws = FakeWS.last;
    ok(!!ws && /^wss?:\/\//.test(ws.url) && ws.protocols.join(',') === 'w18-live',
       'link: start opens w18-live websocket', ws && ws.url);
    let st = LIVE.state();
    ok(st.state === 'connecting' && st.connected === false &&
       globalThis.__w18LiveConnected === false,
       'link: connecting state exposed', J(st));
    ws.readyState = 1;
    ws.onopen();
    st = LIVE.state();
    ok(st.state === 'connected' && st.connected === true &&
       globalThis.__w18LiveState.connected === true &&
       globalThis.__w18LiveConnected === true,
       'link: open -> connected state exposed', J(st));
    ws.onmessage({ data: JSON.stringify({ type: 'pong', id: 'hb1' }) });
    st = LIVE.state();
    ok(st.pongs === 1, 'link: pong updates heartbeat counter', J(st));
    ws.readyState = 3;
    ws.onclose({ code: 1006 });
    st = LIVE.state();
    ok(st.connected === false && st.state === 'reconnecting' &&
       st.attempt >= 1 && st.drops === 1 &&
       globalThis.__w18LiveConnected === false,
       'link: close -> reconnecting state exposed', J(st));
    LIVE.stop();
    st = LIVE.state();
    ok(st.state === 'stopped' && st.connected === false &&
       globalThis.__w18LiveConnected === false,
       'link: stop -> stopped state exposed', J(st));
    ok(LIVE._internals.heartbeatMs === 5000 &&
       LIVE._internals.heartbeatTimeoutMs === 16000,
       'link: heartbeat constants exposed');
  } finally {
    try { LIVE.stop(); } catch (e) {}
    if (OrigWS === undefined) delete globalThis.WebSocket;
    else globalThis.WebSocket = OrigWS;
    try { delete globalThis.__w18LiveState; delete globalThis.__w18LiveConnected; } catch (e) {}
  }

  console.log('PASS=' + pass + ' FAIL=' + fail);
  process.exit(fail ? 1 : 0);
})().catch(function (e) {
  console.log('FAIL unexpected: ' + (e && e.stack || e));
  process.exit(1);
});