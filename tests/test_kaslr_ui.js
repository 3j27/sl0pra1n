/* tests/test_kaslr_ui.js -- offline checks for the Halfboard Kernel app
 * decmpfs leak lab, global KASLR slide display, no-auto-run behavior, and
 * preservation of the full sys.kaslr console primitives.
 * Uses a local HTTP server + headless Chromium with mocked window.sys.
 * No device, no network beyond localhost.
 *
 * Run: node tests/test_kaslr_ui.js
 */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const vm = require('vm');
const zlib = require('zlib');
const { spawn } = require('child_process');

const ROOT = path.join(__dirname, '..');
const HB = fs.readFileSync(path.join(ROOT, 'tools', 'halfboard.html'), 'utf8');
const INJ = fs.readFileSync(path.join(ROOT, 'tools', 'halfboard_inject.js'), 'utf8');
const DATA_JS_PATH = process.env.KASLR_SLIDE_DATA || path.join(ROOT, 'data', 'kaslr_slide_data.js');
const DATA_JS = fs.existsSync(DATA_JS_PATH) ? fs.readFileSync(DATA_JS_PATH, 'utf8') : '';
const CHROME = process.env.CHROMIUM || '/usr/bin/chromium';
const MOCK_FRESH_JS = `
var mode = window.__mockFreshMode || "miss";
var links = [];
if (mode === "hit") {
  var los = window.__mockFreshLinks || [];
  for (var i = 0; i < los.length; i++) {
    var lo = los[i];
    links.push({ off: 10000 + i * 16, ret: lo, retLo: lo });
  }
}
window.__kasFresh = {
  running: false, done: true,
  stop: mode === "hit" ? "chain-found s=1 best=" + links.length : "max-samples",
  samples: mode === "hit" ? 1 : 300,
  ok: mode === "hit" ? 1 : 300, fail: 0,
  chainPages: mode === "hit" ? 1 : 0, chainBest: links.length,
  words: links.length,
  chainDetails: links.length ? [{ page: 1, off: 10000, len: links.length, links: links }] : [],
  elapsedMs: 10,
  holdCheck: { w18status: window.w18status, pg: window.__pg && window.__pg.g,
    S: window.__pg ? String(window.__pg.S) : null }
};
return "started fresh mock " + mode;
`;

let pass = 0, fail = 0;
function ok(cond, name, detail) {
  if (cond) { pass++; console.log('ok   ' + name + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL ' + name + (detail ? ' — ' + detail : '')); }
}

/* Static wiring checks (fast, no browser). */
ok(/data-app="kernel"[^>]*aria-label="Kernel"[^>]*title="Kernel"/.test(HB) &&
   /<span class="label">Kernel<\/span>/.test(HB) && /\.icon-kernel\s*\{/.test(HB) &&
   /data-app="settings"[\s\S]*?<\/button>\s*<button class="app" type="button" data-app="kernel"/.test(HB) &&
   /kernel:\s*"Kernel"/.test(HB),
   'Halfboard home grid has Kernel app on the next row after the existing 8 apps');
ok(/id="kaslrCard"/.test(HB) && /id="kaslrGates"/.test(HB) &&
   /id="kaslrContainer"/.test(HB) && /id="kaslrOne"/.test(HB) &&
   /id="kaslrMode"/.test(HB) &&
   /id="kaslrHelp"/.test(HB) && /id="kaslrOpenSession"/.test(HB) &&
   /id="kaslrSampleSession"/.test(HB) && /id="kaslrCloseSession"/.test(HB) &&
   /id="kaslrCleanup"/.test(HB) && /id="kaslrHoldErrno"/.test(HB) &&
   /id="kaslrOut"/.test(HB) && /id="kaslrStats"/.test(HB) &&
   /id="kaslrDisk"/.test(HB) && /id="kaslrDiskFill"/.test(HB) &&
   /id="kaslrCheat"/.test(HB),
   'Halfboard Kernel app exposes interactive decmpfs/session/cleanup/status/disk controls');
ok(/id="kaslrStep1"/.test(HB) && /id="kaslrResult"/.test(HB) &&
   /id="kaslrSessionSec"/.test(HB) && /id="kaslrDiagSec"/.test(HB) &&
   HB.indexOf('id="kaslrResult"') < HB.indexOf('id="kaslrStep1"') &&
   HB.indexOf('id="kaslrStep1"') < HB.indexOf('id="kaslrSessionSec"') &&
   HB.indexOf('id="kaslrSessionSec"') < HB.indexOf('id="kaslrDiagSec"') &&
   /<div class="kb-sec-title">Slide<\/div>/.test(HB) &&
   /class="btn gray" id="kaslrOne"/.test(HB) &&
   /Run one debug leak draw<\/button>/.test(HB) &&
   /class="btn green" id="kaslrDerive"/.test(HB) &&
   /CVE-2026-132470/.test(HB) &&
   /Agent-driven:<\/b>/.test(HB) &&
   /window\.setKaslrSlide/.test(HB) &&
   /Disk usage · \//.test(HB) &&
   /function refreshDiskUI/.test(HB) && /statfs\("\/"\)/.test(HB) &&
   /class="btn danger" id="kaslrCleanup"/.test(HB) &&
   /class="btn gray" id="kaslrOpenSession"/.test(HB) &&
   /class="btn gray" id="kaslrCloseSession"/.test(HB) &&
   /class="btn gray" id="kaslrGates"/.test(HB) &&
   !/id="kaslrFlow"|kb-step-num|id="kaslrHunt"|id="kaslrVoteSec"|id="kaslrLoadCand"|id="kaslrVoteCurrent"|id="kaslrRefresh"|id="kaslrRun"|id="kaslrN"|id="kaslrPaceMs"|id="kaslrKnownReturns"|id="kaslrVoteKnown"|id="kaslrIncludeBand"/.test(HB) &&
   !/id="kaslr(?:One|Cleanup|OpenSession|CloseSession|Gates)"[^>]*class="btn (?:purple|alt|blue)"/.test(HB),
   'Kernel lab is a numbered-free decmpfs leak debug panel: Slide dashboard, gray single debug draw, commented-out green Derive section, CVE mention, disk usage, session/diagnostics, no hunt/voter/refresh UI');
ok(HB.indexOf("'<!-- Derive KASLR slide UI hidden") > 0 &&
   HB.indexOf('id="kaslrDeriveSec"') > HB.indexOf("'<!-- Derive KASLR slide UI hidden") &&
   HB.indexOf("' -->' +") > HB.indexOf('id="kaslrDeriveSec"') &&
   /function doKaslrDerive/.test(HB) &&
   /function kaslrCollectFreshReturns/.test(HB) &&
   /function kaslrFreshHuntCfg/.test(HB),
   'Derive KASLR slide section is HTML-commented out in renderKernel while derive/hunt wiring remains in source');
ok(/id="kaslrResult"/.test(HB) && /<div class="kb-sec-title">Slide<\/div>/.test(HB) &&
   /id="kaslrDisk"/.test(HB) && /refreshDiskUI\(\)/.test(HB) &&
   /function setKaslrSlide/.test(HB) &&
   /window\.kaslrSlide/.test(HB) &&
   !/function doKaslrHunt|function kaslrHunt|function doKaslrRun|function doKaslrLoadCand|function doKaslrVoteCurrent|window\.kaslrHunt|window\.kaslrVoter|window\.kaslrLoadCandidates|window\.kaslrVoteReturns/.test(HB) &&
   !/KASLR_VOTE_GATE|kaslrVoteBusy|kaslrLastVote|kaslrCandLoadState|kaslrWordStore/.test(HB) &&
   !/setInterval\(refreshStatusUI, 1000\)/.test(HB) &&
   /setKaslrSlide[\s\S]{0,500}updateKaslrSlideUI\(\)/.test(HB),
   'Kernel lab removed in-page hunt/voter/polling JS; setKaslrSlide updates UI immediately; disk bar uses statfs');
ok(!/id="kaslrCalc"/.test(HB) && !/function doKaslrCalc/.test(HB) &&
   !/Calculate KASLR slide/.test(HB) && !/Recalculate KASLR slide/.test(HB) &&
   !/KASLR_GROOM/.test(HB) && !/kaslrPressureSetup/.test(HB) &&
   !/kaslrWorkerChurn/.test(HB) && !/kaslrSampleStage/.test(HB),
   'broken Calculate/Recalculate KASLR slide button and staged-groom flow removed from UI/code');
ok((function () {
  var a = HB.indexOf('function renderSys()');
  var b = HB.indexOf('function afterSys()');
  var c = HB.indexOf('function renderKernel()');
  var sysSrc = a >= 0 && b > a ? HB.slice(a, b) : '';
  return /function renderKernel\(\)/.test(HB) && /else if \(id === "kernel"\) renderKernel\(\);/.test(HB) &&
    /else if \(id === "kernel"\) afterKernel\(\);/.test(HB) &&
    /if \(activeApp === "kernel"\) updateKaslrSlideUI\(\);/.test(HB) &&
    sysSrc.length > 100 && !/kaslrCard|kaslrOne|kaslrRun|kaslrOut/.test(sysSrc) &&
    c > b && /id="kaslrCard"/.test(HB.slice(c));
})(),
   'Kernel lab lives only in Kernel app; Syscalls app has no KASLR card');
ok(/function doKaslrGates/.test(HB) && /function doKaslrContainer/.test(HB) &&
   /function doKaslrOne/.test(HB) &&
   /function doKaslrHelp/.test(HB) &&
   /function doKaslrOpenSession/.test(HB) &&
   /function doKaslrSampleSession/.test(HB) && /function doKaslrCloseSession/.test(HB) &&
   /function doKaslrCleanup/.test(HB) && /function doKaslrHoldErrno/.test(HB) &&
   /function refreshKaslrStatus/.test(HB),
   'Halfboard Kernel handlers are defined');
ok(/k\.one\(\{ unlink: true, returnBytes: true, mode: kaslrMode \}\)/.test(HB) &&
   /k\.openSession\(\{ prefix: "ncksess", mode: kaslrMode \}\)/.test(HB) &&
   /k\.sampleOn\(kaslrSession\.sess, \{ returnBytes: true, mode: kaslrMode \}\)/.test(HB) &&
   /k\.truncatePath\(path, 1\)/.test(HB) &&
   /sys\.errno/.test(HB),
   'Halfboard explicitly calls kaslr.one/openSession/sampleOn with mode and truncatePath/sys.errno on button clicks');
ok(/id="kaslrMode"/.test(HB) &&
   /<option value="lzfse" selected>LZFSE \(CVE-2026-132470\)<\/option>/.test(HB) &&
   /<option value="lzbitmap">LZBITMAP \(CVE-2026-113910\)<\/option>/.test(HB) &&
   /id="kaslrModeDesc"/.test(HB) &&
   /function doKaslrModeChange/.test(HB) &&
   /KASLR_UI_MODES/.test(HB),
   'Kernel lab has a memory-only Bug/decoder dropdown defaulting to LZFSE with full CVEs');
ok(!/setTimeout\([^)]*kaslr|setInterval\([^)]*kaslr/i.test(HB) &&
   !/setTimeout\([^)]*doKaslr|setInterval\([^)]*doKaslr/i.test(HB),
   'Halfboard does not auto-run KASLR/decmpfs calls on a timer');
ok(/function hbKaslrStatus/.test(INJ) && /kaslrStatus:\s*hbKaslrStatus/.test(INJ) &&
   /out\.kaslr\s*=\s*hbKaslrStatus\(\)/.test(INJ),
   'halfboard_inject exposes KASLR status adapter without calling native methods');
ok(/id="wStatus"[\s\S]*?<span class="w-slide-k">DSC<\/span>[\s\S]*?id="wS"[^>]*>—</.test(HB) &&
   !/DSC SLIDE/.test(HB) && !/id="wSlots"|id="wBad"/.test(HB) && !/0x1f258000/.test(HB) &&
   /\.pill\.off\s*\{[^}]*color:\s*#ff8b85/.test(HB) &&
   /\.w-slides\s*\{[^}]*display:\s*grid;[^}]*grid-template-columns:\s*auto minmax\(0, 1fr\)/.test(HB) &&
   /\.w-saddr,\s*\.w-kaslr-v\s*\{[^}]*font-family:\s*var\(--mono\);[^}]*font-size:\s*17px;[^}]*font-weight:\s*600;/.test(HB) &&
   !/\.w-kaslr-v\s*\{[^}]*font-size:\s*11px/.test(HB),
   'launcher widget shows uppercase DSC/KASLR two-column grid, em dash default (no previous-boot slide), off pill, no Slots/Bad; KASLR matches DSC font');
ok(!/localStorage/.test(HB) && !/hb\.kaslrSlide\.v1/.test(HB) &&
   /window\.kaslrSlide/.test(HB) && /function getSavedKaslr/.test(HB) &&
   /function saveKaslrResult/.test(HB) && /function normalizeKaslrRec/.test(HB) &&
   /P\.kaslrSlide/.test(HB),
   'KASLR slide result is memory-only via window.kaslrSlide (reads parent global too; no localStorage)');
ok(/setKaslrSlide/.test(HB) && /function setKaslrSlide/.test(HB) &&
   /<b>Agent-driven:<\/b>/.test(HB) && /KASLR\.md/.test(HB) &&
   /fresh good boot/.test(HB) && /window\.setKaslrSlide/.test(HB) &&
   /this page does not hunt or vote on its own/.test(HB) &&
   !/Point your agent at this lab/.test(HB),
   'Kernel lab is explicitly agent-driven with KASLR.md, setKaslrSlide publish guidance, and fresh-boot advice');
ok(/id="kaslrDisk"/.test(HB) && /function refreshDiskUI/.test(HB) &&
   /statfs\("\/"\)/.test(HB) && /kb-disk-bar/.test(HB) &&
   /used \/ /.test(HB) && /% full/.test(HB),
   'Kernel lab shows / disk usage progress bar via sys.statfs("/")');
ok(/function fmtHex8/.test(HB) && /padStart\(8, "0"\)/.test(HB) &&
   /fmtHex8\(st\.S/.test(HB) && /function slideHex[\s\S]{0,220}fmtHex8/.test(HB),
   'DSC and KASLR slide hex formatters zero-pad to 8 digits');
ok(!/setInterval\(refreshStatusUI, 1000\)/.test(HB) &&
   /function setKaslrSlide/.test(HB) && /updateKaslrSlideUI\(\)/.test(HB) &&
   /refreshKaslrWidget\(\)/.test(HB) && !/id="kaslrRefresh"/.test(HB),
   'slide display updates via setKaslrSlide without polling or Refresh status button');
ok(/id="kaslrStatSamples"/.test(HB) && /id="kaslrStatNonzero"/.test(HB) &&
   /id="kaslrStatForeign"/.test(HB) && /id="kaslrStatChainPages"/.test(HB) &&
   /id="kaslrStatChainBest"/.test(HB) && /id="kaslrStatKptr"/.test(HB) &&
   /id="kaslrStatFrameRecords"/.test(HB) && /id="kaslrStatStackPages"/.test(HB) &&
   /id="kaslrStatBandLos"/.test(HB) && /id="kaslrStatElapsed"/.test(HB) &&
   /function kaslrScanFrames/.test(HB) && /function kaslrPreviewLines/.test(HB),
   'decmpfs lab renders stats boxes (nonzero/foreign/chainPages/chainBest/kptrCount/frameRecords/stackPages/bandLos) and safe preview');
ok(/KASLR_CONSOLE_SNIPPETS/.test(HB) &&
   /sys\.kaslr\.one\(\{unlink:true, returnBytes:true\}\)/.test(HB) &&
   /sys\.kaslr\.openSession/.test(HB) && /sys\.kaslr\.sampleOn/.test(HB) &&
   /sys\.kaslr\.analyze/.test(HB) && /sys\.kaslr\.run/.test(HB) &&
   /sys\.kaslr\.openFile/.test(HB) && /sys\.kaslr\.setXattr/.test(HB) &&
   /sys\.kaslr\.setCompressed/.test(HB) && /sys\.kaslr\.fstat/.test(HB) &&
   /sys\.kaslr\.readOnce/.test(HB) && /sys\.kaslr\.ftruncateFd/.test(HB) &&
   /sys\.kaslr\.dataPtr/.test(HB) && /sys\.kaslr\.bytesOfHex/.test(HB) &&
   /sys\.errno\(\)/.test(HB) && /sys\.errnoName/.test(HB) &&
   /sys\.b2\.gates\(\)/.test(HB) &&
   /window\.kaslrSlide/.test(HB) &&
   (function () {
     var m = /var KASLR_CONSOLE_SNIPPETS = \[([\s\S]*?)\];/.exec(HB);
     var block = m ? m[1] : '';
     return block.length > 100 && !/0x33d48000|0x34ae8000|3e934ad8|7CC39B4A-B893/.test(block) &&
       /BootSessionID|0x…/.test(block) && !/kaslrHunt|kaslrVoter/.test(block);
   })(),
   'primitives cheat sheet uses placeholders/annotated example (no hardcoded live slide/returns/boot, no removed hunt/voter) and lists full primitives');
ok(/id="kaslrSlides"/.test(HB) &&
   /<span class="k" title="Dyld shared cache slide">DSC<\/span><span class="v mono copyable" id="kaslrDsc"/.test(HB) &&
   /<span class="k">KASLR<\/span><span class="v mono copyable" id="kaslrSlideVal"/.test(HB) &&
   /<span class="k" title="BootSessionID">BOOT<\/span><span class="v mono copyable" id="kaslrBootVal"/.test(HB) &&
   /id="kaslrSlideMeta"/.test(HB) &&
   /\.kaslr-slides\s*\{[^}]*display:\s*grid;[^}]*grid-template-columns:\s*auto minmax\(0, 1fr\)/.test(HB) &&
   /\.kaslr-slides \.v\s*\{[^}]*overflow-wrap:\s*anywhere/.test(HB) &&
   !/\.boot-row/.test(HB) &&
   /\.kaslr-slides \.meta-item\s*\{[^}]*white-space:\s*nowrap/.test(HB),
   'Kernel panel renders aligned DSC/KASLR/BOOT grid rows with copyable wrap-safe values and nowrap meta items');
ok(/id="kaslrBootVal"/.test(HB) &&
   !/#kaslrBootVal\s*\{[^}]*font-size:\s*11px/.test(HB) &&
   /<details class="kb-cheat" id="kaslrCheat" open>/.test(HB) &&
   !/Halfboard\/WebContent activity/.test(HB) &&
   /function kaslrCopyText/.test(HB) && /function wireKaslrCopy/.test(HB) &&
   /window\.setKaslrSlide\(\{slide: 0x…/.test(HB) &&
   !/__hbSetKaslrSlide|__hbKaslrSlide/.test(HB),
   'Kernel lab has BOOT hex row, open-by-default cheat sheet, copy wiring, placeholder setter example, no __hb slide API');

/* Offline candidate-data integrity + host-algorithm vote check (no browser). */
(function offlineDataCheck() {
  if (!DATA_JS) {
    ok(true, 'data/kaslr_slide_data.js cache absent — skipped full candidate-data checks (run python3 tools/gen_kaslr_slide_data.py)');
    return;
  }
  const sb = { window: {} };
  vm.runInNewContext(DATA_JS, sb, { timeout: 5000 });
  const meta = sb.window.KASLR_SLIDE_DATA;
  ok(meta && meta.encoding === 'delta-varint-gzip-base64' &&
     meta.candidate_count === 875601 && meta.kernel_uuid === 'A5A62616-FA9C-337E-9C97-41BB2D427C63' &&
     meta.text_exec_base === '0xfffffe00084b0000' && typeof meta.data === 'string' &&
     meta.data.length > 600000 && meta.data.length < 700000 &&
     Number(meta.slide_align) === 0x4000 && Number(meta.nslides) === 262144 &&
     Number(meta.pointer_count) === 141368 &&
     meta.pointer_encoding === 'delta-varint-gzip-base64',
     'kaslr_slide_data.js carries exact 24A437 d23 candidate metadata + ~650 KB base64',
     meta ? JSON.stringify({ count: meta.candidate_count, uuid: meta.kernel_uuid, b64: meta.data && meta.data.length }) : '');
  try {
    function decodePayload(b64) {
      const gz = Buffer.from(String(b64).replace(/\s+/g, ''), 'base64');
      const raw = zlib.gunzipSync(gz);
      const list = [];
      let cur = 0, i = 0;
      while (i < raw.length) {
        let shift = 0, delta = 0, b;
        do { b = raw[i++]; delta += (b & 0x7f) * Math.pow(2, shift); shift += 7; } while (b & 0x80);
        cur = (cur + delta) >>> 0;
        list.push(cur);
      }
      return { raw: raw, list: list };
    }
    function makeBuckets(list) {
      const buckets = new Map();
      for (const cur of list) {
        const bi = cur & 0x3fff;
        if (!buckets.has(bi)) buckets.set(bi, []);
        buckets.get(bi).push(cur);
      }
      return buckets;
    }
    function voteList(words, buckets) {
      const votes = new Map();
      for (const lo of words) {
        const arr = buckets.get(lo & 0x3fff) || [];
        for (const c of arr) {
          const idx = Math.floor((lo - c) / 0x4000) & 0x3ffff;
          votes.set(idx, (votes.get(idx) || 0) + 1);
        }
      }
      return Array.from(votes.entries()).sort(function (a, b) { return b[1] - a[1] || a[0] - b[0]; });
    }
    const textDec = decodePayload(meta.data);
    const buckets = makeBuckets(textDec.list);
    const words = [0x4f6434cc, 0x4ef59804, 0x4ef58014, 0x4eeb2310, 0x4eead298,
                   0x4eeaa3e4, 0x4eb2b320, 0x4eb28a2c, 0x11431d65];
    const top = voteList(words, buckets);
    ok(textDec.list.length === meta.candidate_count && textDec.raw.length > 900000,
       'candidate varints decode to expected 875,601 __TEXT_EXEC call-return addresses',
       JSON.stringify({ count: textDec.list.length, raw: textDec.raw.length }));
    ok(top.length && top[0][0] * 0x4000 === 0x441c8000 && top[0][1] === 8 &&
       top[1][1] === 4,
       'demo frame-chain returns vote 0x441c8000 (8 votes, runner-up 4) against exact d23 data',
       JSON.stringify(top.slice(0, 3)));
    ok(meta.pointer_encoding === 'delta-varint-gzip-base64' &&
       meta.pointer_count === 141368 &&
       typeof meta.pointer_data === 'string' && meta.pointer_data.length > 140000,
       'kaslr_slide_data.js carries 141,368 chained-fixup data-pointer candidates (host --data parity)',
       meta ? JSON.stringify({ pointer_count: meta.pointer_count, b64: meta.pointer_data && meta.pointer_data.length }) : '');
    const ptrDec = decodePayload(meta.pointer_data);
    const combined = makeBuckets(textDec.list.concat(ptrDec.list));
    const airWords = [0x3e934ad8, 0x3e9340f8, 0x3eaa56ac, 0x3e93eca8, 0x3e93d744,
                      0x3c19e150, 0x3c1a0614, 0x3ede5f0c, 0x3efaa79c, 0x3ea99cc8, 0x3e88f5bc];
    const airTop = voteList(airWords, combined);
    ok(ptrDec.list.length === meta.pointer_count &&
       airTop[0][0] * 0x4000 === 0x33ce8000 && airTop[0][1] === 11 &&
       airTop[1][1] === 5,
       'known fresh-boot 11 chain returns vote 0x33ce8000 (11 votes, runner-up 5) against exact d23 text+data-pointer candidates',
       JSON.stringify(airTop.slice(0, 3)));
    const vec20261228 = [0x4ee64668, 0x4eeedae4, 0x4eeee8a4, 0x4eec7c94, 0x4f549a1c,
                         0x4ea1de24, 0x4ea242d4, 0x4f4b58f4, 0x4c5ec1dc, 0x4c6093c0, 0x4c6c1220];
    const top20261228 = voteList(vec20261228, combined);
    ok(top20261228[0][0] * 0x4000 === 0x44124000 && top20261228[0][1] === 11 &&
       top20261228[1][1] === 4,
       '20261228 11 chain returns vote 0x44124000 (11 votes, runner-up 4) against exact d23 text+data-pointer candidates',
       JSON.stringify(top20261228.slice(0, 3)));
    const vec6CCE41B5 = [0x3f908ad8, 0x3f9080f8, 0x3fa796ac, 0x3f912ca8, 0x3f911744,
                         0x3fdbd7e4, 0x3fdbcb64, 0x3fdc0e34, 0x3ff7e79c, 0x3fa6dcc8,
                         0x3f8635bc, 0x390ffa80];
    const top6CCE41B5 = voteList(vec6CCE41B5, combined);
    ok(top6CCE41B5[0][0] * 0x4000 === 0x34cbc000 && top6CCE41B5[0][1] === 11 &&
       top6CCE41B5[1][1] === 6,
       '6CCE41B5 12 chain returns vote 0x34cbc000 (11 votes, runner-up 6) against exact d23 text+data-pointer candidates',
       JSON.stringify(top6CCE41B5.slice(0, 3)));
    const demoCombined = voteList(words, combined);
    ok(demoCombined[0][0] * 0x4000 === 0x441c8000 && demoCombined[0][1] === 8 &&
       demoCombined[1][1] === 5,
       'demo 9 chain returns vs combined d23 text+data-pointer candidates vote 0x441c8000 (8 votes, host --data runner-up 5; text-only runner-up 4)',
       JSON.stringify(demoCombined.slice(0, 3)));
  } catch (e) {
    ok(false, 'candidate data decodes + votes', String(e && e.message || e));
  }
})();

function hostedHarness() {
  return `<!doctype html><html><head><meta charset="utf-8"><title>hb kernel hosted</title></head>
<body style="margin:0">
<div id="w18ui">CHAIN COMPLETED</div>
<script>
window.__log = ["CHAIN COMPLETED"];
window.w18ready = true; window.w18status = "ready";
window.w18info = { version: "test", stage: "restored", status: "ready" };
window.__pg = { g: 1, S: 0x1f258000n };
window.__kaslrCalls = [];
window.__errnoCalls = 0;
function makeView(withFrame) {
  var v = new Uint8Array(65536);
  for (var i = 0; i < 698; i++) v[i] = 0x80 + (i % 26);
  v[26] = 0x00;
  for (var j = 698; j < 4096; j++) v[j] = (j * 37) & 0xff;
  if (withFrame) {
    var base = 16384 + 0x1000;
    function put64(off, val) { for (var k = 0; k < 8; k++) v[off + k] = Number((val >> BigInt(8 * k)) & 0xffn); }
    put64(base, 0xfffffe0000001100n);
    put64(base + 8, 0xefefe0004f6434ccn);
  }
  return v;
}
var AIR_CHAIN_RETS = [
  "0x3e934ad8", "0x3e9340f8", "0x3eaa56ac", "0x3e93eca8", "0x3e93d744",
  "0x3c19e150", "0x3c1a0614", "0x3ede5f0c", "0x3efaa79c", "0x3ea99cc8",
  "0x3e88f5bc"
];
function fullChainDetails() {
  function links(prefix) {
    return AIR_CHAIN_RETS.map(function (lo, i) {
      return { off: 14800 + i * 16, ret: prefix + lo.slice(2), retLo: lo };
    });
  }
  return [
    { page: 0, off: 14800, len: 11, links: links("0x4cb27e00") },
    { page: 1, off: 14800, len: 11, links: links("0xa2c3fe00") }
  ];
}
function statsFor(idx) {
  var chain = idx === 0;
  if (chain && window.__kaslrFakeBandLos) {
    return {
      ok: true, size: 65536, nonzero: 500 + idx * 10, foreign: 1234 + idx * 100,
      firstForeign: 26, pageNonzero: [500, 0, 0, 0], pageForeign: [1234, 0, 0, 0],
      kptrCount: 11, bandLos: AIR_CHAIN_RETS.slice(),
      chainPages: 0, chainBest: 0, chainDetails: [],
      first32: "808182838485868788898a8b8c8d8e8f90919293949596979899381a00000000000000000000000000000000000000000000000000000000000000",
      bytes698: "0001020304050607"
    };
  }
  if (chain && window.__kaslrFakeFullChain) {
    return {
      ok: true, size: 65536, nonzero: 500 + idx * 10, foreign: 1234 + idx * 100,
      firstForeign: 26, pageNonzero: [500, 0, 0, 0], pageForeign: [1234, 0, 0, 0],
      kptrCount: 166, bandLos: ["0x6f51b6c0", "0x3f67bf88"],
      chainPages: 2, chainBest: 11, chainDetails: fullChainDetails(),
      first32: "808182838485868788898a8b8c8d8e8f90919293949596979899381a00000000000000000000000000000000000000000000000000000000000000",
      bytes698: "0001020304050607"
    };
  }
  return {
    ok: true, size: 65536, nonzero: 500 + idx * 10, foreign: 1234 + idx * 100,
    firstForeign: 26, pageNonzero: [500, 0, 0, 0], pageForeign: [1234, 0, 0, 0],
    kptrCount: chain ? 3 : 0, bandLos: chain ? ["0x4f6434cc", "0x4ef59804", "0x4ef58014"] : [],
    chainPages: chain ? 1 : 0, chainBest: chain ? 4 : 0,
    chainDetails: chain ? [{ page: 1, off: 0x1000, len: 4, links: [
      { off: 0x1000, ret: "0xefefe0004f6434cc", retLo: "0x4f6434cc" },
      { off: 0x1100, ret: "0xefefe0004ef59804", retLo: "0x4ef59804" }
    ] }] : [],
    first32: "808182838485868788898a8b8c8d8e8f90919293949596979899381a00000000000000000000000000000000000000000000000000000000000000",
    bytes698: "0001020304050607"
  };
}
window.__sampleIdx = 0;
window.__kaslrFake = {
  VERSION: "1.0",
  PLAIN: 698,
  SIZE: 65536,
  XATTR_HEX: "66706d63" + "00".repeat(54),
  state: { kvaBand: 0xfffffe0000000000n, view: makeView(true) },
  gates: function () {
    window.__kaslrCalls.push({ m: "gates", args: Array.prototype.slice.call(arguments) });
    return {
      ok: true,
      gates: {
        sandboxContainerPathForPid: { ok: true }, open: { ok: true },
        mkstempDprotected: { ok: true }, fsetxattr: { ok: true },
        fsetattrlist: { ok: true }, pread: { ok: true }, close: { ok: true },
        fstat64: { ok: true }, unlink: { ok: true }, writev: { ok: true }
      },
      xattrHex: "66706d63" + "00".repeat(54),
      constants: { plain: 698, size: 65536, kvaBand: "0xfffffe0000000000" },
      base: { ok: true }
    };
  },
  containerPath: function () {
    window.__kaslrCalls.push({ m: "containerPath", args: Array.prototype.slice.call(arguments) });
    return { ok: true, root: "/private/var/mobile/Containers/Data/PluginKitPlugin/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", cached: false };
  },
  one: function (opts) {
    window.__kaslrCalls.push({ m: "one", args: [opts] });
    var view = makeView(true);
    window.__kaslrFake.state.view = view;
    var mode = (opts && opts.mode) || "lzfse";
    var cve = mode === "lzbitmap" ? "CVE-2026-113910" : "CVE-2026-132470";
    var st = statsFor(0);
    st.mode = mode; st.cve = cve;
    if (mode === "lzbitmap") st.plain = 0;
    return {
      ok: true, fd: 3, fds: [3], mode: mode, cve: cve,
      path: "/private/var/mobile/Containers/Data/PluginKitPlugin/AAAA/tmp/nck123",
      xattr: { ok: true, size: mode === "lzbitmap" ? 370 : 58,
               name: "com.apple.decmpfs", mode: mode, cve: cve,
               compressionType: mode === "lzbitmap" ? 13 : 11 },
      flag: { ok: true, flags: "0x20" },
      fstat: { ok: true, flags: 32, size: 65536 },
      read: { ok: true, n: 65536 }, stats: st, bytes: view,
      close: { ok: true, closed: 1, failed: 0 },
      unlink: { ok: true }
    };
  },
  openSession: function (opts) {
    window.__kaslrCalls.push({ m: "openSession", args: [opts] });
    return {
      ok: true, fd: 7, fds: [7], path: "/private/var/mobile/Containers/Data/PluginKitPlugin/AAAA/tmp/ncksess_X",
      close: function () { window.__kaslrCalls.push({ m: "sessClose" }); return { ok: true, closed: 1, failed: 0 }; },
      unlink: function () { window.__kaslrCalls.push({ m: "sessUnlink" }); return { ok: true }; },
      truncate: function (len) { return { ok: true, size: len }; },
      sample: function (o) { return window.__kaslrFake.sampleOn(this, o); }
    };
  },
  sampleOn: function (sess, opts) {
    window.__kaslrCalls.push({ m: "sampleOn", args: [opts] });
    var idx = window.__sampleIdx++;
    var view = makeView(idx === 0 && !window.__kaslrFakeBandLos);
    window.__kaslrFake.state.view = view;
    var mode = (opts && opts.mode) || (sess && sess.mode) || "lzfse";
    var st = statsFor(idx);
    st.mode = mode; st.cve = mode === "lzbitmap" ? "CVE-2026-113910" : "CVE-2026-132470";
    return {
      ok: true, fd: 7, mode: mode, cve: st.cve,
      path: "/private/var/mobile/Containers/Data/PluginKitPlugin/AAAA/tmp/ncksess_X",
      xattr: { ok: true, size: mode === "lzbitmap" ? 370 : 58,
               name: "com.apple.decmpfs", mode: mode, cve: st.cve,
               compressionType: mode === "lzbitmap" ? 13 : 11 },
      flag: { ok: true }, fstat: { ok: true, flags: 32, size: 65536 },
      read: { ok: true, n: 65536 }, stats: st, bytes: view
    };
  },
  analyze: function () { window.__kaslrCalls.push({ m: "analyze" }); return { ok: true }; },
  run: function (n, opts) { window.__kaslrCalls.push({ m: "run", args: [n, opts] }); return { ok: true }; },
  fstat: function (fd) { window.__kaslrCalls.push({ m: "fstat", args: [fd] }); return { ok: true, flags: 32, size: 65536 }; },
  truncatePath: function (path, len) {
    window.__kaslrCalls.push({ m: "truncatePath", args: [path, len] });
    return { ok: true, size: len };
  },
  uniquePath: function () {}, openFile: function () {}, mkstempFile: function () {},
  setXattr: function () {}, setCompressed: function () {}, readOnce: function () {},
  closeFd: function () {}, closeFds: function () {}, unlinkPath: function () {},
  dataPtr: function () {}, hexOf: function () {}, bytesOfHex: function () {}
};
window.sys = {
  status: function () { return { S: "0x1f258000", slots: [], bad: [] }; },
  help: function () { return { kaslr: "sys.kaslr.{gates,containerPath,one,openSession,sampleOn,analyze,run} -- decmpfs leak", errno: "sys.errno() -- static libsystem _errno" }; },
  errno: function () {
    window.__errnoCalls++;
    return { ok: true, value: 28, name: "ENOSPC", addr: "0x28f48c6c8", S: "0x1f258000" };
  },
  b2: { gates: function () { return { ok: true }; }, call: function () { return { ok: true }; } },
  listdir: function (dir) {
    window.__kaslrCalls.push({ m: "listdir", args: [dir] });
    return { entries: [
      { name: "ncpress_big", type: "file" },
      { name: "nck_small", type: "file" },
      { name: "other.txt", type: "file" }
    ] };
  },
  stat64: function (p) {
    if (/ncpress_big/.test(p)) return { ok: true, size: 2147483648 };
    if (/nck_small/.test(p)) return { ok: true, size: 65536 };
    return { ok: true, size: 1 };
  },
  statfs: function () { return { blocks: 67108864, bfree: 20400000, bsize: 4096 }; },
  kaslr: window.__kaslrFake
};
</script>
<script src="/tools/halfboard_inject.js"></script>
<script>
(function(){
  var out = { ok: false, checks: [], errors: [] };
  function check(c, n, d) { out.checks.push({ ok: !!c, name: n, detail: d == null ? '' : String(d) }); }
  function sleep(ms) { return new Promise(function(r){ setTimeout(r, ms); }); }
  window.addEventListener('error', function(e){ out.errors.push('parent error: ' + (e.message || e.error)); });
  window.addEventListener('unhandledrejection', function(e){ out.errors.push('parent rejection: ' + e.reason); });
  (async function(){
    try {
      for (var i = 0; i < 120 && !window.__halfReady; i++) await sleep(50);
      check(!!window.__halfReady, 'halfboard iframe mounted');
      var host = window.__halfHost;
      check(!!host && typeof host.kaslrStatus === 'function', 'host adapter has kaslrStatus');
      var ks = host.kaslrStatus();
      check(ks && ks.available === true && ks.version === '1.0' &&
            ks.methods.indexOf('gates') >= 0 && ks.methods.indexOf('run') >= 0 &&
            ks.methods.indexOf('openSession') >= 0 && ks.methods.indexOf('sampleOn') >= 0,
            'host kaslrStatus reports available methods/version', JSON.stringify(ks));
      var hst = host.getStatus();
      var hcap = host.getCapabilities();
      check(hst.kaslr && hst.kaslr.available === true &&
            hcap.kaslr && hcap.kaslr.available === true &&
            hcap.globals.kaslr === 'object',
            'getStatus/getCapabilities include KASLR availability');
      check(window.__kaslrCalls.length === 0 && window.__errnoCalls === 0,
            'host status/capabilities inspect without calling kaslr/errno methods',
            JSON.stringify(window.__kaslrCalls));

      var f = window.__halfFrame, iw = f.contentWindow, d = iw.document;
      iw.addEventListener('error', function(e){ out.errors.push('iframe error: ' + (e.message || e.error)); });
      iw.addEventListener('unhandledrejection', function(e){ out.errors.push('iframe rejection: ' + e.reason); });
      for (var lw = 0; lw < 120 && !d.querySelector('#appGrid [data-app="sys"]'); lw++) await sleep(50);
      var sysBtn = d.querySelector('#appGrid [data-app="sys"]');
      sysBtn.click();
      await sleep(350);
      check(d.getElementById('appTitle').textContent === 'Syscalls' &&
            !!d.getElementById('hbSysfn') && !d.getElementById('kaslrCard') &&
            !d.getElementById('kaslrOne') && !d.getElementById('kaslrOut'),
            'Syscalls app has no KASLR/decmpfs card');
      d.getElementById('appBack').click();
      await sleep(470);
      var kernelBtn = d.querySelector('#appGrid [data-app="kernel"]');
      var gridIds = Array.from(d.querySelectorAll('#appGrid .app')).map(function (b) { return b.getAttribute('data-app'); });
      check(!!kernelBtn && gridIds.length === 9 && gridIds[8] === 'kernel' &&
            gridIds.slice(0, 8).join(',') === 'files,log,console,memory,sys,browser,coreipc,settings' &&
            kernelBtn.getAttribute('aria-label') === 'Kernel' &&
            kernelBtn.querySelector('.label').textContent === 'Kernel' &&
            !!kernelBtn.querySelector('.icon-kernel'),
            'Kernel app is on the next row after the existing 8 apps', gridIds.join(','));
      kernelBtn.click();
      await sleep(350);
      var ids = ['kaslrCard','kaslrGates','kaslrContainer','kaslrOne','kaslrHelp',
        'kaslrOpenSession','kaslrSampleSession','kaslrCloseSession','kaslrCleanup',
        'kaslrHoldErrno','kaslrOut','kaslrStats','kaslrCheat','kaslrDisk','kaslrDiskText','kaslrDiskFill',
        'kaslrStatSamples','kaslrStatNonzero',
        'kaslrStatForeign','kaslrStatChainPages','kaslrStatChainBest','kaslrStatKptr',
        'kaslrStatFrameRecords','kaslrStatStackPages','kaslrStatBandLos','kaslrStatElapsed'];
      check(d.getElementById('appTitle').textContent === 'Kernel' &&
            ids.every(function (id) { return !!d.getElementById(id); }) &&
            !d.getElementById('kaslrCalc'),
            'decmpfs leak lab rendered in Kernel app with all interactive controls (no Calculate button)');
      check(d.getElementById('kaslrBadge').textContent === 'LIVE' &&
            /window\\.sys\\.kaslr/.test(d.getElementById('kaslrStatus').textContent) &&
            /decmpfs leak/.test(d.getElementById('kaslrCard').textContent) &&
            d.getElementById('kaslrGates').disabled === false &&
            d.getElementById('kaslrContainer').disabled === false &&
            d.getElementById('kaslrOne').disabled === false &&
            !d.getElementById('kaslrHunt') && !d.getElementById('kaslrRun') &&
            !d.getElementById('kaslrN') && !d.getElementById('kaslrPaceMs') &&
            !d.getElementById('kaslrRefresh') && !d.getElementById('kaslrVoteSec') &&
            d.getElementById('kaslrOpenSession').disabled === false &&
            d.getElementById('kaslrCleanup').disabled === false &&
            d.getElementById('kaslrSampleSession').disabled === true &&
            d.getElementById('kaslrCloseSession').disabled === true,
            'Kernel lab LIVE with enabled action buttons (session buttons need an open session)',
            d.getElementById('kaslrBadge').textContent + ' / ' + d.getElementById('kaslrStatus').textContent);
      check(/no auto-run/i.test(d.getElementById('kaslrOut').textContent) &&
            /B2 calls/.test(d.getElementById('kaslrCard').textContent) &&
            /1\\.4 MB/.test(d.getElementById('kaslrCard').textContent) &&
            /CVE-2026-132470/.test(d.getElementById('kaslrCard').textContent),
            'Kernel lab states no auto-run, CVE-2026-132470, and memory/B2 cost');
      var cheat = d.getElementById('kaslrCheat').textContent;
      check(/sys\\.kaslr\\.one/.test(cheat) && /openSession/.test(cheat) &&
            /sampleOn/.test(cheat) && /sys\\.kaslr\\.analyze/.test(cheat) &&
            /sys\\.kaslr\\.run/.test(cheat) && /sys\\.kaslr\\.openFile/.test(cheat) &&
            /sys\\.kaslr\\.setXattr/.test(cheat) && /sys\\.kaslr\\.fstat/.test(cheat) &&
            /sys\\.kaslr\\.ftruncateFd/.test(cheat) && /sys\\.kaslr\\.dataPtr/.test(cheat) &&
            /sys\\.errno\\(\\)/.test(cheat) && /sys\\.errnoName/.test(cheat) &&
            /sys\\.b2\\.gates\\(\\)/.test(cheat) && /window\\.kaslrSlide/.test(cheat) &&
            /window\\.setKaslrSlide/.test(cheat) &&
            !/kaslrHunt|kaslrVoter|Step 1|Step 2/.test(cheat),
            'expanded cheat sheet preserves full console primitives and agent publish workflow without removed hunt/voter');
      await sleep(1300);
      check(window.__kaslrCalls.length === 0 && window.__errnoCalls === 0,
            'opening Kernel + 1.3s does not auto-run kaslr/errno methods',
            JSON.stringify(window.__kaslrCalls));
      check(!d.getElementById('kaslrVoteSec') && !d.getElementById('kaslrLoadCand') &&
            !d.getElementById('kaslrVoteCurrent') && !d.getElementById('kaslrHunt') &&
            typeof iw.kaslrVoter === 'undefined' && typeof iw.kaslrHunt === 'undefined' &&
            typeof iw.KASLR_SLIDE_DATA === 'undefined' &&
            !d.querySelector('script[src*="kaslr_slide_data"]'),
            'in-page voter/hunt UI and globals absent; candidate data never loaded');

      check(d.getElementById('kaslrCheat').open === true &&
            d.getElementById('kaslrSlideVal').classList.contains('copyable') &&
            d.getElementById('kaslrBootVal').classList.contains('copyable') &&
            /copy/i.test(d.getElementById('kaslrSlideVal').title || '') &&
            /copy/i.test(d.getElementById('kaslrBootVal').title || '') &&
            /Dyld shared cache slide/.test(d.getElementById('kaslrDsc').title || '') &&
            /gray/.test(d.getElementById('kaslrOne').className) &&
            !d.getElementById('kaslrDerive') && !d.getElementById('kaslrDeriveSec') &&
            d.querySelectorAll('#kaslrCard .btn.green').length === 0 &&
            /danger/.test(d.getElementById('kaslrCleanup').className) &&
            /gray/.test(d.getElementById('kaslrOpenSession').className) &&
            /gray/.test(d.getElementById('kaslrCloseSession').className) &&
            /gray/.test(d.getElementById('kaslrGates').className) &&
            !/purple/.test(d.getElementById('kaslrCard').innerHTML),
            'Kernel lab has open cheat sheet, copyable slide/boot/DSC, DSC tooltip, gray debug draw, hidden Derive section, red cleanup, gray session/diagnostics');
      check(!!d.getElementById('kaslrSlides') &&
            d.getElementById('kaslrDsc').textContent === '0x1f258000' &&
            d.getElementById('kaslrSlideVal').textContent === '—' &&
            /not published yet/.test(d.getElementById('kaslrSlideMeta').textContent) &&
            /window\\.setKaslrSlide/.test(d.getElementById('kaslrSlideMeta').textContent) &&
            d.getElementById('wKaslr').textContent === '—' &&
            iw.kaslrSlide == null,
            'slide panel/widget show DSC slide and KASLR em dash before global is set',
            d.getElementById('kaslrSlideMeta').textContent);
      var diskTxt = d.getElementById('kaslrDiskText').textContent;
      var diskFill = d.getElementById('kaslrDiskFill');
      check(/GiB used/.test(diskTxt) && /% full/.test(diskTxt) &&
            /256 GiB/.test(diskTxt) && parseFloat(diskFill.style.width) > 0 &&
            d.getElementById('kaslrDisk').getAttribute('data-state') === 'ok' &&
            Number(d.getElementById('kaslrDisk').getAttribute('aria-valuenow')) > 50,
            'disk usage bar renders / statfs capacity/free/percent and fill width', diskTxt + ' / ' + diskFill.style.width);

      check(typeof window.setKaslrSlide === 'function' &&
            typeof iw.setKaslrSlide === 'function',
            'parent and iframe expose setKaslrSlide setter');
      window.setKaslrSlide({ v: 1, slide: 0x44228000, votes: 7, runnerUpVotes: 4, boot: '7CC39B4A-B893-4715-863D-12056D1C27FE' });
      await sleep(30);
      check(d.getElementById('kaslrSlideVal').textContent === '0x44228000' &&
            d.getElementById('wKaslr').textContent === '0x44228000' &&
            d.getElementById('kaslrBootVal').textContent === '7CC39B4A-B893-4715-863D-12056D1C27FE' &&
            /votes/.test(d.getElementById('kaslrSlideMeta').textContent) &&
            !/dsc 0x1f258000/.test(d.getElementById('kaslrSlideMeta').textContent),
            'setKaslrSlide updates panel + widget immediately (no polling/refresh button)',
            d.getElementById('kaslrSlideMeta').textContent);
      try { delete iw.kaslrSlide; } catch (eDelIframeSlide) {}
      window.kaslrSlide = { v: 1, slide: 0x12345000, votes: 2, dsc: '0x1f258000' };
      await sleep(1150);
      check(d.getElementById('kaslrSlideVal').textContent === '0x44228000',
            'external global mutation does not auto-poll into the display');
      iw.__halfState.kaslr.refresh();
      await sleep(30);
      check(d.getElementById('kaslrSlideVal').textContent === '0x12345000' &&
            d.getElementById('wKaslr').textContent === '0x12345000',
            'explicit read-only refresh picks up parent global');
      iw.setKaslrSlide({ v: 1, slide: 0xABCDEF00, votes: 3, dsc: '0x1f258000' });
      await sleep(30);
      check(d.getElementById('kaslrSlideVal').textContent === '0xabcdef00' &&
            d.getElementById('wKaslr').textContent === '0xabcdef00',
            'iframe setKaslrSlide normalizes lowercase and displays');
      window.setKaslrSlide({ v: 1, slide: 0xCAFEBABE, votes: 5, dsc: '0x1f258000' });
      await sleep(30);
      check(d.getElementById('kaslrSlideVal').textContent === '0xcafebabe' &&
            d.getElementById('wKaslr').textContent === '0xcafebabe' &&
            window.kaslrSlide.slide === 0xcafebabe &&
            iw.kaslrSlide.slide === 0xcafebabe,
            'setKaslrSlide immediately sets parent+iframe globals and updates UI');
      window.setKaslrSlide({ v: 1, slide: 0x2ddfc00, votes: 1 });
      await sleep(20);
      check(d.getElementById('kaslrSlideVal').textContent === '0x02ddfc00' &&
            d.getElementById('wKaslr').textContent === '0x02ddfc00',
            'KASLR slide is zero-padded to 8 hex digits');
      var origFakeStatus = window.sys.status;
      window.sys.status = function () {
        var r = origFakeStatus();
        r.S = '0x8274000';
        return r;
      };
      iw.refreshStatusUI();
      await sleep(30);
      check(d.getElementById('wS').textContent === '0x08274000' &&
            d.getElementById('kaslrDsc').textContent === '0x08274000',
            'DSC slide is zero-padded to 8 hex digits in widget and Kernel panel',
            d.getElementById('wS').textContent + ' / ' + d.getElementById('kaslrDsc').textContent);
      window.sys.status = origFakeStatus;
      iw.refreshStatusUI();
      await sleep(30);
      window.setKaslrSlide({
        slide: 0x33d48000, votes: 9, runnerUpVotes: 5, runnerUpSlide: 0x34ae8000,
        boot: '7CC39B4A-B893-4715-863D-12056D1C27FE', wordCount: 11, chainCount: 1
      });
      await sleep(30);
      var agentRec = window.kaslrSlide;
      check(agentRec && agentRec.slide === 0x33d48000 && agentRec.votes === 9 &&
            agentRec.runnerUpVotes === 5 && agentRec.runnerUpSlide === 0x34ae8000 &&
            agentRec.wordCount === 11 && agentRec.chainCount === 1 &&
            !Object.prototype.hasOwnProperty.call(agentRec, 'dsc') &&
            d.getElementById('kaslrSlideVal').textContent === '0x33d48000' &&
            d.getElementById('kaslrBootVal').textContent === '7CC39B4A-B893-4715-863D-12056D1C27FE' &&
            /9 votes/.test(d.getElementById('kaslrSlideMeta').textContent) &&
            /runner-up 5 \\(0x34ae8000\\)/.test(d.getElementById('kaslrSlideMeta').textContent) &&
            /11 returns/.test(d.getElementById('kaslrSlideMeta').textContent) &&
            /1 chain/.test(d.getElementById('kaslrSlideMeta').textContent) &&
            !/9v\\/5v|KASLR 9v/.test(d.getElementById('wFoot').textContent) &&
            Object.keys(iw.localStorage || {}).length === 0 &&
            Object.keys(window.localStorage || {}).length === 0,
            'agent-style setKaslrSlide publishes numeric slide + votes/runner-up/boot metadata, memory only',
            JSON.stringify(agentRec));
      window.setKaslrSlide({
        slide: 0x44184000, votes: 7, runnerUpVotes: 5,
        runnerUpSlide: 0x44850000, boot: '2EF67C70-D1E0-4917-A150-0D7DA70958C3',
        xattrMode: 'lzbitmap', cve: 'CVE-2026-113910'
      });
      await sleep(30);
      check(/^LZBITMAP 7:5(?: · |$)/.test(d.getElementById('wFoot').textContent) &&
            !/7v\\/5v|KASLR 7v|ready/.test(d.getElementById('wFoot').textContent) &&
            /LZBITMAP \\(CVE-2026-113910\\)/.test(d.getElementById('kaslrSlideMeta').textContent) &&
            /LZBITMAP \\(CVE-2026-113910\\)/.test(d.getElementById('wKaslr').title) &&
            /LZBITMAP \\(CVE-2026-113910\\)/.test(d.getElementById('wFoot').title),
            'published LZBITMAP slide shows mode + votes:runner-up + stage/calls in Chain Status widget footer',
            d.getElementById('wFoot').textContent + ' / ' + d.getElementById('kaslrSlideMeta').textContent);
      var prevBase = d.getElementById('wFoot').getAttribute('data-base-foot');
      d.getElementById('wFoot').setAttribute('data-base-foot', 'ready · installed · 73 calls');
      iw.refreshKaslrWidget();
      await sleep(20);
      check(d.getElementById('wFoot').textContent === 'LZBITMAP 7:5 · installed · 73 calls' &&
            !/ready/.test(d.getElementById('wFoot').textContent),
            'widget footer drops chain status but keeps installed · calls count next to mode 16:6 style',
            d.getElementById('wFoot').textContent);
      d.getElementById('wFoot').setAttribute('data-base-foot', prevBase || '');
      iw.refreshKaslrWidget();
      await sleep(20);
      window.setKaslrSlide({
        slide: 0x44184000, votes: 7, runnerUpVotes: 5,
        boot: '2EF67C70-D1E0-4917-A150-0D7DA70958C3', xattrMode: 'lzfse'
      });
      await sleep(30);
      check(/^LZFSE 7:5(?: · |$)/.test(d.getElementById('wFoot').textContent) &&
            !/7v\\/5v|KASLR 7v|ready/.test(d.getElementById('wFoot').textContent) &&
            /LZFSE \\(CVE-2026-132470\\)/.test(d.getElementById('kaslrSlideMeta').textContent) &&
            /LZFSE \\(CVE-2026-132470\\)/.test(d.getElementById('wFoot').title),
            'published LZFSE slide shows mode + votes:runner-up + stage/calls in widget footer',
            d.getElementById('wFoot').textContent + ' / ' + d.getElementById('kaslrSlideMeta').textContent);
      window.setKaslrSlide({ v: 1, slide: 0x44228000, votes: 7, runnerUpVotes: 4, dsc: '0x1f258000' });
      await sleep(30);

      d.getElementById('kaslrGates').click();
      await sleep(40);
      var gOut = d.getElementById('kaslrOut').textContent;
      check(window.__kaslrCalls.length === 1 && window.__kaslrCalls[0].m === 'gates' &&
            /sys\\.kaslr\\.gates\\(\\) => ok=true/.test(gOut) &&
            /gate sandboxContainerPathForPid: ok=true/.test(gOut) &&
            /constants/.test(gOut) && /0xfffffe0000000000/.test(gOut),
            'Gates / status button calls kaslr.gates and renders rows/constants', gOut.slice(-300));

      d.getElementById('kaslrContainer').click();
      await sleep(40);
      var cOut = d.getElementById('kaslrOut').textContent;
      check(window.__kaslrCalls[window.__kaslrCalls.length - 1].m === 'containerPath' &&
            /sys\\.kaslr\\.containerPath\\(\\) => root=\\/private\\/var\\/mobile\\/Containers\\/Data\\/PluginKitPlugin\\//.test(cOut) &&
            d.getElementById('kaslrContainerPath').textContent === '/private/var/mobile/Containers/Data/PluginKitPlugin/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE' &&
            d.getElementById('kaslrTmpPath').textContent === '/private/var/mobile/Containers/Data/PluginKitPlugin/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE/tmp',
            'Container / temp path button calls kaslr.containerPath and updates path rows', cOut.slice(-220));

      d.getElementById('kaslrHoldErrno').click();
      await sleep(40);
      var hOut = d.getElementById('kaslrOut').textContent;
      check(/hold state: w18status=ready · pg=1 · S=0x1f258000/.test(hOut) &&
            /sys\\.errno\\(\\) => 28 \\(ENOSPC\\)/.test(hOut) &&
            d.getElementById('kaslrHoldState').textContent === 'w18status=ready · pg=1 · S=0x1f258000' &&
            /28 \\(ENOSPC\\)/.test(d.getElementById('kaslrErrno').textContent),
            'Hold / errno shows w18status/pg/S and sys.errno()', hOut.slice(-220));

      var callsBeforeHelp = window.__kaslrCalls.length;
      d.getElementById('kaslrHelp').click();
      await sleep(40);
      var helpOut = d.getElementById('kaslrOut').textContent;
      check(window.__kaslrCalls.length === callsBeforeHelp &&
            /methods \\(\\d+\\)/.test(helpOut) && /PLAIN=698/.test(helpOut) &&
            /SIZE=65536/.test(helpOut) && /analyze\\(bytes, opts\\)/.test(helpOut) &&
            /openSession\\(opts\\)\\/sampleOn/.test(helpOut) &&
            /sys\\.help\\(\\)\\.kaslr/.test(helpOut) &&
            /Full primitives remain available/.test(helpOut),
            'Primitives help logs methods/constants/help without native calls', helpOut.slice(-360));

      var modeSel0 = d.getElementById('kaslrMode');
      check(!!modeSel0 && modeSel0.value === 'lzfse' &&
            modeSel0.options.length === 2 &&
            modeSel0.options[0].textContent === 'LZFSE (CVE-2026-132470)' &&
            modeSel0.options[0].selected === true &&
            modeSel0.options[1].textContent === 'LZBITMAP (CVE-2026-113910)' &&
            /type 11/.test(d.getElementById('kaslrModeDesc').textContent) &&
            /58-byte/.test(d.getElementById('kaslrModeDesc').textContent),
            'Kernel lab dropdown defaults to LZFSE with both full CVE labels');
      d.getElementById('kaslrOne').click();
      await sleep(60);
      var oneCall = window.__kaslrCalls[window.__kaslrCalls.length - 1];
      var oOut = d.getElementById('kaslrOut').textContent;
      check(oneCall && oneCall.m === 'one' && oneCall.args[0] &&
            oneCall.args[0].unlink === true && oneCall.args[0].returnBytes === true &&
            oneCall.args[0].mode === 'lzfse' &&
            /sys\\.kaslr\\.one => ok=true/.test(oOut) &&
            /nonzero=500/.test(oOut) && /foreign=1234/.test(oOut) &&
            /chainPages=1/.test(oOut) && /chainBest=4/.test(oOut) &&
            /kptrCount=3/.test(oOut) && /frameRecords=1/.test(oOut) &&
            /stackPages=1/.test(oOut) && /bandLos=3/.test(oOut) &&
            /leaked preview @0x0/.test(oOut) && /\\|/.test(oOut) &&
            /rets=\\[0x4f6434cc, 0x4ef59804\\]/.test(oOut),
            'Run one leak sample calls kaslr.one({unlink,returnBytes}) and renders stats + safe preview',
            oOut.slice(-500));
      check(d.getElementById('kaslrStatSamples').textContent === '1' &&
            d.getElementById('kaslrStatNonzero').textContent === '500' &&
            d.getElementById('kaslrStatForeign').textContent === '1234' &&
            d.getElementById('kaslrStatChainPages').textContent === '1' &&
            d.getElementById('kaslrStatChainBest').textContent === '4' &&
            d.getElementById('kaslrStatKptr').textContent === '3' &&
            d.getElementById('kaslrStatFrameRecords').textContent === '1' &&
            d.getElementById('kaslrStatStackPages').textContent === '1' &&
            d.getElementById('kaslrStatBandLos').textContent === '3',
            'one-sample stats boxes update with nonzero/foreign/chainPages/chainBest/kptrCount/frameRecords/stackPages/bandLos');
      check(d.getElementById('kaslrSlideVal').textContent === '0x44228000' &&
            d.getElementById('wKaslr').textContent === '0x44228000',
            'leak sample does not overwrite the memory-only global slide');

      check(typeof iw.kaslrVoter === 'undefined' && typeof iw.kaslrHunt === 'undefined' &&
            typeof iw.KASLR_SLIDE_DATA === 'undefined',
            'single leak sample works without removed voter/hunt globals or candidate data');

      var callsBeforeOpen = window.__kaslrCalls.length;
      d.getElementById('kaslrOpenSession').click();
      await sleep(50);
      check(window.__kaslrCalls.slice(callsBeforeOpen).some(function (c) { return c.m === 'openSession'; }) &&
            /session open: path=\\/private\\/var\\/mobile\\/Containers\\/Data\\/PluginKitPlugin\\/AAAA\\/tmp\\/ncksess_X · fd=7/.test(d.getElementById('kaslrOut').textContent) &&
            /ncksess_X/.test(d.getElementById('kaslrSessionInfo').textContent) &&
            /fd 7/.test(d.getElementById('kaslrSessionInfo').textContent) &&
            /65536 B/.test(d.getElementById('kaslrSessionInfo').textContent) &&
            d.getElementById('kaslrSampleSession').disabled === false &&
            d.getElementById('kaslrCloseSession').disabled === false,
            'Open session shows temp file path/fd/size and enables session buttons',
            d.getElementById('kaslrSessionInfo').textContent);
      var callsBeforeSessSample = window.__kaslrCalls.length;
      d.getElementById('kaslrSampleSession').click();
      await sleep(80);
      var sessSampleCalls = window.__kaslrCalls.slice(callsBeforeSessSample);
      check(sessSampleCalls.some(function (c) { return c.m === 'sampleOn'; }) &&
            /sys\\.kaslr\\.sampleOn => ok=true/.test(d.getElementById('kaslrOut').textContent) &&
            /leaked preview @0x0/.test(d.getElementById('kaslrOut').textContent),
            'Sample open session calls sampleOn and renders stats/preview');
      d.getElementById('kaslrCloseSession').click();
      await sleep(50);
      var closeCalls = window.__kaslrCalls.slice(-4).map(function (c) { return c.m; });
      check(closeCalls.indexOf('sessClose') >= 0 && closeCalls.indexOf('sessUnlink') >= 0 &&
            /close: ok=true/.test(d.getElementById('kaslrOut').textContent) &&
            /unlink: ok=true/.test(d.getElementById('kaslrOut').textContent) &&
            d.getElementById('kaslrSessionInfo').textContent.indexOf('none') === 0 &&
            d.getElementById('kaslrSampleSession').disabled === true &&
            d.getElementById('kaslrCloseSession').disabled === true,
            'Close session closes/unlinks and clears session UI', closeCalls.join(','));
      var wordSnap1 = iw.__halfState.kaslr.words();
      check(wordSnap1.wordCount === 2 && wordSnap1.chainCount === 1 && wordSnap1.samples === 2,
            'Manual one + sampleOn chainDetails/links collected in memory (2 unique words, 1 chain, 2 samples)',
            JSON.stringify(wordSnap1));

      var modeSel = d.getElementById('kaslrMode');
      modeSel.value = 'lzbitmap';
      modeSel.dispatchEvent(new iw.Event('change'));
      await sleep(40);
      check(/decmpfs bug selected: LZBITMAP/.test(d.getElementById('kaslrOut').textContent) &&
            /CVE-2026-113910/.test(d.getElementById('kaslrOut').textContent) &&
            /type 13/.test(d.getElementById('kaslrModeDesc').textContent) &&
            /370-byte/.test(d.getElementById('kaslrModeDesc').textContent),
            'changing the Bug/decoder dropdown updates mode description without auto-running a sample');
      var callsBeforeLb = window.__kaslrCalls.length;
      d.getElementById('kaslrOne').click();
      await sleep(70);
      var lbCall = window.__kaslrCalls[window.__kaslrCalls.length - 1];
      var lbOut = d.getElementById('kaslrOut').textContent;
      check(window.__kaslrCalls.length === callsBeforeLb + 1 &&
            lbCall && lbCall.m === 'one' && lbCall.args[0] &&
            lbCall.args[0].mode === 'lzbitmap' &&
            /mode=lzbitmap/.test(lbOut) && /CVE-2026-113910/.test(lbOut) &&
            /size=370/.test(lbOut) && /type=13/.test(lbOut),
            'LZBITMAP selection passes mode to kaslr.one and reports 370-byte type-13 sample',
            lbOut.slice(-400));
      modeSel.value = 'lzfse';
      modeSel.dispatchEvent(new iw.Event('change'));

      var callsBeforeCleanup = window.__kaslrCalls.length;
      d.getElementById('kaslrCleanup').click();
      await sleep(80);
      var cleanupCalls = window.__kaslrCalls.slice(callsBeforeCleanup);
      var truncs = cleanupCalls.filter(function (c) { return c.m === 'truncatePath'; });
      check(truncs.length === 1 && /ncpress_big$/.test(truncs[0].args[0]) &&
            truncs[0].args[1] === 1 &&
            /cleanup done: swept=1\\/1/.test(d.getElementById('kaslrOut').textContent) &&
            /kept<=1MiB=1/.test(d.getElementById('kaslrOut').textContent) &&
            /bfree=20400000/.test(d.getElementById('kaslrOut').textContent),
            'Truncate pressure/temp files sweeps only >1 MiB pressure files to 1 byte',
            d.getElementById('kaslrOut').textContent.slice(-300));

      var savedKaslr = window.sys.kaslr;
      delete window.sys.kaslr;
      iw.__halfState.kaslr.refresh();
      await sleep(40);
      var callsMissing = window.__kaslrCalls.length;
      check(d.getElementById('kaslrBadge').textContent === 'NO KASLR' &&
            /\\boff\\b/.test(d.getElementById('kaslrBadge').className) &&
            /native-call\\/sys_extras\\.js/.test(d.getElementById('kaslrStatus').textContent) &&
            d.getElementById('kaslrGates').disabled === true &&
            d.getElementById('kaslrContainer').disabled === true &&
            d.getElementById('kaslrOne').disabled === true &&
            d.getElementById('kaslrOpenSession').disabled === true &&
            d.getElementById('kaslrCleanup').disabled === true &&
            host.kaslrStatus().available === false,
            'missing sys.kaslr shows NO KASLR and disables native actions',
            d.getElementById('kaslrStatus').textContent);
      d.getElementById('kaslrGates').click();
      await sleep(20);
      check(window.__kaslrCalls.length === callsMissing,
            'disabled KASLR buttons do not invoke native calls');
      window.sys.kaslr = savedKaslr;
      iw.__halfState.kaslr.refresh();
      await sleep(40);
      check(d.getElementById('kaslrBadge').textContent === 'LIVE' &&
            d.getElementById('kaslrOne').disabled === false,
            'status refresh recovers after sys.kaslr returns');

      /* Derive KASLR slide UI is HTML-commented out for now; code kept for later. */
      check(!d.getElementById('kaslrDerive') && !d.getElementById('kaslrDeriveSec') &&
            !d.getElementById('kaslrWordsStatus') && !d.getElementById('kaslrWordsClear') &&
            !d.getElementById('kaslrDeriveResult') &&
            typeof iw.doKaslrDerive === 'function' &&
            typeof iw.kaslrCollectFreshReturns === 'function' &&
            typeof iw.kaslrFreshHuntCfg === 'function' &&
            typeof iw.__halfState.kaslr.derive === 'function' &&
            typeof iw.KASLR_SLIDE_DATA === 'undefined' &&
            !d.querySelector('script[src*="kaslr_slide_data"]'),
            'Derive KASLR slide section is HTML-commented out in the rendered Kernel lab; derive/hunt wiring remains in source and candidate data stays lazy');

      check(typeof iw.kaslrVoter === 'undefined' && typeof iw.kaslrHunt === 'undefined' &&
            !iw.__halfState.kaslr.voter && !iw.__halfState.kaslr.hunt &&
            !d.getElementById('kaslrVoteSec') && !d.getElementById('kaslrHunt'),
            'removed voter/hunt API and UI are absent after leak/session/diagnostics');

      d.getElementById('appBack').click();
      await sleep(470);
      check(iw.__halfState.activeApp() == null &&
            d.getElementById('appView').getAttribute('aria-hidden') === 'true',
            'Kernel back button returns Home in hosted mode');
      var gridBtn = null;
      for (var gw = 0; gw < 100 && !(gridBtn = d.querySelector('#appGrid [data-app="kernel"]')); gw++) await sleep(50);
      if (!gridBtn) throw new Error('kernel grid button missing');
      gridBtn.click();
      await sleep(350);
      d.getElementById('appHomeIndicator').click();
      await sleep(470);
      check(iw.__halfState.activeApp() == null &&
            d.getElementById('appView').getAttribute('aria-hidden') === 'true',
            'Kernel home indicator returns Home in hosted mode');

      out.ok = out.errors.length === 0;
    } catch (e) { out.errors.push(String(e && (e.stack || e.message) || e)); }
    var el = document.createElement('div'); el.id = 'hb-result';
    el.textContent = 'HBRESULT ' + JSON.stringify(out); document.body.appendChild(el);
  })();
})();
</script></body></html>`;
}

function demoHarness() {
  return `<!doctype html><html><head><meta charset="utf-8"><title>hb kernel demo</title></head>
<body style="margin:0;background:#222">
<iframe id="hb" src="/tools/halfboard.html" style="width:390px;height:844px;border:0" title="halfboard"></iframe>
<script>
(function () {
  var out = { ok: false, checks: [], errors: [] };
  function check(c, n, d) { out.checks.push({ ok: !!c, name: n, detail: d == null ? '' : String(d) }); }
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  var AIR_CHAIN_RETS = [
    "0x3e934ad8", "0x3e9340f8", "0x3eaa56ac", "0x3e93eca8", "0x3e93d744",
    "0x3c19e150", "0x3c1a0614", "0x3ede5f0c", "0x3efaa79c", "0x3ea99cc8",
    "0x3e88f5bc"
  ];
  var f = document.getElementById('hb');
  f.addEventListener('load', function () {
    (async function () {
      try {
        var iw = f.contentWindow, d = iw.document;
        iw.addEventListener('error', function (e) { out.errors.push('iframe error: ' + (e.message || e.error)); });
        iw.addEventListener('unhandledrejection', function (e) { out.errors.push('iframe rejection: ' + e.reason); });
        for (var i = 0; i < 100 && !iw.__halfState; i++) await sleep(50);
        await sleep(150);
        check(d.getElementById('wS').textContent === '—' &&
              d.getElementById('wKaslr').textContent === '—' &&
              !d.getElementById('wSlots') && !d.getElementById('wBad') &&
              iw.kaslrSlide == null,
              'demo widget starts with DSC em dash (no previous-boot 0x1f258000) and KASLR em dash');
        var demoGridIds = Array.from(d.querySelectorAll('#appGrid .app')).map(function (b) { return b.getAttribute('data-app'); });
        check(demoGridIds.length === 9 && demoGridIds[8] === 'kernel' &&
              d.querySelector('#appGrid [data-app="kernel"]').querySelector('.label').textContent === 'Kernel' &&
              !!d.querySelector('#appGrid [data-app="kernel"] .icon-kernel'),
              'demo home grid shows Kernel app after existing 8 apps', demoGridIds.join(','));
        var gridBtn = d.querySelector('#appGrid [data-app="kernel"]');
        if (!gridBtn) throw new Error('kernel grid button missing');
        gridBtn.click();
        await sleep(350);
        check(d.getElementById('appTitle').textContent === 'Kernel' &&
              d.getElementById('appView').getAttribute('aria-hidden') === 'false',
              'demo Kernel app opens with title');
        check(d.getElementById('kaslrBadge').textContent === 'DEMO' &&
              /synthetic/i.test(d.getElementById('kaslrStatus').textContent) &&
              /no device calls/i.test(d.getElementById('kaslrStatus').textContent) &&
              d.getElementById('kaslrDsc').textContent === '—' &&
              d.getElementById('kaslrSlideVal').textContent === '—' &&
              d.getElementById('kaslrOne').disabled === false &&
              !d.getElementById('kaslrHunt') && !d.getElementById('kaslrRefresh') &&
              d.getElementById('kaslrGates').disabled === false &&
              !d.getElementById('kaslrCalc'),
              'demo Kernel lab is DEMO/synthetic with single leak control and KASLR em dash',
              d.getElementById('kaslrStatus').textContent);
        await sleep(1200);
        check(d.getElementById('kaslrStatSamples').textContent === '—' &&
              /nothing called yet/.test(d.getElementById('kaslrOut').textContent) &&
              iw.kaslrSlide == null,
              'demo Kernel lab does not auto-run on load');
        check(typeof iw.kaslrVoter === 'undefined' && typeof iw.kaslrHunt === 'undefined' &&
              !d.getElementById('kaslrVoteSec') &&
              /256 GiB/.test(d.getElementById('kaslrDiskText').textContent) &&
              /demo/.test(d.getElementById('kaslrDiskText').textContent),
              'demo has no voter/hunt globals and shows synthetic disk usage');
        d.getElementById('kaslrGates').click();
        await sleep(30);
        check(/DEMO sys\\.kaslr\\.gates\\(\\) => ok=true/.test(d.getElementById('kaslrOut').textContent) &&
              /gate mkstempDprotected: ok=true/.test(d.getElementById('kaslrOut').textContent),
              'demo Gates / status shows synthetic gates without device calls');
        d.getElementById('kaslrContainer').click();
        await sleep(30);
        check(/DEMO sys\\.kaslr\\.containerPath\\(\\) => root=/.test(d.getElementById('kaslrOut').textContent) &&
              /PluginKitPlugin/.test(d.getElementById('kaslrContainerPath').textContent) &&
              /\\/tmp$/.test(d.getElementById('kaslrTmpPath').textContent),
              'demo Container / temp path shows synthetic container and tmp paths');
        d.getElementById('kaslrOne').click();
        await sleep(80);
        var o = d.getElementById('kaslrOut').textContent;
        check(/DEMO sys\\.kaslr\\.one => ok=true/.test(o) &&
              /nonzero=/.test(o) && /foreign=/.test(o) && /chainPages=/.test(o) &&
              /chainBest=/.test(o) && /kptrCount=/.test(o) &&
              /frameRecords=/.test(o) && /stackPages=/.test(o) && /bandLos=/.test(o) &&
              /leaked preview @0x0/.test(o) && /DEMO RESULT/.test(o) &&
              /no B2\\/device calls/.test(o),
              'demo Run one leak sample renders synthetic stats + safe hex preview', o.slice(-500));
        check(d.getElementById('kaslrStatSamples').textContent === '1' &&
              d.getElementById('kaslrStatForeign').textContent !== '—' &&
              d.getElementById('kaslrStatFrameRecords').textContent !== '—' &&
              d.getElementById('kaslrStatStackPages').textContent !== '—' &&
              d.getElementById('kaslrStatBandLos').textContent !== '—' &&
              d.getElementById('kaslrSlideVal').textContent === '—' &&
              iw.kaslrSlide == null,
              'demo one-sample stats boxes update; no slide auto-stored');
        var dMode = d.getElementById('kaslrMode');
        check(!!dMode && dMode.value === 'lzfse' && dMode.options.length === 2 &&
              dMode.options[0].textContent === 'LZFSE (CVE-2026-132470)' &&
              dMode.options[1].textContent === 'LZBITMAP (CVE-2026-113910)',
              'demo Kernel lab has the default LZFSE dropdown with both full CVEs');
        dMode.value = 'lzbitmap';
        dMode.dispatchEvent(new iw.Event('change'));
        await sleep(30);
        d.getElementById('kaslrOne').click();
        await sleep(80);
        var oLb = d.getElementById('kaslrOut').textContent;
        check(/DEMO sys\.kaslr\.one => ok=true/.test(oLb) &&
              /mode=lzbitmap/.test(oLb) && /plain=0/.test(oLb) &&
              /size=370/.test(oLb) && /type=13/.test(oLb) &&
              /CVE-2026-113910/.test(oLb) &&
              /leaked preview @0x0/.test(oLb) && /DEMO RESULT/.test(oLb),
              'demo LZBITMAP draw reports 370-byte type-13 sample, mode/plain/cve',
              oLb.slice(-500));
        dMode.value = 'lzfse';
        dMode.dispatchEvent(new iw.Event('change'));
        check(!d.getElementById('kaslrDerive') && !d.getElementById('kaslrWordsStatus') &&
              !d.getElementById('kaslrDeriveSec') &&
              typeof iw.doKaslrDerive === 'function' &&
              typeof iw.kaslrCollectFreshReturns === 'function' &&
              typeof iw.KASLR_SLIDE_DATA === 'undefined' &&
              !d.querySelector('script[src*="kaslr_slide_data"]'),
              'demo Derive UI is HTML-commented out; wiring remains and candidate data not loaded on open');
        iw.__kasAllWords = [0x4f6434cc, 0x4ef59804];
        iw.__halfState.kaslr.refresh();
        await sleep(40);
        check(iw.__halfState.kaslr.words().wordCount === 2,
              'demo collector reads window.__kasAllWords in memory and shows count',
              JSON.stringify(iw.__halfState.kaslr.words()));
        var demoDeriveRes = await iw.__halfState.kaslr.derive();
        check(demoDeriveRes === null &&
              typeof iw.KASLR_SLIDE_DATA === 'undefined' &&
              !d.querySelector('script[src*="kaslr_slide_data"]') &&
              iw.kaslrSlide == null,
              'demo Derive refuses without live hosted hold baseline and never loads candidate data');
        iw.__halfState.kaslr.clearWords();
        await sleep(30);
        check(iw.__halfState.kaslr.words().wordCount === 0,
              'demo Clear collected words resets memory-only count',
              JSON.stringify(iw.__halfState.kaslr.words()));
        d.getElementById('kaslrOpenSession').click();
        await sleep(40);
        check(/DEMO session open/.test(d.getElementById('kaslrOut').textContent) &&
              /ncksess_demo_/.test(d.getElementById('kaslrSessionInfo').textContent) &&
              d.getElementById('kaslrSampleSession').disabled === false &&
              d.getElementById('kaslrCloseSession').disabled === false,
              'demo Open session shows synthetic session path/fd');
        d.getElementById('kaslrSampleSession').click();
        await sleep(80);
        check(/DEMO sys\\.kaslr\\.sampleOn => ok=true/.test(d.getElementById('kaslrOut').textContent) &&
              /leaked preview @0x0/.test(d.getElementById('kaslrOut').textContent),
              'demo Sample open session renders synthetic stats/preview');
        d.getElementById('kaslrCloseSession').click();
        await sleep(40);
        check(/close: ok=true/.test(d.getElementById('kaslrOut').textContent) &&
              /unlink: ok=true/.test(d.getElementById('kaslrOut').textContent) &&
              d.getElementById('kaslrSessionInfo').textContent.indexOf('none') === 0,
              'demo Close session closes/unlinks and clears session UI');
        d.getElementById('kaslrCleanup').click();
        await sleep(30);
        check(/DEMO cleanup/.test(d.getElementById('kaslrOut').textContent) &&
              /swept=0/.test(d.getElementById('kaslrOut').textContent),
              'demo Truncate pressure/temp files reports synthetic cleanup');
        d.getElementById('kaslrHoldErrno').click();
        await sleep(30);
        check(/DEMO hold \\/ errno/.test(d.getElementById('kaslrOut').textContent) &&
              /demo · no held page/.test(d.getElementById('kaslrHoldState').textContent),
              'demo Hold / errno reports demo state');
        d.getElementById('kaslrHelp').click();
        await sleep(30);
        check(/methods \\(\\d+\\)/.test(d.getElementById('kaslrOut').textContent) &&
              /console snippets/.test(d.getElementById('kaslrOut').textContent) &&
              /Full primitives remain available/.test(d.getElementById('kaslrOut').textContent),
              'demo Primitives help logs full console cheat sheet');
        iw.setKaslrSlide({ v: 1, slide: 0x44228000, votes: 7, demo: true, dsc: '0x1f258000' });
        await sleep(40);
        check(d.getElementById('kaslrSlideVal').textContent === '0x44228000' &&
              d.getElementById('wKaslr').textContent === '0x44228000' &&
              /demo data/.test(d.getElementById('kaslrSlideMeta').textContent) &&
              /7 votes/.test(d.getElementById('kaslrSlideMeta').textContent),
              'demo setKaslrSlide updates panel + widget immediately',
              d.getElementById('kaslrSlideMeta').textContent);
        iw.setKaslrSlide({
          slide: 0x33d48000, votes: 9, runnerUpVotes: 5, runnerUpSlide: 0x34ae8000,
          wordCount: 11, chainCount: 1
        });
        await sleep(30);
        var demoPub = iw.kaslrSlide;
        check(demoPub && typeof demoPub.slide === 'number' && demoPub.slide === 0x33d48000 &&
              demoPub.votes === 9 && demoPub.runnerUpVotes === 5 &&
              demoPub.runnerUpSlide === 0x34ae8000 && demoPub.wordCount === 11 &&
              demoPub.chainCount === 1 && !Object.prototype.hasOwnProperty.call(demoPub, 'dsc') &&
              d.getElementById('kaslrSlideVal').textContent === '0x33d48000' &&
              /9 votes/.test(d.getElementById('kaslrSlideMeta').textContent) &&
              /runner-up 5 \\(0x34ae8000\\)/.test(d.getElementById('kaslrSlideMeta').textContent),
              'demo agent-style setKaslrSlide publishes 0x33d48000 (9 vs 5, numeric slide, no dsc)',
              JSON.stringify(demoPub));
        d.getElementById('appBack').click();
        await sleep(470);
        check(iw.__halfState.activeApp() == null &&
              d.getElementById('appView').getAttribute('aria-hidden') === 'true',
              'demo Kernel back button returns Home');
        var gridBtn2 = d.querySelector('#appGrid [data-app="kernel"]');
        if (!gridBtn2) throw new Error('kernel grid button missing after back');
        gridBtn2.click();
        await sleep(350);
        d.getElementById('appHomeIndicator').click();
        await sleep(470);
        check(iw.__halfState.activeApp() == null &&
              d.getElementById('appView').getAttribute('aria-hidden') === 'true',
              'demo Kernel home indicator returns Home');
        out.ok = out.errors.length === 0;
      } catch (e) { out.errors.push(String(e && (e.stack || e.message) || e)); }
      var el = document.createElement('div'); el.id = 'hb-result';
      el.textContent = 'HBRESULT ' + JSON.stringify(out); document.body.appendChild(el);
    })();
  });
})();
</script></body></html>`;
}

function run(url) {
  return new Promise(function (resolve) {
    const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-kaslr-'));
    const args = [
      '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
      '--enable-logging=stderr', '--log-level=0', '--user-data-dir=' + profile,
      '--window-size=980,1741', '--virtual-time-budget=60000', '--dump-dom', url
    ];
    const p = spawn(CHROME, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '';
    p.stdout.on('data', function (d) { out += d; });
    p.stderr.on('data', function (d) { err += d; });
    p.on('close', function (code) {
      try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {}
      const m = /HBRESULT (\{[\s\S]*?\})<\/div>/.exec(out) || /HBRESULT (\{[\s\S]*?\})/.exec(out);
      if (!m) resolve({ parseError: 'no HBRESULT (rc=' + code + ') stderr=' + err.slice(-1500) });
      else {
        try {
          const txt = m[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>');
          resolve({ rep: JSON.parse(txt), stderr: err });
        } catch (e) { resolve({ parseError: 'bad HBRESULT json: ' + e + ' ' + m[1].slice(0, 400) }); }
      }
    });
  });
}

(async function main() {
  const server = http.createServer(function (req, res) {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/tools/halfboard.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(HB); return;
    }
    if (u.pathname === '/tools/halfboard_inject.js') {
      res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
      res.end(INJ); return;
    }
    if (u.pathname === '/tools/kaslr_slide_data.js' || u.pathname === '/kaslr_slide_data.js') {
      res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
      res.end(DATA_JS); return;
    }
    if (u.pathname === '/tools/kaslr_fresh_exp.js') {
      res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
      res.end(MOCK_FRESH_JS); return;
    }
    if (u.pathname === '/status') {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ boot_mode: 'good', boot: '✅ GOOD (no-automation gates)',
        boot_session: '7CC39B4A-B893-4715-863D-12056D1C27FE',
        recovery: 'none', doc: 'LANDED', run_verdict: 'READY' })); return;
    }
    if (u.pathname === '/hosted.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(hostedHarness()); return;
    }
    if (u.pathname === '/demo.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(demoHarness()); return;
    }
    res.writeHead(404); res.end('not found');
  });
  await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
  const port = server.address().port;
  async function runSuite(pathname, label) {
    const res = await run('http://127.0.0.1:' + port + pathname);
    console.log('-- ' + label + ' --');
    if (res.parseError) {
      fail++;
      console.log('FAIL ' + res.parseError);
    } else {
      for (const c of res.rep.checks || []) ok(c.ok, c.name, c.detail);
      for (const e of res.rep.errors || []) { fail++; console.log('FAIL harness error: ' + e); }
      if (!res.rep.ok && !(res.rep.errors || []).length) { fail++; console.log('FAIL rep.ok=false'); }
      const consoleErr = (res.stderr || '').split('\n').filter(function (l) {
        return /CONSOLE|Uncaught|TypeError|ReferenceError|SyntaxError/i.test(l);
      });
      if (consoleErr.length) console.log('STDERR console lines:\n' + consoleErr.slice(0, 12).join('\n'));
    }
  }
  await runSuite('/hosted.html', 'hosted decmpfs leak lab + global slide + primitives');
  await runSuite('/demo.html', 'standalone demo decmpfs leak lab');
  server.close();
  console.log('test_kaslr_ui: ' + (pass + fail) + ' checks, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
})();
