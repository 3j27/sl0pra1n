#!/usr/bin/env python3
"""vphone_kaslr_matrix.py -- focused Guava matrix for fresh-file draws and
E-A ordering (follow-up to c65e4cf / research/VPHONE-KASLR-TESTBED.md).

Runs only against Guava via tools/vphone_kaslr_testbed.py Runner; never touches
Air, never reboots/kills the VM.  Each experiment gets a fresh Safari page and
its own export/status JSON.  Pressure files are truncated after every
experiment and the private server/lock/Safari tabs are cleaned up at the end.

Usage:
  python3 tools/vphone_kaslr_matrix.py --run vkm1 --out tmp/vphone-kaslr-testbed/matrix1
  python3 tools/vphone_kaslr_matrix.py --run vkm1 --out tmp/vphone-kaslr-testbed/matrix1 \
      --only fresh0_a,eA_T150_noprime
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, REPO)
import vphone_kaslr_testbed as TB  # noqa: E402

PREFIX = "vkgf"
BASE = {
    "fastFresh": True,
    "expectedS": "0x0",
    "prefix": PREFIX,
    "keepPressure": True,
    "keepDirty": True,
    "captureHex": True,
    "captureMax": 3,
    "captureKptr": 8,
    "cleanKptrAlert": 4,
    "pressureBufMB": 8,
}


def cfg(**kw):
    c = dict(BASE)
    c.update(kw)
    return c


def experiments():
    fresh0 = cfg(mode="fresh", maxSamples=120, paceMs=100, pressureCalls=0,
                 workers=0, stopOnChain=False, captureMax=2)
    churn = cfg(mode="fresh", maxSamples=220, paceMs=150, pressureCalls=18,
                workers=120, workerIdleMs=1500, waitAfterChurnMs=6000,
                stopOnChain=False)
    reuse = cfg(mode="reuse", maxSamples=220, paceMs=150, pressureCalls=18,
                workers=120, workerIdleMs=1500, waitAfterChurnMs=6000,
                stopOnChain=False)
    evict = cfg(mode="fresh", maxSamples=120, paceMs=100, pressureCalls=0,
                workers=0, truncateDraw=True, stopOnChain=False, captureMax=2)
    eA = cfg(mode="eA", primePresses=0, workers=120, workerIdleMs=2000,
             maxSamples=400, paceMs=150, drawMs=90000,
             eAPressMB=8, eAPressCalls=8, stopOnChain=True)
    delay150 = cfg(mode="fresh", maxSamples=120, paceMs=100, pressureCalls=0,
                   workers=0, stopOnChain=False, captureMax=2,
                   preDelayMs=150000)
    eA2 = cfg(mode="eA", primePresses=0, workers=120, workerIdleMs=2000,
              maxSamples=400, paceMs=150, drawMs=90000,
              eAPressMB=8, eAPressCalls=2, stopOnChain=True, decayMs=150000)
    inter = cfg(mode="interleaved", primePresses=0, maxSamples=300, paceMs=150,
                drawMs=90000, interleaveEvery=50, interleaveWorkers=120,
                interleaveIdleMs=2000, interleaveWaitMs=0,
                interleavePressMB=8, interleavePressCalls=2,
                interleaveInitialPressMB=8, interleaveInitialPressCalls=8,
                stopOnChain=True)
    out = [
        {"name": "fresh0_a", "cfg": fresh0},
        {"name": "fresh0_b", "cfg": fresh0},
        {"name": "fresh_churn_a", "cfg": churn},
        {"name": "fresh_churn_b", "cfg": churn},
        {"name": "reuse_churn", "cfg": reuse},
        {"name": "fresh_evict", "cfg": evict},
        {"name": "eA_T150_noprime", "cfg": dict(eA, decayMs=150000)},
        {"name": "eA_T210_noprime", "cfg": dict(eA, decayMs=210000)},
        {"name": "interleaved", "cfg": inter},
        {"name": "fresh_delay150", "cfg": delay150},
        {"name": "eA_T150_press2", "cfg": eA2},
    ]
    return out


def harness_timeout(c):
    if c.get("mode") == "eA":
        return int(c.get("decayMs", 90000) / 1000.0) + 180
    if c.get("mode") == "interleaved":
        return 240
    if c.get("mode") in ("fresh", "reuse"):
        base = 180 if (c.get("workers") or c.get("pressureCalls")) else 90
        return base + int(c.get("preDelayMs", 0) / 1000.0)
    return 240


def wait_experiment(r, label, c, outdir):
    """Poll __vkg.status(), log richer per-poll data, enforce guards, export."""
    timeout = harness_timeout(c)
    t0 = time.time()
    last = None
    fp_max = 0.0
    fp_end = 0.0
    bf_min = None
    polls = 0
    while time.time() - t0 < timeout:
        st = r.eval_json("JSON.stringify(window.__vkg ? window.__vkg.status() : null)",
                         timeout=30, label=label + "-status")
        if isinstance(st, dict):
            last = st
            polls += 1
            wci = TB.wc_info()
            fps = [x.get("fp_mb") or 0 for x in wci]
            maxfp = max(fps or [0])
            fp_max = max(fp_max, maxfp)
            fp_end = maxfp
            bfg = (st.get("bfree") or {}).get("bfreeGiB")
            if bfg is not None:
                bf_min = bfg if bf_min is None else min(bf_min, bfg)
            r.log("STATUS %s t=%.0fs phase=%s samples=%s ok=%s fail=%s kptrMax=%s cleanMax=%s chains=%s best=%s pairs=%s distinct=%s dup=%s fast=%s trunc=%s words=%s bf=%s stop=%s hostfp=%.0fMB tKill=%s tPressEnd=%s" % (
                label, time.time() - t0, st.get("phase"), st.get("samples"),
                st.get("ok"), st.get("fail"), st.get("kptrMax"),
                st.get("cleanKptrMax"), st.get("chainPages"),
                st.get("chainBest"), st.get("framePairs"), st.get("distinct"),
                st.get("dup"), st.get("fastDraws"), st.get("truncatedDraws"),
                st.get("wordsLen"), bfg, st.get("stopReason"), maxfp,
                st.get("tSinceKill"), st.get("tSincePressEnd")))
            if st.get("running") and (maxfp > 1800 or (bfg is not None and bfg < 8)):
                r.log("STATUS %s GUARD stopNow hostfp=%.0f bf=%s" % (label, maxfp, bfg))
                r.eval("window.__vkg && window.__vkg.stopNow('guard-fp-or-disk')",
                       timeout=30, label=label + "-stop")
            if not st.get("running"):
                data = r.eval_json("JSON.stringify(window.__vkg.exportData())",
                                   timeout=60, label=label + "-export")
                if isinstance(data, dict):
                    snap = []
                    for i in range(len(data.get("snapHexLens") or [])):
                        ok, hx = r.eval("window.__vkg.snapHex[%d] || ''" % i,
                                        timeout=30, label=label + "-snap%d" % i)
                        if ok:
                            snap.append(hx)
                    data["snapHex"] = snap
                    r.save_json(label + "-export.json", data)
                r.save_json(label + "-status.json", st)
                meta = {
                    "hostfpMaxMB": round(fp_max, 1),
                    "hostfpEndMB": round(fp_end, 1),
                    "bfreeMinGiB": bf_min,
                    "polls": polls,
                    "wallSec": round(time.time() - t0, 1),
                }
                return data, meta
        else:
            r.log("STATUS %s null (page lost?)" % label)
            return None, {"hostfpMaxMB": round(fp_max, 1), "polls": polls,
                          "wallSec": round(time.time() - t0, 1)}
        time.sleep(5 if c.get("mode") == "eA" else 3)
    r.log("HARNESS TIMEOUT %s last=%s" % (label, json.dumps(last)[:500] if last else None))
    return None, {"hostfpMaxMB": round(fp_max, 1), "polls": polls,
                  "wallSec": round(time.time() - t0, 1), "timeout": True}


def summarize(name, c, data, meta, cleanup_body, baseline_boot):
    if not isinstance(data, dict):
        return {"name": name, "cfg": c, "data": None, "meta": meta,
                "cleanup": cleanup_body}
    hits = []
    for h in data.get("hits") or []:
        hits.append(h)
    chain_details = data.get("chainDetails") or []
    return {
        "name": name,
        "cfg": c,
        "mode": data.get("mode"),
        "samples": data.get("samples"),
        "ok": data.get("ok"),
        "fail": data.get("fail"),
        "stop": data.get("stop"),
        "elapsedMs": data.get("elapsedMs"),
        "kptrMax": data.get("kptrMax"),
        "cleanKptrMax": data.get("cleanKptrMax"),
        "cleanKptrSum": data.get("cleanKptrSum"),
        "chainPages": data.get("chainPages"),
        "chainBest": data.get("chainBest"),
        "framePairs": data.get("framePairs"),
        "distinctCount": data.get("distinctCount"),
        "dupDraws": data.get("dupDraws"),
        "fastDraws": data.get("fastDraws"),
        "fastCalibrations": data.get("fastCalibrations"),
        "fastFallbacks": data.get("fastFallbacks"),
        "truncatedDraws": data.get("truncatedDraws"),
        "truncateErrs": data.get("truncateErrs"),
        "foreign": data.get("foreign"),
        "pressureCalls": data.get("pressureCalls"),
        "pressureBytes": data.get("pressureBytes"),
        "workers": data.get("workers"),
        "interleaveEvents": data.get("interleaveEvents"),
        "eAPress": data.get("eAPress"),
        "tKill": data.get("tKill"),
        "tPressEnd": data.get("tPressEnd"),
        "hits": hits,
        "chainDetails": chain_details,
        "pressLogSummary": [
            {"kind": p.get("kind"), "calls": p.get("calls"), "mb": p.get("mb"),
             "size": p.get("size"), "t_sinceKill": p.get("t_sinceKill")}
            for p in (data.get("pressLog") or [])
        ],
        "pulseLog": data.get("pulseLog"),
        "sweepResult": data.get("sweepResult"),
        "holdCheck": data.get("holdCheck"),
        "meta": meta,
        "cleanup": cleanup_body,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="vkm1")
    ap.add_argument("--out", default=os.path.join(REPO, "tmp", "vphone-kaslr-testbed", "matrix1"))
    ap.add_argument("--only", default="")
    ap.add_argument("--skip-eA", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    r = TB.Runner(a.run, a.out)
    exps = experiments()
    if a.only:
        want = set(x.strip() for x in a.only.split(",") if x.strip())
        exps = [e for e in exps if e["name"] in want]
    if a.skip_eA:
        exps = [e for e in exps if not e["name"].startswith("eA_")]
    results = []
    boot0 = None
    cr0 = []
    try:
        info0 = TB.rpc("device.info", {})
        boot0 = info0.get("boot_session_uuid") if isinstance(info0, dict) else None
        r.log("MATRIX START run=%s boot=%s ios=%s model=%s exps=%s" % (
            a.run, boot0, (info0 or {}).get("ios_version"),
            (info0 or {}).get("model"), [e["name"] for e in exps]))
        r.log("BASELINE pressure=%s wc=%s" % (json.dumps(TB.pressure()), json.dumps(TB.wc_info())))
        cr0 = TB.crash_names()
        r.log("BASELINE crashes=%d" % len(cr0))
        r.deploy()
        r.acquire_lock()
        for exp in exps:
            name = exp["name"]
            c = exp["cfg"]
            r.log("EXP %s cfg=%s" % (name, json.dumps(c, sort_keys=True)))
            page_id = r.new_page()
            r.log("PAGE %s page=%s pressure=%s wc=%s" % (
                name, page_id, json.dumps(TB.pressure()), json.dumps(TB.wc_info())))
            if not r.start_harness(c, name):
                r.log("EXP %s harness start failed" % name)
                results.append({"name": name, "cfg": c, "data": None,
                                "error": "harness-start-failed"})
                continue
            data, meta = wait_experiment(r, name, c, a.out)
            cleanup_body = ""
            ok, body = r.eval("window.__vkg ? window.__vkg.cleanupNow() : 'no-vkg'",
                              timeout=60, label="cleanup-" + name)
            cleanup_body = body[:500] if ok else "ERR:" + body[:300]
            r.log("CLEAN %s %s" % (name, cleanup_body))
            r.log("MID %s pressure=%s wc=%s" % (
                name, json.dumps(TB.pressure()), json.dumps(TB.wc_info())))
            summ = summarize(name, c, data, meta, cleanup_body, boot0)
            results.append(summ)
            with open(os.path.join(a.out, "matrix-summary.json"), "w", encoding="utf-8") as fh:
                json.dump({"run": a.run, "boot_before": boot0, "results": results},
                          fh, indent=1, sort_keys=True)
    finally:
        try:
            r.cleanup()
        except Exception as exc:  # noqa: BLE001
            r.log("cleanup exc: %r" % (exc,))
        try:
            boot1 = (TB.rpc("device.info", {}) or {}).get("boot_session_uuid")
            cr1 = TB.crash_names()
            newc = [n for n in cr1 if n not in set(cr0)]
            r.log("MATRIX END boot=%s (same=%s) crashes=%d new=%d %s" % (
                boot1, boot1 == boot0, len(cr1), len(newc), json.dumps(newc[:20])))
            with open(os.path.join(a.out, "matrix-summary.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "run": a.run, "boot_before": boot0, "boot_after": boot1,
                    "crashes_before": len(cr0), "crashes_after": len(cr1),
                    "new_crashes": newc, "pressure_end": TB.pressure(),
                    "wc_end": TB.wc_info(), "results": results,
                    "at": TB.nowiso(),
                }, fh, indent=1, sort_keys=True)
        except Exception as exc:  # noqa: BLE001
            r.log("end summary exc: %r" % (exc,))
        try:
            r.logf.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
