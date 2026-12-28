#!/usr/bin/env python3
"""vphone_kaslr_matrix_report.py -- aggregate Guava fresh-file/E-A matrix
exports into a compact evidence JSON (and optional markdown table).

Reads tmp/vphone-kaslr-testbed/matrix*/matrix-summary.json plus the
per-experiment *-export.json files written by vphone_kaslr_matrix.py.
"""
import argparse
import collections
import glob
import json
import os
import sys


def load_exports(outdir):
    ex = {}
    for f in sorted(glob.glob(os.path.join(outdir, "*-export.json"))):
        name = os.path.basename(f)[:-len("-export.json")]
        try:
            ex[name] = json.load(open(f, encoding="utf-8"))
        except Exception:
            pass
    return ex


def summarize_exp(r, exp):
    dl = (exp or {}).get("drawLog") or []
    ks = [int(x.get("k", 0) or 0) for x in dl]
    cks = [int(x.get("ck", 0) or 0) for x in dl]
    fs = [int(x.get("f", 0) or 0) for x in dl]
    f32 = [x.get("f32") for x in dl]
    kpos = []
    chain_samples = []
    for x in dl:
        if (x.get("k") or 0) > 0 or (x.get("ck") or 0) > 0:
            kpos.append({"s": x.get("s"), "k": x.get("k", 0),
                         "ck": x.get("ck", 0), "f": x.get("f", 0),
                         "cp": x.get("cp", 0), "cb": x.get("cb", 0),
                         "t_sinceKill": x.get("t_sinceKill"),
                         "t_sincePressEnd": x.get("t_sincePressEnd")})
        if (x.get("cp") or 0) > 0:
            chain_samples.append({"s": x.get("s"), "cp": x.get("cp"),
                                  "cb": x.get("cb"), "k": x.get("k"),
                                  "ck": x.get("ck"),
                                  "links": x.get("links")})
    press = exp.get("pressLog") if exp else None
    return {
        "name": r.get("name"),
        "mode": r.get("mode"),
        "cfg": r.get("cfg"),
        "samples": r.get("samples"),
        "ok": r.get("ok"),
        "fail": r.get("fail"),
        "stop": r.get("stop"),
        "elapsedMs": r.get("elapsedMs"),
        "kptrMax": r.get("kptrMax"),
        "cleanKptrMax": r.get("cleanKptrMax"),
        "cleanKptrSum": r.get("cleanKptrSum"),
        "chainPages": r.get("chainPages"),
        "chainBest": r.get("chainBest"),
        "framePairs": r.get("framePairs"),
        "distinctFirst32": r.get("distinctCount"),
        "dupDraws": r.get("dupDraws"),
        "uniqueForeign": len(set(fs)),
        "uniqueFirst32": len(set(f32)),
        "fastDraws": r.get("fastDraws"),
        "truncatedDraws": r.get("truncatedDraws"),
        "truncateErrs": r.get("truncateErrs"),
        "foreign": r.get("foreign"),
        "pressureCalls": r.get("pressureCalls"),
        "pressureBytes": r.get("pressureBytes"),
        "workers": r.get("workers"),
        "interleaveEvents": r.get("interleaveEvents"),
        "eAPress": r.get("eAPress"),
        "pressLogSummary": r.get("pressLogSummary"),
        "hits": r.get("hits"),
        "chainDetails": r.get("chainDetails"),
        "meta": r.get("meta"),
        "cleanup": r.get("cleanup"),
        "sampleStats": {
            "kptrPositiveSamples": kpos,
            "kptrHistogram": dict(collections.Counter(ks)),
            "cleanHistogram": dict(collections.Counter(cks)),
            "chainSamples": chain_samples,
            "firstTSincePressEnd": dl[0].get("t_sincePressEnd") if dl else None,
            "lastTSincePressEnd": dl[-1].get("t_sincePressEnd") if dl else None,
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dirs", nargs="+", required=True,
                    help="matrix output directories (in order)")
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    out = {"matrices": []}
    for d in a.dirs:
        sf = os.path.join(d, "matrix-summary.json")
        if not os.path.isfile(sf):
            continue
        s = json.load(open(sf, encoding="utf-8"))
        ex = load_exports(d)
        rows = [summarize_exp(r, ex.get(r.get("name"))) for r in s.get("results", [])]
        out["matrices"].append({
            "dir": d, "run": s.get("run"),
            "boot_before": s.get("boot_before"),
            "boot_after": s.get("boot_after"),
            "crashes_before": s.get("crashes_before"),
            "crashes_after": s.get("crashes_after"),
            "new_crashes": s.get("new_crashes"),
            "pressure_end": s.get("pressure_end"),
            "wc_end": s.get("wc_end"),
            "results": rows,
        })
    txt = json.dumps(out, indent=1, sort_keys=True)
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(txt + "\n")
    print(txt)


if __name__ == "__main__":
    sys.exit(main())
