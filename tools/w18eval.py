#!/usr/bin/env python3
"""w18eval — attach to one live Safari page over WebInspector and evaluate.

usage: w18eval.py <udid> <url-needle> <tries> <interval> <expr> [expr ...]

Each expression is evaluated with Runtime.evaluate in the page's context; the
results are printed as one JSON document (one entry per expression).  The page
needle is matched against the page's WIRURLKey.  A failed attach is retried;
this is how the prims confirmation is taken from the Mac with no lldb.
"""
import asyncio
import json
import sys

from pymobiledevice3.lockdown import create_using_usbmux
from pymobiledevice3.services.webinspector import WebinspectorService


async def one(insp, needle, exprs):
    pages = await insp.get_open_application_pages(0.3)
    for ap in pages:
        page = ap.page
        url = getattr(page, "web_url", "") or ""
        if needle not in url:
            continue
        if getattr(page, "web_connection_id", ""):
            # someone else's inspector owns this page; passing it would block
            print(json.dumps({"skip": url, "held_by": page.web_connection_id}), flush=True)
        sess = await insp.inspector_session(ap.application, page)
        out = {"url": url, "page_id": page.id_,
               "application_id": ap.application.id_}
        try:
            await sess.runtime_enable()
        except Exception:
            pass
        results = []
        for e in exprs:
            if e.startswith("@"):
                e = open(e[1:]).read()
            try:
                r = await sess.runtime_evaluate(e, return_by_value=True)
            except Exception as exc:  # noqa: BLE001
                r = {"error": repr(exc)}
            results.append(r)
        out["results"] = results
        try:
            await sess.close()
        except Exception:
            pass
        return out
    return None


async def main(udid, needle, tries, interval, exprs):
    insp = WebinspectorService(lockdown=await create_using_usbmux(serial=udid))
    await insp.connect()
    try:
        for i in range(tries):
            try:
                got = await asyncio.wait_for(one(insp, needle, exprs), 4.0)
            except Exception as exc:  # noqa: BLE001
                print(json.dumps({"try": i, "error": repr(exc)}), flush=True)
                got = None
            if got is not None:
                print(json.dumps(got), flush=True)
                return 0
            await asyncio.sleep(interval)
        print(json.dumps({"error": "no-page", "needle": needle, "tries": tries}), flush=True)
        return 2
    finally:
        try:
            await insp.close()
        except Exception:
            pass


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) < 5:
        print(__doc__)
        raise SystemExit(2)
    sys.exit(asyncio.run(main(a[0], a[1], int(a[2]), float(a[3]), a[4:])))
