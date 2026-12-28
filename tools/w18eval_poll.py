#!/usr/bin/env python3
"""w18eval_poll -- attach once and poll one expression in a Safari page.

usage: w18eval_poll.py <udid> <url-needle> <start-expr> <state-expr>
                       [--timeout S] [--interval S] [--tries N]

The page needle uses the same semantics as w18eval.py (substring match on the
page URL, plus the sl0p.ra1n -> w18-gcquiet alias used by the held chain page).
Both expressions may be ``@path`` files.  The start expression is evaluated
once, then the state expression is evaluated repeatedly in the SAME
WebInspector session until the parsed state has ``running === false`` or the
timeout expires.  One JSON object is printed:

  {"url": ..., "start": ..., "state": ..., "elapsed": ..., "polls": ...,
   "timeout": false}

or ``{"error": ...}`` on attach/start failure.  This removes the per-poll
WebInspector re-attach latency of invoking w18eval.py repeatedly.
"""
import argparse
import asyncio
import json
import sys
import time


def _matches(url, needle):
    url = url or ""
    if needle in url:
        return True
    # Same held-page alias as w18eval.py.
    return needle == "sl0p.ra1n" and "w18-gcquiet" in url


def _parse_eval_result(raw):
    """Unwrap a Runtime.evaluate result into the page's JSON value."""
    r = raw
    if isinstance(r, dict):
        if "error" in r and "value" not in r and "result" not in r:
            return {"error": r.get("error")}
        if "value" in r:
            r = r["value"]
        elif isinstance(r.get("result"), dict) and "value" in r["result"]:
            r = r["result"]["value"]
    if isinstance(r, str):
        try:
            return json.loads(r)
        except Exception:
            return r
    return r


async def _find_page(insp, needle, tries, interval):
    for i in range(max(1, int(tries))):
        try:
            pages = await asyncio.wait_for(
                insp.get_open_application_pages(0.3), 30.0)
        except Exception:
            pages = []
        for ap in pages or []:
            page = ap.page
            url = getattr(page, "web_url", "") or ""
            if _matches(url, needle):
                return ap, page
        if i + 1 < max(1, int(tries)):
            await asyncio.sleep(interval)
    return None, None


async def _eval_expr(sess, expr, timeout):
    if expr.startswith("@"):
        with open(expr[1:], "r", encoding="utf-8") as fh:
            expr = fh.read()
    try:
        raw = await asyncio.wait_for(
            sess.runtime_evaluate(expr, return_by_value=True), timeout)
    except Exception as exc:  # noqa: BLE001
        return {"error": repr(exc)}
    return _parse_eval_result(raw)


async def run(udid, needle, start_expr, state_expr, timeout, interval,
              tries, eval_timeout=30.0):
    # Imported lazily so --help / py_compile / offline tests need no device
    # library installed on the host.
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.webinspector import WebinspectorService

    t0 = time.time()
    insp = None
    sess = None
    try:
        try:
            insp = WebinspectorService(
                lockdown=await create_using_usbmux(serial=udid))
            await insp.connect()
        except Exception as exc:  # noqa: BLE001
            return {"error": "attach-failed: %r" % (exc,), "needle": needle}
        ap, page = await _find_page(insp, needle, tries, interval)
        if page is None:
            return {"error": "no-page", "needle": needle, "tries": tries}
        url = getattr(page, "web_url", "") or ""
        try:
            sess = await asyncio.wait_for(
                insp.inspector_session(ap.application, page), 30.0)
        except Exception as exc:  # noqa: BLE001
            return {"error": "session-failed: %r" % (exc,), "url": url}
        try:
            await sess.runtime_enable()
        except Exception:
            pass
        start = await _eval_expr(sess, start_expr, eval_timeout)
        if isinstance(start, dict) and start.get("error"):
            return {"error": "start-failed", "start": start, "url": url,
                    "elapsed": round(time.time() - t0, 3), "polls": 0}
        state = None
        polls = 0
        deadline = t0 + max(0.1, float(timeout))
        timed_out = False
        while True:
            state = await _eval_expr(sess, state_expr, eval_timeout)
            polls += 1
            if isinstance(state, dict) and state.get("running") is False:
                break
            if time.time() >= deadline:
                timed_out = True
                break
            await asyncio.sleep(max(0.05, min(float(interval),
                                              max(0.05, deadline - time.time()))))
        out = {"url": url, "start": start, "state": state,
               "elapsed": round(time.time() - t0, 3), "polls": polls,
               "timeout": timed_out}
        return out
    finally:
        if sess is not None:
            try:
                await sess.close()
            except Exception:
                pass
        if insp is not None:
            try:
                await insp.close()
            except Exception:
                pass


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="w18eval_poll.py",
        description="attach once to a Safari page and poll one JS state expr")
    ap.add_argument("udid")
    ap.add_argument("needle")
    ap.add_argument("start_expr", help="start JS expression or @file")
    ap.add_argument("state_expr", help="state JS expression or @file")
    ap.add_argument("--timeout", type=float, default=120.0,
                    help="total poll timeout in seconds (default 120)")
    ap.add_argument("--interval", type=float, default=1.0,
                    help="poll interval in seconds (default 1.0)")
    ap.add_argument("--tries", type=int, default=3,
                    help="page lookup attempts on the one inspector attach")
    ap.add_argument("--eval-timeout", type=float, default=30.0,
                    help="per-evaluate timeout in seconds (default 30)")
    a = ap.parse_args(argv)
    try:
        out = asyncio.run(run(a.udid, a.needle, a.start_expr, a.state_expr,
                              a.timeout, a.interval, a.tries,
                              a.eval_timeout))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001
        out = {"error": "exception: %r" % (exc,)}
    print(json.dumps(out, sort_keys=True), flush=True)
    return 0 if not out.get("error") else 2


if __name__ == "__main__":
    sys.exit(main())
