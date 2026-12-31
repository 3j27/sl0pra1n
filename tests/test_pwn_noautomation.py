#!/usr/bin/env python3
"""Offline tests for the W18_AUTOMATION=off mode -- no device, no network.

Covers the pieces that are pure on purpose: the tagless /r server alias, the
automation flag/env plumbing, the HID argv helpers, the lockstate reading, the
run.log hold fallback and one in-process arroll roll with a fake backend.

Run:  python3 tests/test_pwn_noautomation.py
"""
import asyncio
import contextlib
import io
import json
import os
import sys
import tempfile
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import arroll                   # noqa: E402
import pwn_backend_air as B     # noqa: E402
import pwn_cli as C             # noqa: E402
import pwn_driver as D          # noqa: E402
import pwn_foreground as F      # noqa: E402
import server                   # noqa: E402

N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


# ------------------------------------------------------- /r/<tag> alias
class FakeHandler(object):
    """Just enough Handler for the /r branch of _route()."""

    def __init__(self, path, host="192.0.2.3:8443", command="GET"):
        self.path = path
        self.headers = {"Host": host}
        self.command = command
        self.moved = None
        self.sent = None

    def _moved(self, location, event=None):
        self.moved = location
        self.moved_event = event

    def _send(self, code, body=b"", ctype=None, event=None):
        self.sent = (code, body)


def test_short_route(tmp):
    old_td = server.target_device
    old_http = os.environ.pop("W18_HTTP", None)
    try:
        server.target_device = lambda refresh=False: {
            "os": "27.0", "build": "24A437", "model": "iPhone18,4",
            "udid": "U", "source": "test", "why": "", "at": ""}
        h = FakeHandler("/r")
        server.Handler._route(h)
        want = ("https://192.0.2.3:8443/"
                "w18-gcquiet4-gck-quiet2-pq.html?os=27.0&"
                + server.LEVERS)
        ok(h.moved == want, "alias: /r 302s to the canonical tagless chain URL")
        ok("u=" not in h.moved and
           h.moved.index("os=27.0") < h.moved.index(server.LEVERS),
           "alias: os, LEVERS in the driver's order (no tag)")

        h = FakeHandler("/r?probe=1&skippool=1")
        server.Handler._route(h)
        ok(h.moved.endswith("&" + server.LEVERS + "&probe=1&skippool=1"),
           "alias: the caller's own query is appended verbatim AFTER the "
           "levers (same precedence as the full URL)")
        ok(h.moved.startswith("https://192.0.2.3:8443/"),
           "alias: the Host header the device dialed is the origin")

        h = FakeHandler("/r")
        os.environ["W18_HTTP"] = "1"
        server.Handler._route(h)
        ok(h.moved.startswith("http://192.0.2.3:8443/"),
           "alias: plain-HTTP mode redirects to http")
        os.environ.pop("W18_HTTP", None)

        server.target_device = lambda refresh=False: {
            "os": "", "build": "", "model": "", "udid": "", "source": "",
            "why": "no device", "at": ""}
        h = FakeHandler("/r")
        server.Handler._route(h)
        ok(h.moved and "os=" not in h.moved,
           "alias: an unknown ProductVersion adds no os= (never a 27.0 guess)")

        for bad in ("/r/c8a", "/r/bad%20tag", "/r/a/b"):
            h = FakeHandler(bad)
            server.Handler._route(h)
            ok(h.sent and h.sent[0] == 404 and h.moved is None,
               "alias: %s is a clean 404" % bad)

        ok(server.chain_url("https://h:1", "27.0", "a=1")
           == ("https://h:1/w18-gcquiet4-gck-quiet2-pq.html?os=27.0&"
               + server.LEVERS + "&a=1"),
           "chain_url: origin, os and extra compose the one spelling")
        ok(server.chain_url("https://h:1/") ==
           "https://h:1/w18-gcquiet4-gck-quiet2-pq.html?" + server.LEVERS,
           "chain_url: no os/extra leaves no dangling &")
    finally:
        server.target_device = old_td
        os.environ.pop("W18_HTTP", None)
        if old_http is not None:
            os.environ["W18_HTTP"] = old_http


# --------------------------------------------------- automation flag/env
def test_automation_config(tmp):
    old = dict(os.environ)
    try:
        data = os.path.join(tmp, "cfgdata")
        parser = F.build_parser()

        def cfg(argv):
            return F.Config(parser.parse_args(
                ["--udid", "UDID-TEST", "--data", data] + argv))

        os.environ.pop("W18_AUTOMATION", None)
        c = cfg([])
        ok(c.w18_automation is False,
           "cfg: automation is OFF by default (phone stays interactive)")
        ok(os.environ.get("W18_AUTOMATION") == "0",
           "cfg: the mode is canonicalised into the environment for children")

        c = cfg(["--automation"])
        ok(c.w18_automation is True, "cfg: --automation opts in")

        os.environ["W18_AUTOMATION"] = "on"
        ok(cfg([]).w18_automation is True,
           "cfg: W18_AUTOMATION=on is honoured without a flag")
        os.environ["W18_AUTOMATION"] = "off"
        ok(cfg([]).w18_automation is False,
           "cfg: W18_AUTOMATION=off is honoured without a flag")
        ok(cfg(["--automation"]).w18_automation is True,
           "cfg: --automation overrides the environment")
        os.environ["W18_AUTOMATION"] = "on"
        ok(cfg(["--no-automation"]).w18_automation is False,
           "cfg: --no-automation overrides the environment")

        ns = C._add_gate_opts(
            __import__("argparse").ArgumentParser()).parse_args(
                ["--no-automation"])
        ok(ns.automation is False, "cli: gate subcommands take --no-automation")
        ns = C._add_gate_opts(
            __import__("argparse").ArgumentParser()).parse_args([])
        ok(ns.automation is None,
           "cli: absent flag is tri-state None (env decides)")

        ok(not hasattr(cfg([]), "retry"),
           "cfg: page-level retry knob is removed entirely")
        os.environ["W18_EXTRA"] = "probe=1&skippool=1&retry=2"
        c = cfg([])
        ok(c.extra == "probe=1&skippool=1" and
           os.environ.get("W18_EXTRA") == "probe=1&skippool=1",
           "cfg: W18_EXTRA retry= is stripped from the environment")
        os.environ.pop("W18_EXTRA", None)
    finally:
        os.environ.clear()
        os.environ.update(old)


# ----------------------------------------------------------- HID helpers
def test_hid_helpers():
    base = ["/bin/pmd", "developer", "core-device"]
    tail = ["--udid", "U"]
    ok(B.hid_argv(["/bin/pmd"], "U", "tap", "--x", 0.5, "--y", 0.94) ==
       base + ["hid", "tap", "0.5", "0.94"] + tail,
       "hid: tap maps to pymobiledevice3 core-device hid tap")
    ok(B.hid_argv(["/bin/pmd"], "U", "text", "about:blank") ==
       base + ["universal-hid-service", "type", "about:blank"] + tail,
       "hid: text maps to pymobiledevice3 universal-hid-service type")
    ok(B.hid_argv(["/bin/pmd"], "U", "key", "40") ==
       base + ["universal-hid-service", "key", "enter"] + tail,
       "hid: Return usage maps to universal-hid-service key enter")
    ok(B.hid_argv(["/bin/pmd"], "U", "key", "42") ==
       base + ["universal-hid-service", "key", "backspace"] + tail,
       "hid: backspace usage maps to universal-hid-service key backspace")
    ok(B.hid_argv(["/bin/pmd"], "U", "key", "51", "--shift") ==
       base + ["universal-hid-service", "type", ":"] + tail,
       "hid: shifted-semicolon colon maps to type ':'")
    ok(B.hid_argv(["/bin/pmd"], "U", "multitouch",
                  "--points", "1:0.5:0.94", "--hold-ms", 800) ==
       base + ["hid", "tap", "0.5", "0.94", "--hold", "0.800"] + tail,
       "hid: long-press maps to hid tap --hold")
    ok(B.hid_argv(["/bin/pmd"], "U", "swipe",
                  "--from-x", "0.5", "--from-y", "0.75",
                  "--to-x", "0.5", "--to-y", "0.35") ==
       base + ["hid", "drag", "0.5", "0.75", "0.5", "0.35",
               "--steps", "10", "--duration", "0.300"] + tail,
       "hid: swipe maps to hid drag with steps/duration")
    try:
        B.hid_argv(["/bin/pmd"], "U", "bogus")
        ok(False, "hid: unsupported action must fail")
    except ValueError:
        ok(True, "hid: unsupported action must fail")
    ok(B.return_key_candidates() == ["40", "return", "Return"],
       "hid: Return candidates default to 40,return,Return")
    ok(B.return_key_candidates({"W18_HID_RETURN_KEYS": "enter, 40 ,,"}) ==
       ["enter", "40"], "hid: W18_HID_RETURN_KEYS overrides the list")
    ok(not hasattr(B, "tag_of_url"),
       "hid: URL tag parser removed (tagless protocol)")
    old = os.environ.get("W18_FLOAT_X")
    try:
        os.environ["W18_FLOAT_X"] = "not-a-number"
        ok(B.env_float("W18_FLOAT_X", 1.5) == 1.5,
           "hid: an unparseable env knob keeps its default")
        ok(B.env_int("W18_MISSING_KNOB", 7) == 7,
           "hid: a missing env knob keeps its default")
    finally:
        if old is None:
            os.environ.pop("W18_FLOAT_X", None)
        else:
            os.environ["W18_FLOAT_X"] = old


def test_lockstate():
    ok(arroll.locked_from_lockstate("true") is True,
       "lock: bare true is locked")
    ok(arroll.locked_from_lockstate('{"IsLocked": true}') is True,
       "lock: JSON IsLocked true is locked")
    ok(arroll.locked_from_lockstate("false") is False,
       "lock: bare false is unlocked")
    ok(arroll.locked_from_lockstate("some other output") is None,
       "lock: an unknown shape is None, never a guess")


# ------------------------------------------------- status hold from run.log
def test_hold_from_runlog(tmp):
    rd = os.path.join(tmp, "runs", "run-0001")
    os.makedirs(rd)
    rl = os.path.join(rd, "run.log")
    ok(C.hold_from_runlog(rd) is None, "status: no run.log -> no hold")
    with open(rl, "w") as fh:
        fh.write("2026-01-01T00:00:00Z nav ok 1.0s x\n")
    ok(C.hold_from_runlog(rd) is None, "status: a roll without a hold -> none")
    with open(rl, "a") as fh:
        fh.write("2026-01-01T00:05:00Z GATES -> HOLDING tab hid (no nav, "
                 "no close) until +2592000s\n")
        fh.write("2026-01-01T00:05:30Z HOLD-NOPROBE t=+330 (no JS probe: "
                 "WebContent pid + crash store watched by the driver)\n")
    h = C.hold_from_runlog(rd)
    ok(h and h["run"] == "run-0001" and "HOLD-NOPROBE" in h["payload"],
       "status: a no-probe hold is read from run.log when no drv/holdprobe "
       "row exists")
    with open(rl, "a") as fh:
        fh.write("2026-01-01T00:06:00Z HOLD-END held=360s probes=0 (no-probe)\n")
    ok(C.hold_from_runlog(rd) is None, "status: HOLD-END closes it")


# ------------------------------------------------------ driver plumbing
def test_driver_short_url():
    class FakeBk(object):
        def bk_base(self):
            return "https://192.0.2.9:8443"

    cfg = types.SimpleNamespace(w18_automation=False, extra="probe=1&skippool=1")
    old = os.environ.pop("W18_OPEN_SHORT", None)
    try:
        drv = D.Driver(cfg, types.SimpleNamespace(), FakeBk(),
                       types.SimpleNamespace(_LOCK=None))
        ok(drv.open_short is True and drv.automation is False,
           "driver: no-automation defaults to the short /r URL")
        ok(drv._short_url() == "https://192.0.2.9:8443/r"
           "?probe=1&skippool=1",
           "driver: /r keeps the W18_EXTRA query")
        cfg.extra = "probe=1&skippool=1&retry=2"
        ok(drv._extra_query() == "probe=1&skippool=1",
           "driver: retry= is stripped from W18_EXTRA")
        ok(drv._short_url() == "https://192.0.2.9:8443/r"
           "?probe=1&skippool=1",
           "driver: /r never carries retry=")
        cfg.extra = "retry=2"
        ok(drv._extra_query() == "" and
           drv._short_url() == "https://192.0.2.9:8443/r",
           "driver: retry-only extra leaves no dangling ?")
        cfg.extra = "probe=1&skippool=1"
        ok(drv._short_url() == "https://192.0.2.9:8443/r"
           "?probe=1&skippool=1",
           "driver: clean W18_EXTRA composes the query byte for byte")
        os.environ["W18_OPEN_SHORT"] = "0"
        drv = D.Driver(cfg, types.SimpleNamespace(), FakeBk(),
                       types.SimpleNamespace(_LOCK=None))
        ok(drv.open_short is False, "driver: W18_OPEN_SHORT=0 disables it")
        cfg.w18_automation = True
        os.environ.pop("W18_OPEN_SHORT", None)
        drv = D.Driver(cfg, types.SimpleNamespace(), FakeBk(),
                       types.SimpleNamespace(_LOCK=None))
        ok(drv.open_short is False,
           "driver: automation on never uses the short path")
        ok(drv._run_seq == 0, "driver: run sequence counter initialised")
        dcfg = types.SimpleNamespace(runs="/tmp/runs-test")
        id1, d1 = drv._pick_run_dir(dcfg, None, 1)
        id2, d2 = drv._pick_run_dir(dcfg, None, 2)
        ok(id1 == "run-0001" and id2 == "run-0002" and d1 != d2 and
           drv._run_seq == 2,
           "driver: successive rolls get distinct run dirs")
        drv2 = D.Driver(cfg, types.SimpleNamespace(), FakeBk(),
                        types.SimpleNamespace(_LOCK=None))
        idf, df = drv2._pick_run_dir(dcfg, "/tmp/runs-test/forced", 1)
        idn, dn = drv2._pick_run_dir(dcfg, "/tmp/runs-test/forced", 2)
        ok(idf == "forced" and df == "/tmp/runs-test/forced" and
           idn == "run-0001" and dn != df,
           "driver: forced W18_RUN_DIR applies to attempt 1 only")
        ok("W18_RUN_DIR" not in os.environ,
           "driver: run_one never re-sets W18_RUN_DIR in its own env")
    finally:
        if old is not None:
            os.environ["W18_OPEN_SHORT"] = old
        else:
            os.environ.pop("W18_OPEN_SHORT", None)


# ------------------------------------- one arroll roll without a session
class FakeRollBk(object):
    """The backend half of a no-automation roll, entirely offline."""

    def __init__(self, beacons, rows):
        self.beacons = beacons
        self.rows = rows
        self.opened = None
        self.power = []
        self.released = False
        self.parked = None

    async def bk_lockstate(self):
        return "false"

    async def bk_power_assert(self, seconds=None):
        self.power.append(seconds)
        return 4242

    async def bk_power_release(self):
        self.released = True

    async def bk_open_url(self, url, run=None):
        self.opened = url
        with open(self.beacons, "a", encoding="utf-8") as fh:
            fh.write(self.rows)
        return {"ok": True, "mode": "fake", "seen": True, "return_key": "40",
                "detail": ""}

    async def bk_park(self):
        self.parked = True
        return {"safari": 0, "webcontent": 0}


GATED_ROWS = (
    "2026-01-01T00:00:00Z 1.2.3.4 /beacon/D?%7B%22pageY%22%3A"
    "%220x1%22%7D 204 -\n"
    "2026-01-01T00:00:01Z 1.2.3.4 /beacon/pl/install?{\"ret\":true} "
    "204 -\n"
    "2026-01-01T00:00:02Z 1.2.3.4 /beacon/pl/selftest?{\"ok\":true} "
    "204 -\n"
    "2026-01-01T00:00:03Z 1.2.3.4 /beacon/pl/phasec?{\"ok\":true} "
    "204 -\n")
QUIET_ROWS = (
    "2026-01-01T00:00:00Z 1.2.3.4 /beacon/D?%7B%22pageY%22%3A"
    "%220x1%22%7D 204 -\n")
DFG_GATED_ROWS = (
    "2026-01-01T00:00:00Z 1.2.3.4 /beacon/dfg/page?dfg-stage 204 -\n"
    "2026-01-01T00:00:00Z 1.2.3.4 /beacon/dfg/start?mode%3Ddfg 204 -\n"
    "2026-01-01T00:00:01Z 1.2.3.4 /beacon/dfg/adapter?"
    "ok%3D1%3AhitS%3D5 204 -\n"
    "2026-01-01T00:00:02Z 1.2.3.4 /beacon/nc/done?23 204 -\n"
    "2026-01-01T00:00:02Z 1.2.3.4 /beacon/dfg/rowsdone?ok 204 -\n"
    "2026-01-01T00:00:02Z 1.2.3.4 /beacon/dfg/live?connected 204 -\n")
DFG_PARTIAL_ROWS = (
    "2026-01-01T00:00:00Z 1.2.3.4 /beacon/dfg/page?dfg-stage 204 -\n"
    "2026-01-01T00:00:01Z 1.2.3.4 /beacon/dfg/adapter?"
    "ok%3D1%3AhitS%3D5 204 -\n"
    "2026-01-01T00:00:02Z 1.2.3.4 /beacon/nc/done?23 204 -\n")


def _run_roll(tmp, label, rows, hold_s=1, quiet_s=180):
    bcn = os.path.join(tmp, "beacons-%s.log" % label)
    open(bcn, "w").close()
    bk = FakeRollBk(bcn, rows)
    old_ble, old_marker = arroll.BLE, arroll.marker
    arroll.BLE = bcn
    arroll.marker = lambda *a, **k: None
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            rc = asyncio.run(arroll.main(
                "UDID-TEST", "https://192.0.2.9:8443/r",
                hold_s, quiet_s, 30, automation=False, bk=bk))
    finally:
        arroll.BLE, arroll.marker = old_ble, old_marker
    aroute = None
    for ln in buf.getvalue().splitlines():
        if ln.startswith("AROUT "):
            aroute = json.loads(ln[len("AROUT "):])
    return rc, aroute, bk, buf.getvalue()


def test_arroll_noautomation(tmp):
    rc, rec, bk, out = _run_roll(tmp, "nat1a", GATED_ROWS)
    ok(rc == 10, "arroll: a gated no-automation roll exits 10 (hold)")
    ok(rec and rec.get("gates") is True and rec.get("exit_reason") == "gates",
       "arroll: AROUT keeps the classifier's gates/exit_reason shape")
    ok(rec.get("automation") is False and "tab" not in rec,
       "arroll: no tab/session fields when automation is off")
    ok(bk.opened == "https://192.0.2.9:8443/r",
       "arroll: the URL is handed to the backend's open path")
    ok(bk.power and bk.released,
       "arroll: power-assert is taken and released around the roll")
    ok(bk.parked is None, "arroll: a held roll is not parked")
    ok("HOLD-END held=" in out and "HOLD-NOPROBE" not in out,
       "arroll: a short hold still records HOLD-END")

    rc, rec, bk, out = _run_roll(tmp, "nat2a", QUIET_ROWS, quiet_s=2)
    ok(rc == 0, "arroll: a quiet roll without gates exits 0")
    ok(rec and rec.get("exit_reason", "").startswith("quiet"),
       "arroll: quiet is the exit reason")
    ok(rec.get("nav_first_beacon_s") is not None,
       "arroll: nav ok comes from the first own beacon")
    ok(bk.parked is True,
       "arroll: a failed roll parks Safari through dvt pkill")

    rc, rec, bk, out = _run_roll(tmp, "dfg1a", DFG_GATED_ROWS)
    ok(rc == 10, "arroll: a DFG-landed roll exits 10 (hold)")
    ok(rec and rec.get("gates") is True and
       rec.get("dfg_gates") is True and
       rec.get("exit_reason") == "gates",
       "arroll: DFG adapter+rowsdone+nc/done is recognized as gates")
    ok(rec.get("dfg", {}).get("rowsdone") == "ok" and
       rec.get("dfg", {}).get("nc_done") == 23,
       "arroll: DFG evidence is kept in AROUT")

    rc, rec, bk, out = _run_roll(tmp, "dfg2a", DFG_PARTIAL_ROWS, quiet_s=2)
    ok(rc == 0 and rec and rec.get("gates") is False and
       rec.get("dfg_gates") is False,
       "arroll: DFG adapter without rowsdone does not gate")
    ok(rec.get("exit_reason", "").startswith("quiet"),
       "arroll: partial DFG roll ends on quiet")


# ------------------------------------------------ attach config / no bind
def test_attach_config(tmp):
    old = dict(os.environ)
    try:
        os.environ.pop("W18_BASE_URL", None)
        os.environ.pop("W18_ATTACH_SERVER", None)
        data = os.path.join(tmp, "attachcfg")
        parser = F.build_parser()
        a = parser.parse_args(
            ["--udid", "UDID-TEST", "--data", data,
             "--attach-server", "https://example.test:9443",
             "--rolls", "0", "--serve-for", "0.01"])
        cfg = F.Config(a)
        ok(cfg.attach_server == "https://example.test:9443" and
           cfg.base_url == "https://example.test:9443" and
           cfg.port == 9443 and
           not any("busy" in n for n in cfg.notes),
           "attach cfg: --attach-server sets origin/port, no port slide")

        called = {"bind": 0}
        old_serve = F.serve_in_thread

        def no_bind(*_a, **_k):
            called["bind"] += 1
            raise AssertionError("attach mode must not bind a listener")
        F.serve_in_thread = no_bind

        class Sink(object):
            def __init__(self):
                self.lines = []

            def emit(self, kind, text, level=0):
                self.lines.append((kind, text))

            def poll(self, path):
                pass

            def flush_polls(self):
                pass

            def close(self):
                pass
        try:
            rc = asyncio.run(F.amain(cfg, Sink(), a))
        finally:
            F.serve_in_thread = old_serve
        ok(rc == 0 and called["bind"] == 0,
           "attach cfg: amain serves/rolls without binding a local listener")

        class FakeSink(object):
            def emit(self, kind, text, level=0):
                pass
        bk = B.AirBackend(cfg, FakeSink())
        ok(bk.bk_base() == "https://example.test:9443",
           "attach cfg: backend bk_base uses the attached origin")
        ok('or "127.0.0.1"' in open(
            os.path.join(ROOT, "pwn_backend_air.py"),
            encoding="utf-8").read(),
           "attach cfg: bk_base falls back to loopback, not a hardcoded lab IP")

        os.environ["W18_BASE_URL"] = "https://env.example.test:8443"
        cfg2 = F.Config(parser.parse_args(
            ["--udid", "UDID-TEST", "--data", data]))
        ok(cfg2.attach_server == "https://env.example.test:8443",
           "attach cfg: W18_BASE_URL env is honoured")
        os.environ["W18_BASE_URL"] = "not-a-url"
        cfg3 = F.Config(parser.parse_args(
            ["--udid", "UDID-TEST", "--data", data]))
        ok(cfg3.attach_server == "" and cfg3.error,
           "attach cfg: malformed attach URL is rejected loudly")
    finally:
        os.environ.clear()
        os.environ.update(old)


# ------------------------------------------ HID transient + first beacon
class _HidBk(B.AirBackend):
    def __init__(self, cfg, sink, beacons, seen_ok=True):
        super(_HidBk, self).__init__(cfg, sink)
        self.beacons = beacons
        self.seen_ok = seen_ok
        self.hid_calls = []
        self.seen_calls = 0
        self.fail_returns = 3
        self.tab_lists = None
        self.tab_calls = 0

    async def _hid(self, *args, timeout=None):
        self.hid_calls.append([str(a) for a in args])
        if (args and args[0] == "key"
                and str(args[1]) in ("40", "return", "Return")
                and self.fail_returns > 0):
            self.fail_returns -= 1
            return 1, "", "xpc error (transient)"
        return 0, "", ""

    async def _exec(self, argv, timeout=120):
        self.hid_calls.append(["exec"] + list(argv))
        if "opened-tabs" in argv:
            if self.tab_lists is None:
                return 0, "", ""
            i = min(self.tab_calls, len(self.tab_lists) - 1)
            self.tab_calls += 1
            return 0, json.dumps(self.tab_lists[i]), ""
        return 0, "", ""

    def _beacon_seen(self, off):
        self.seen_calls += 1
        return self.seen_ok


def test_hid_transient_and_first_beacon(tmp):
    data = os.path.join(tmp, "hiddata")
    os.makedirs(data)
    log = os.path.join(tmp, "hid.log")
    beacons = os.path.join(data, "beacons.log")
    open(beacons, "w").close()
    cfg = types.SimpleNamespace(
        data=data, udid="UDID-TEST",
        log=log, attach_server="https://example.test:8443", page="p.html",
        http=False, port=8443)
    sink = types.SimpleNamespace(emit=lambda *a, **k: None)
    old_env = dict(os.environ)
    try:
        os.environ.update({
            "W18_HID_STEP_DELAY": "0", "W18_HID_PAD": "",
            "W18_HID_TEXT_CHUNK_DELAY": "0",
            "W18_HID_CLOSE_TAB": "1",
            "W18_HID_CLOSE_TAB_DELAY": "0", "W18_HID_START_DELAY": "0",
            "W18_HID_URLBAR_TAPS": "1", "W18_HID_CLEAR_BACKSPACES": "0",
            "W18_OPEN_VERIFY_S": "1", "W18_OPEN_ATTEMPTS": "2",
            "W18_OPEN_MODE": "hid",
        })
        bk = _HidBk(cfg, sink, beacons, seen_ok=True)
        rec = asyncio.run(bk.bk_open_url(
            "https://example.test:8443/r?probe=1"))
        ok(rec["ok"] is True and rec["seen"] is True and
           rec.get("attempt", 1) >= 2,
           "hid: transient xpc failure retries and first-beacon verifies")
        flat = [a for call in bk.hid_calls for a in call]
        ok("51" in flat and "--shift" in flat,
           "hid: colon-safe typing still uses shifted-semicolon key")
        ok(sum(1 for call in bk.hid_calls if call and call[0] == "text") >= 4,
           "hid: retry resets/retypes the full URL after a partial attempt")
        ok(not any(x in ("reload", "navigate", "location.reload")
                   for x in flat),
           "hid: open path never reloads/navigates a page")
        ok(bk.seen_calls >= 1,
           "hid: first-beacon verification is actually consulted")
        ok(sum(1 for c in bk.hid_calls
               if c[:3] == ["tap", "--x", "0.85"] or
               (c[:2] == ["tap", "--x"] and c[2:4] == ["0.85", "--y"])) >= 1,
           "hid: close-tab/start-page prelude runs before typing")

        # opened-tabs telemetry: close each restored chain tab until only
        # about:blank remains, then open the new URL.
        os.environ["W18_HID_CLOSE_REFRESH_S"] = "0"
        bk3 = _HidBk(cfg, sink, beacons, seen_ok=True)
        bk3.fail_returns = 0
        chain1 = [{"page_id": 2, "page_type": "web_page",
                   "url": "https://example.test:8443/r/old1?pre=1"}]
        chain2 = [{"page_id": 2, "page_type": "web_page",
                   "url": "https://example.test:8443/r/old1?pre=1"},
                  {"page_id": 3, "page_type": "web_page",
                   "url": "https://example.test:8443/r/old2?pre=1"}]
        blank = [{"page_id": 9, "page_type": "web_page",
                  "url": "about:blank"}]
        bk3.tab_lists = [chain1, chain2, blank]
        rec3 = asyncio.run(bk3.bk_open_url(
            "https://example.test:8443/r?probe=1"))
        ok(rec3["ok"] is True and rec3.get("close_tab_rounds") == 2,
           "hid: opened-tabs loop closes each restored chain tab")
        ok(bk3.tab_calls == 3,
           "hid: opened-tabs queried before and after each close round")
        ok(sum(1 for c in bk3.hid_calls
               if c[:3] == ["tap", "--x", "0.85"] or
               (c[:2] == ["tap", "--x"] and c[2:4] == ["0.85", "--y"])) == 2,
           "hid: close-tab taps issued once per restored tab")
        os.environ.pop("W18_HID_CLOSE_REFRESH_S", None)

        os.environ["W18_OPEN_ATTEMPTS"] = "1"
        os.environ["W18_OPEN_VERIFY_S"] = "0.05"
        bk2 = _HidBk(cfg, sink, beacons, seen_ok=False)
        bk2.fail_returns = 0
        rec2 = asyncio.run(bk2.bk_open_url(
            "https://example.test:8443/r"))
        ok(rec2["ok"] is False and rec2["seen"] is False,
           "hid: missing first beacon fails the open (no blind success)")
    finally:
        os.environ.clear()
        os.environ.update(old_env)


def test_hid_text_chunking(tmp):
    """Regression: a full URL must be typed in short, settled chunks.

    The old `hid text` path blasted every character's HID reports over XPC
    with no inter-key delay, so a long segment could lose a character (the
    observed `.xyz` -> `.xy` miss).  The open path must split colon-free
    segments into small `hid text` calls, keep the shifted-semicolon colon
    key, and sleep the configured settle delay between chunks.
    """
    data = os.path.join(tmp, "chunkdata")
    os.makedirs(data)
    log = os.path.join(tmp, "chunk.log")
    beacons = os.path.join(data, "beacons.log")
    open(beacons, "w").close()
    cfg = types.SimpleNamespace(
        data=data, udid="UDID-TEST",
        log=log, attach_server="https://example.test:8443", page="p.html",
        http=False, port=8443)
    sink = types.SimpleNamespace(emit=lambda *a, **k: None)
    url = ("https://web--169-254-14-203.wnemaa4u.07151129.xyz:8443"
           "/r?probe=1")
    old_env = dict(os.environ)
    slept = []
    real_sleep = B.asyncio.sleep

    async def fake_sleep(delay):
        slept.append(delay)
        await real_sleep(0)

    try:
        os.environ.update({
            "W18_HID_STEP_DELAY": "0", "W18_HID_PAD": "",
            "W18_HID_CLOSE_TAB_DELAY": "0", "W18_HID_START_DELAY": "0",
            "W18_HID_URLBAR_TAPS": "1", "W18_HID_CLEAR_BACKSPACES": "0",
            "W18_OPEN_VERIFY_S": "1", "W18_OPEN_ATTEMPTS": "1",
            "W18_OPEN_MODE": "hid",
        })
        for key in ("W18_HID_TEXT_CHUNK", "W18_HID_TEXT_CHUNK_DELAY"):
            os.environ.pop(key, None)
        bk = _HidBk(cfg, sink, beacons, seen_ok=True)
        bk.fail_returns = 0
        bk.tab_lists = []
        B.asyncio.sleep = fake_sleep
        rec = asyncio.run(bk.bk_open_url(url))
        ok(rec["ok"] is True and rec["seen"] is True and
           rec.get("attempt") == 1,
           "hid text chunks: open succeeds on the first attempt")

        typed = ""
        pieces = []
        colons = 0
        in_type = False
        for call in bk.hid_calls:
            if call and call[0] == "text":
                in_type = True
                pieces.append(call[1])
                typed += call[1]
            elif in_type and call[:3] == ["key", "51", "--shift"]:
                colons += 1
                typed += ":"
            elif in_type and call and call[0] == "key" and call[1] == "40":
                break
        ok(typed == url,
           "hid text chunks: colon-separated chunks reconstruct the full URL")
        ok(colons == 2 and all(":" not in x for x in pieces),
           "hid text chunks: both colons still use the shifted-semicolon key")
        ok(pieces and max(len(x) for x in pieces) <= 24 and len(pieces) > 3,
           "hid text chunks: default chunk size caps every hid text burst")
        ok(slept.count(0.15) >= len(pieces) - 1,
           "hid text chunks: default settle delay paces every chunk")
        ok(not any("reload" in p or "navigate" in p for p in pieces),
           "hid text chunks: typing path never reloads or navigates")

        # The chunk knob stays configurable (and 0 restores the old segment).
        os.environ["W18_HID_TEXT_CHUNK"] = "4"
        os.environ["W18_HID_TEXT_CHUNK_DELAY"] = "0.05"
        slept[:] = []
        bk2 = _HidBk(cfg, sink, beacons, seen_ok=True)
        bk2.fail_returns = 0
        bk2.tab_lists = []
        rec2 = asyncio.run(bk2.bk_open_url(url))
        pieces2 = [c[1] for c in bk2.hid_calls
                   if c and c[0] == "text"]
        ok(rec2["ok"] is True and pieces2 and
           max(len(x) for x in pieces2) <= 4,
           "hid text chunks: W18_HID_TEXT_CHUNK overrides chunk size")
        ok(slept.count(0.05) >= len(pieces2) - 1,
           "hid text chunks: W18_HID_TEXT_CHUNK_DELAY overrides pacing")

        # Bare /r URLs (server-default levers, no query) must absorb the
        # tail pad with '?', never '&' (which made /r&_pad -> 404).
        os.environ.pop("W18_HID_PAD", None)
        os.environ.pop("W18_HID_TEXT_CHUNK", None)
        os.environ.pop("W18_HID_TEXT_CHUNK_DELAY", None)
        bare = ("https://web--169-254-14-203.wnemaa4u.07151129.xyz:8443"
                "/r")
        bk3 = _HidBk(cfg, sink, beacons, seen_ok=True)
        bk3.fail_returns = 0
        bk3.tab_lists = []
        rec3 = asyncio.run(bk3.bk_open_url(bare))
        typed3 = ""
        in_type = False
        for call in bk3.hid_calls:
            if call and call[0] == "text":
                in_type = True
                typed3 += call[1]
            elif in_type and call[:3] == ["key", "51", "--shift"]:
                typed3 += ":"
            elif in_type and call and call[0] == "key" and call[1] == "40":
                break
        ok(rec3["ok"] is True and
           typed3.startswith(bare + "?_pad=0000000000000000") and
           "&_pad" not in typed3,
           "hid text chunks: bare /r pad uses ? (no 404 path)")
    finally:
        B.asyncio.sleep = real_sleep
        os.environ.clear()
        os.environ.update(old_env)



# --------------------------------------------------- chain_plan / provenance
def test_chain_plan_matrix():
    S = server
    p0 = S.chain_plan("", "27.0")
    ok(p0["query"] == "os=27.0&" + S.LEVERS,
       "chain_plan: default is server os, canonical LEVERS (tagless)")
    ok(p0["effective_query"] == p0["query"] and p0["pairs"] and
       p0["pairs"][0] == ("os", "27.0"),
       "chain_plan: ordered pairs preserve os/levers order")
    ok(isinstance(p0["digest"], str) and len(p0["digest"]) == 64 and
       p0["provenance"].get("levers") == "full",
       "chain_plan: digest + provenance returned")
    pp = S.chain_plan("m=probe", "27.0")
    ok(pp["query"] == "os=27.0&" + S.PROBE_LEVERS and
       pp["provenance"].get("mode") == "probe",
       "chain_plan: m=probe selects PROBE_LEVERS")
    pf = S.chain_plan("m=full", "27.0")
    ok(pf["query"] == p0["query"] and pf["provenance"].get("mode") == "full",
       "chain_plan: m=full selects full LEVERS")
    ok(S.chain_plan("", "27.0", mode="probe")["query"]
       == pp["query"],
       "chain_plan: explicit mode=probe works without m in query")
    try:
        S.chain_plan("m=bogus", "27.0")
        bad = False
    except ValueError:
        bad = True
    ok(bad, "chain_plan: invalid m raises ValueError (route -> 404)")
    # strip m/_pad/retry, ignore client u/os, preserve extra verbatim/order
    raw = ("u=evil&os=1.0&m=probe&_pad=000&retry=2&"
           "stages=uc1&stages=uc2&foo=a%20b")
    pe = S.chain_plan(raw, "27.0")
    ok(pe["query"] == ("os=27.0&" + S.PROBE_LEVERS +
                       "&stages=uc1&stages=uc2&foo=a%20b"),
       "chain_plan: strips m/_pad/retry, ignores client u/os, appends "
       "remaining extra verbatim in order")
    ok(not any(k in ("m", "_pad", "retry") for k, _v in pe["pairs"]) and
       ("u", "evil") not in pe["pairs"] and ("os", "1.0") not in pe["pairs"],
       "chain_plan: stripped/ignored keys never appear in effective pairs")
    stages_vals = [v for k, v in pe["pairs"] if k == "stages"]
    ok(stages_vals[0] == "dbfree,uc1,uc2,pe,ae,btn,trans,fill"
       and stages_vals[1:] == ["uc1", "uc2"] and
       pe["query"].find("stages=uc1&stages=uc2") >
       pe["query"].find("stages=dbfree"),
       "chain_plan: appended stages= keeps canonical first-match and "
       "duplicate-key order (no dedupe/merge)")
    # legacy self-append dedupe
    leg_full = S.chain_plan(S.LEVERS, "27.0")
    ok(leg_full["query"] == "os=27.0&" + S.LEVERS and
       leg_full["provenance"].get("legacy_dedupe") is True,
       "chain_plan: legacy extra equal to full LEVERS is not appended twice")
    leg_probe = S.chain_plan(S.PROBE_LEVERS, "27.0")
    ok(leg_probe["query"] == "os=27.0&" + S.PROBE_LEVERS and
       leg_probe["provenance"].get("levers") == "probe",
       "chain_plan: legacy extra equal to PROBE_LEVERS dedupes to probe base")
    leg_tail = S.chain_plan("probe=1&skippool=1", "27.0")
    ok(leg_tail["query"].endswith("&" + S.LEVERS + "&probe=1&skippool=1"),
       "chain_plan: legacy probe tail still appends after full LEVERS")
    # digest exclusions: m/_pad/retry/os do not change digest
    da = S.chain_plan("", "27.0")
    db = S.chain_plan("m=full&_pad=xyz&retry=9&os=9.9", "27.0")
    ok(da["digest"] == db["digest"],
       "chain_plan: digest excludes m/_pad/retry and server-resolved os")
    dc = S.chain_plan("cap=0", "27.0")
    ok(da["digest"] != dc["digest"],
       "chain_plan: effective extra params change the digest")
    # /r route event carries the same digest/provenance as chain_plan
    old_td = S.target_device
    try:
        S.target_device = lambda refresh=False: {
            "os": "27.0", "build": "", "model": "", "udid": "U",
            "source": "test", "why": "", "at": ""}
        h = FakeHandler("/r?m=probe&foo=bar")
        S.Handler._route(h)
        want = S.chain_plan("m=probe&foo=bar", "27.0")
        ok(h.moved.endswith("?" + want["query"]) and
           h.moved_event and h.moved_event.get("digest") == want["digest"]
           and h.moved_event.get("provenance", {}).get("source") ==
           "chain_plan",
           "/r: 302 location and event digest/provenance share chain_plan")
    finally:
        S.target_device = old_td
    # event-tail evidence helper: GET-only hop + page GET + effective digest
    with tempfile.TemporaryDirectory() as td:
        ev = os.path.join(td, "w18-events.jsonl")
        plan = S.chain_plan("", "27.0")
        rows = [
            {"kind": "req", "path": "/r",
             "method": "GET", "q": {}, "digest": plan["digest"]},
            {"kind": "req", "path": "/" + S.PAGE,
             "method": "GET", "q": dict(plan["pairs"])},
            {"kind": "req", "path": "/" + S.PAGE,
             "method": "HEAD", "q": dict(plan["pairs"])},
        ]
        with open(ev, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        evidence = S.chain_event_evidence(td, offset=0)
        ok(len(evidence["hops"]) == 1 and len(evidence["gets"]) == 1 and
           evidence["gets"][0]["digest"] == plan["digest"] and
           evidence["offset"] == os.path.getsize(ev),
           "chain_event_evidence: event-tail helper returns /r hop + GET "
           "with effective digest and skips HEAD")


# ----------------------------------------------- verified clean-start policy
class _CleanBk(B.AirBackend):
    def __init__(self, cfg, sink, **sc):
        super(_CleanBk, self).__init__(cfg, sink)
        self.saf = sc.get("saf_pre", "100")
        self.wc = list(sc.get("wc_pre", ["200"]))
        self.kill_rc = sc.get("kill_rc", (0, 0))
        self.kill_effect = sc.get("kill_effect", True)
        self.launch_rc = sc.get("launch_rc", 0)
        self.launch_saf = sc.get("launch_saf")
        try:
            self._next_pid = int(self.saf or 0) + 200
        except ValueError:
            self._next_pid = 300
        self.tabs = sc.get("tabs", [[{"page_id": 9,
                                      "page_type": "web_page",
                                      "url": "about:blank"}]])
        self.pre_tabs = sc.get("pre_tabs")
        self.pre_i = 0
        self.killed = False
        self.tab_i = 0
        self.calls = []
        self.parked = False

    async def _proc_safari_pid(self):
        return self.saf

    async def _proc_wc_text(self):
        return "".join('{"pid":"%s"}\n' % p for p in self.wc)

    async def _exec(self, argv, timeout=120):
        self.calls.append(list(argv))
        s = " ".join(str(a) for a in argv)
        if "pkill" in argv:
            self.killed = True
            is_saf = "mobilesafari" in s
            rc = self.kill_rc[0] if is_saf else self.kill_rc[1]
            if self.kill_effect and rc in (0, 1):
                if is_saf:
                    self.saf = "0"
                else:
                    self.wc = []
            return rc, "", ""
        if "launch" in argv:
            if self.launch_rc == 0:
                if self.launch_saf is not None:
                    self.saf = self.launch_saf
                else:
                    self.saf = str(self._next_pid)
                    self._next_pid += 1
            return self.launch_rc, "", ""
        return 0, "", ""

    async def _hid(self, *args, timeout=None):
        self.calls.append(["hid"] + [str(a) for a in args])
        return 0, "", ""

    async def _opened_tabs(self):
        if not self.killed:
            if self.pre_tabs is None:
                return None
            if not self.pre_tabs:
                return None
            i = min(self.pre_i, len(self.pre_tabs) - 1)
            self.pre_i += 1
            return self.pre_tabs[i]
        if not self.tabs:
            return None
        i = min(self.tab_i, len(self.tabs) - 1)
        self.tab_i += 1
        return self.tabs[i]

    async def _prekill_close_all_tabs(self, run_label, steps=None, **kw):
        if self.pre_tabs is None:
            return {"ok": True, "launched": False, "rounds": 0,
                    "tabs": [], "detail": "", "cleared": True}
        return await super(_CleanBk, self)._prekill_close_all_tabs(
            run_label, steps=steps, **kw)

    async def bk_park(self):
        self.parked = True
        return {"safari": 0, "webcontent": 0}


def _clean_cfg(tmp, name):
    data = os.path.join(tmp, name, "data")
    runs = os.path.join(data, "runs")
    state = os.path.join(data, "state")
    os.makedirs(runs, exist_ok=True)
    os.makedirs(state, exist_ok=True)
    log = os.path.join(tmp, name, "loop.log")
    return types.SimpleNamespace(
        data=data, runs=runs, state=state, udid="UDID-TEST",
        log=log, attach_server="",
        page="w18-gcquiet4-gck-quiet2-pq.html", http=False, port=8443,
        pmd="pmd")


def test_clean_start_policy(tmp):
    old = dict(os.environ)
    try:
        os.environ.update({
            "W18_CLEAN_SETTLE_S": "0", "W18_CLEAN_TABS_WAIT": "0",
            "W18_CLEAN_REFRESH_S": "0", "W18_CLEAN_POLL_S": "0",
            "W18_CLEAN_ZERO_TIMEOUT": "0", "W18_CLEAN_NEWPID_TIMEOUT": "0",
            "W18_CLEAN_CLOSE_ROUNDS": "2", "W18_CLEAN_CYCLES": "2",
            "W18_HID_CLOSE_TAB_DELAY": "0", "W18_HID_START_DELAY": "0",
            "W18_HID_STEP_DELAY": "0", "W18_SKIP_FQ": "",
            "W18_FQ_PRECLOSE_SETTLE_S": "0",
            "W18_CLEAN_EVAL_BLANK_WAIT_S": "0",
            "W18_HID_TAB_SETTLE_S": "0", "W18_HID_TAB_SWIPE_DELAY_S": "0",
            "W18_HID_TAB_TAP_RETRY_S": "0", "W18_HID_TAB_SWIPES": "2",
        })
        sink = types.SimpleNamespace(emit=lambda *a, **k: None)
        # happy path: kill/zero/launch/new pid/tab clean/epoch published
        cfg = _clean_cfg(tmp, "clean_ok")
        bk = _CleanBk(cfg, sink)
        r = asyncio.run(bk.bk_clean_start(run=os.path.join(cfg.runs, "ct1a")))
        ok(r["ok"] is True and r["verified"] is True and
           r["epoch"] is not None and r["safari_pre"] == "100" and
           r["safari_new"] == "300",
           "clean-start: happy path verifies old->new pid and publishes "
           "epoch")
        run = os.path.join(cfg.runs, "ct1a")
        ok(all(os.path.isfile(os.path.join(run, f))
               for f in ("fq.log", "saf-pre.txt", "wc-pre.txt",
                         "saf-new.txt")),
           "clean-start: legacy fq.log/saf-*/wc-* artifacts still written")
        evs = [json.loads(x) for x in open(
            os.path.join(cfg.data, "w18-events.jsonl")) if x.strip()]
        fq = [e for e in evs if e.get("kind") == "fq"]
        ok(fq and "tag" not in fq[-1] and
           fq[-1].get("verified") is True and
           fq[-1].get("epoch") == r["epoch"] and fq[-1].get("safari_pids"),
           "clean-start: kind=fq epoch record carries epoch/pids/"
           "verified=true (no tag)")
        # pkill rc=1 tolerated when independently confirmed zero
        cfg2 = _clean_cfg(tmp, "clean_rc1")
        bk2 = _CleanBk(cfg2, sink, kill_rc=(1, 1))
        r2 = asyncio.run(bk2.bk_clean_start(run=os.path.join(cfg2.runs, "ct2a")))
        ok(r2["verified"] is True,
           "clean-start: pkill rc=1 tolerated when verify-zero confirms "
           "nothing is there")
        # pkill rc=1 with survivors -> fail, no launch
        cfg3 = _clean_cfg(tmp, "clean_survive")
        bk3 = _CleanBk(cfg3, sink, kill_rc=(1, 1), kill_effect=False)
        r3 = asyncio.run(bk3.bk_clean_start(run=os.path.join(cfg3.runs, "ct3a")))
        ok(r3["verdict"] == "FQ_FAIL" and not r3["verified"] and
           not any("launch" in c for c in bk3.calls),
           "clean-start: survivors after pkill rc=1 -> FQ_FAIL, no launch")
        # real pkill failure -> fail no launch
        cfg4 = _clean_cfg(tmp, "clean_killfail")
        bk4 = _CleanBk(cfg4, sink, kill_rc=(2, 0))
        r4 = asyncio.run(bk4.bk_clean_start(run=os.path.join(cfg4.runs, "ct4a")))
        ok(r4["verdict"] == "FQ_FAIL" and
           not any("launch" in c for c in bk4.calls),
           "clean-start: real pkill failure -> FQ_FAIL, no launch")
        # no new pid (same old pid) -> fail
        cfg5 = _clean_cfg(tmp, "clean_nonew")
        bk5 = _CleanBk(cfg5, sink, launch_saf="100")
        r5 = asyncio.run(bk5.bk_clean_start(run=os.path.join(cfg5.runs, "ct5a")))
        ok(r5["verdict"] == "FQ_FAIL" and not r5["verified"],
           "clean-start: Safari pid unchanged/zero -> FQ_FAIL (new pid "
           "required)")
        # restored tabs: bounded close rounds then PARK + blocked
        cfg6 = _clean_cfg(tmp, "clean_tabs")
        chain = [{"page_id": 2, "page_type": "web_page",
                  "url": "https://example.test:8443/r/old1?pre=1"}]
        blank = [{"page_id": 9, "page_type": "web_page",
                  "url": "about:blank"}]
        bk6 = _CleanBk(cfg6, sink, tabs=[chain])
        r6 = asyncio.run(bk6.bk_clean_start(run=os.path.join(cfg6.runs, "ct6a")))
        ok(r6["verdict"] == "CLEAN_START_BLOCKED" and r6.get("blocked") and
           r6.get("parked") and bk6.parked and r6.get("cycles") == 2,
           "clean-start: restored tabs after bounded cycles -> PARK + "
           "operator-visible blocked state (never unbounded FQ loop)")
        tabs_taps = [c for c in bk6.calls if c[:5] ==
                     ["hid", "tap", "--x", "0.85", "--y"]]
        ok(len(tabs_taps) == 4,
           "clean-start: close rounds bounded to <=2 per cycle x 2 cycles "
           "(4 tab-overview taps)")
        cfg7 = _clean_cfg(tmp, "clean_tabs_ok")
        bk7 = _CleanBk(cfg7, sink, tabs=[chain, blank])
        r7 = asyncio.run(bk7.bk_clean_start(run=os.path.join(cfg7.runs, "ct7a")))
        ok(r7["verified"] is True and r7.get("close_rounds") == 1,
           "clean-start: one telemetry-guided close round clears restored "
           "tab then verifies")
        # transient opened-tabs None after relaunch: fallback close round,
        # bounded re-poll recovers the telemetry, epoch still verifies
        # (never an immediate FQ_FAIL on the first None -- live 014a/016a)
        cfg11 = _clean_cfg(tmp, "clean_tabs_transient")
        bk11 = _CleanBk(cfg11, sink, tabs=[None, [blank]])
        r11 = asyncio.run(bk11.bk_clean_start(run=os.path.join(cfg11.runs, "ct11a")))
        ok(r11["verified"] is True and r11["epoch"] is not None and
           r11.get("close_rounds") == 0,
           "clean-start: transient opened-tabs None recovers after the "
           "bounded fallback re-poll and still verifies")
        # telemetry unavailable on an empty/Start-Page Safari: treat as no
        # inspectable tabs (advisory), never blind-tap the UI or wedge in
        # PARK; the open-gate IDLE guard remains the restored-chain backstop.
        cfg12 = _clean_cfg(tmp, "clean_tabs_none")
        bk12 = _CleanBk(cfg12, sink, tabs=[])
        r12 = asyncio.run(bk12.bk_clean_start(run=os.path.join(cfg12.runs, "ct12a")))
        ok(r12["verified"] is True and r12.get("epoch") is not None and
           r12.get("telemetry_unavailable") is True and
           not bk12.parked,
           "clean-start: persistent opened-tabs None verifies as no "
           "inspectable tabs (advisory, no PARK)")
        taps12 = [c for c in bk12.calls if c and c[0] == "hid" and
                  len(c) > 1 and c[1] == "tap"]
        ok(len(taps12) == 0,
           "clean-start: unavailable telemetry never blind-taps Safari UI")
        # a post-close refresh that returns None (last tab closed / Start
        # Page has no inspectable page) is treated as clean, not stale.
        cfg13 = _clean_cfg(tmp, "clean_tabs_stale")
        bk13 = _CleanBk(cfg13, sink, tabs=[chain, None])
        r13 = asyncio.run(bk13.bk_clean_start(run=os.path.join(cfg13.runs, "ct13a")))
        ok(r13["verified"] is True and r13.get("close_rounds") == 1 and
           r13.get("telemetry_unavailable") is True and
           not bk13.parked,
           "clean-start: post-close telemetry None after closing last tab "
           "verifies (advisory, no PARK)")
        # a restored OLD chain PAGE tab (full page URL, not a /r hop) is
        # still detected as a non-about web_page and bounded-closed
        cfg14 = _clean_cfg(tmp, "clean_tabs_page")
        old_page = [{"page_id": 5, "page_type": "web_page",
                     "url": "https://example.test:8443/"
                            "w18-gcquiet4-gck-quiet2-pq.html?u=oldtag"}]
        bk14 = _CleanBk(cfg14, sink, tabs=[old_page])
        r14 = asyncio.run(bk14.bk_clean_start(run=os.path.join(cfg14.runs, "ct14a")))
        ok(r14["verdict"] == "CLEAN_START_BLOCKED" and bk14.parked and
           r14.get("cycles") == 2 and
           any("oldtag" in str(u) for u in (r14.get("remaining") or [])),
           "clean-start: restored old chain page tab is detected and "
           "bounded-closed (park + block per policy)")
        taps14 = [c for c in bk14.calls if c[:5] ==
                  ["hid", "tap", "--x", "0.85", "--y"]]
        ok(len(taps14) == 4,
           "clean-start: restored chain page tab close stays bounded "
           "(<=2 rounds per cycle x 2 cycles = 4 tab-overview taps)")
        # pre-kill close-all: restored chain tab is closed BEFORE pkill so
        # the fresh launch starts with no restored chain page
        cfg15 = _clean_cfg(tmp, "clean_preclose")
        bk15 = _CleanBk(cfg15, sink, pre_tabs=[chain, None],
                        tabs=[blank])
        r15 = asyncio.run(bk15.bk_clean_start(run=os.path.join(cfg15.runs, "ct15a")))
        pre15 = r15.get("preclose") or {}
        tap_idx = [i for i, c in enumerate(bk15.calls)
                   if c and c[0] == "hid" and len(c) > 1 and
                   c[1] == "tap"]
        pkill_idx = [i for i, c in enumerate(bk15.calls)
                     if "pkill" in c]
        ok(r15["verified"] is True and pre15.get("cleared") is True and
           pre15.get("rounds") == 1 and tap_idx and pkill_idx and
           min(tap_idx) < min(pkill_idx),
           "clean-start: restored tab closed pre-kill before pkill "
           "(fresh launch starts with no restored chain tab)")
        # dead Safari (after reboot): launch once to clear restored tabs,
        # then kill and launch the verified fresh instance
        cfg16 = _clean_cfg(tmp, "clean_preclose_dead")
        bk16 = _CleanBk(cfg16, sink, saf_pre="0",
                        pre_tabs=[chain, None], tabs=[blank])
        r16 = asyncio.run(bk16.bk_clean_start(run=os.path.join(cfg16.runs, "ct16a")))
        pre16 = r16.get("preclose") or {}
        ok(r16["verified"] is True and pre16.get("launched") is True and
           pre16.get("cleared") is True,
           "clean-start: dead Safari preclose launches once, closes "
           "restored tabs, then kills and relaunches fresh")
        # held marker refusal before any kill/hid/launch
        cfg8 = _clean_cfg(tmp, "clean_held")
        with open(os.path.join(cfg8.state, "recovery-HOLD-OK.json"), "w") as fh:
            json.dump({"v": 1, "ok": True, "epoch": 1.0}, fh)
        bk8 = _CleanBk(cfg8, sink)
        r8 = asyncio.run(bk8.bk_clean_start(run=os.path.join(cfg8.runs, "ct8a")))
        ok(r8["verdict"] == "HOLD_REFUSED" and not r8["verified"] and
           bk8.calls == [] and
           "./pwn recover --clear-hold" in str(r8.get("detail") or "") and
           "operator approval" in str(r8.get("detail") or ""),
           "clean-start: valid held marker refuses before any FQ/kill/hid "
           "with exact --clear-hold hint")
        # W18_SKIP_FQ diagnostic is unverified only
        cfg9 = _clean_cfg(tmp, "clean_skip")
        bk9 = _CleanBk(cfg9, sink)
        os.environ["W18_SKIP_FQ"] = "1"
        r9 = asyncio.run(bk9.bk_clean_start(run=os.path.join(cfg9.runs, "ct9a")))
        ok(r9["verified"] is False and r9.get("diagnostic") is True and
           r9["verdict"] == "FQ_SKIP_UNVERIFIED" and bk9.calls == [],
           "clean-start: W18_SKIP_FQ returns verified=false diagnostic, "
           "never success")
        os.environ["W18_SKIP_FQ"] = ""
        # legacy bk_fresh wrapper returns tuple on success, empty on failure
        cfg10 = _clean_cfg(tmp, "clean_wrap")
        bk10 = _CleanBk(cfg10, sink)
        tup = asyncio.run(bk10.bk_fresh(run=os.path.join(cfg10.runs, "ct10a")))
        ok(tup[0] == "100" and tup[1] == "300" and bk10.last_clean_start[
            "verified"] is True,
           "clean-start: bk_fresh is a compatibility wrapper over "
           "bk_clean_start")
    finally:
        os.environ.clear()
        os.environ.update(old)


# --------------------------------------------------------- open gate matrix
class _GateBk(B.AirBackend):
    def __init__(self, cfg, sink, scripts):
        super(_GateBk, self).__init__(cfg, sink)
        self.scripts = list(scripts)
        self.returns = 0
        self.hid_calls = []

    async def bk_ensure_safari(self):
        return True

    async def _hid(self, *args, timeout=None):
        self.hid_calls.append([str(a) for a in args])
        if (args and args[0] == "key"
                and str(args[1]) in ("40", "return", "Return")):
            i = min(self.returns, len(self.scripts) - 1)
            self.returns += 1
            fn = self.scripts[i] if self.scripts else None
            if fn is not None:
                fn(self)
        return 0, "", ""

    async def _exec(self, argv, timeout=120):
        if "opened-tabs" in argv:
            return 0, json.dumps([{"page_type": "web_page",
                                   "url": "about:blank"}]), ""
        return 0, "", ""

    async def bk_clean_start(self, run=None, hold_released=False):
        self._needs_fq = False
        return {"ok": True, "verified": True,
                "verdict": "VERIFIED", "epoch": 42.0,
                "safari_pids": ["2"], "webcontent_pids": []}


class _IdleBk(_GateBk):
    """_GateBk that injects device event rows during IDLE (pre-commit).

    The rows land on the first `_read_open_events` call, i.e. between the
    HID typing and the quiescence check -- the same window the live run's
    restored-tab / background device traffic appeared in.
    """

    def __init__(self, cfg, sink, scripts, idle_rows):
        super(_IdleBk, self).__init__(cfg, sink, scripts)
        self.idle_rows = idle_rows
        self.idle_writes = 0

    def _read_open_events(self, offset):
        if self.idle_rows and self.idle_writes == 0:
            self.idle_writes += 1
            _write_rows(self.cfg, self.idle_rows)
        return super(_IdleBk, self)._read_open_events(offset)


def _gate_row(path, q=None, digest=None, method="GET"):
    r = {"ts": "2026-12-24T00:00:00.000Z", "kind": "req", "path": path,
         "q": q or {}, "method": method, "status": 200}
    if digest:
        r["digest"] = digest
    return r


def _write_rows(cfg, rows):
    with open(os.path.join(cfg.data, "w18-events.jsonl"), "a",
              encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


def _write_device_beacon(cfg):
    with open(os.path.join(cfg.data, "beacons.log"), "a",
              encoding="utf-8") as fh:
        fh.write("2026-12-24T00:00:01Z 1.2.3.4 /beacon/probe?{} 204 -\n")


def _gate_url():
    return "https://example.test:8443/r"


def test_open_gate_matrix(tmp):
    G = B.open_gate_verdict
    plan = server.chain_plan("", "")
    dig = plan["digest"]
    hop = _gate_row("/r", digest=dig)
    doc = _gate_row("/w18-gcquiet4-gck-quiet2-pq.html", digest=dig)
    ok(G([hop, doc], dig, True, 1.0, 20.0) == "VERIFIED",
       "open-gate: matching hop+doc digest+beacon => VERIFIED")
    ok(G([hop, doc], dig, False, 1.0, 20.0) == "IN_FLIGHT",
       "open-gate: doc GET while verify window open => IN_FLIGHT")
    ok(G([hop, doc], dig, False, 21.0, 20.0) == "NAV_NO_BEACON",
       "open-gate: doc GET no beacon at deadline => NAV_NO_BEACON")
    ok(G([hop], dig, False, 21.0, 20.0) == "NAV_NO_BEACON",
       "open-gate: hung IN_FLIGHT hop decays to NAV_NO_BEACON (bounded)")
    ok(G([], dig, False, 21.0, 20.0) == "NO_NAV",
       "open-gate: zero GET/beacon at deadline => NO_NAV")
    bad_doc = _gate_row("/w18-gcquiet4-gck-quiet2-pq.html",
                        q={"cap": "0"})
    ok(G([hop, bad_doc], dig, True, 1.0, 20.0) == "NAV_WRONG_PARAMS",
       "open-gate: effective param digest mismatch => NAV_WRONG_PARAMS")
    p_pad = server.chain_plan("_pad=000&retry=2&m=full&os=9.9", "27.0")
    ok(p_pad["digest"] == dig,
       "open-gate: digest excludes m/_pad/retry and server-resolved os")
    q_extra = dict(plan["pairs"])
    q_extra.update({"_pad": "x", "retry": "2", "os": "27.0"})
    ok(G([hop, _gate_row("/w18-gcquiet4-gck-quiet2-pq.html",
                         q=q_extra)], dig, True, 1.0, 20.0)
       == "VERIFIED",
       "open-gate: _pad/retry/os extras do not change the effective "
       "digest comparison")
    head = _gate_row("/w18-gcquiet4-gck-quiet2-pq.html",
                     digest=dig, method="HEAD")
    ok(G([head], dig, False, 21.0, 20.0) == "NO_NAV",
       "open-gate: HEAD is not a document GET")
    pg = "w18-gcquiet4-gck-quiet2-pq.html"
    noise = [_gate_row("/"),
             _gate_row("/params", q={"json": "1"}),
             _gate_row("/live/stream"),
             _gate_row("/frames/f1.css"),
             _gate_row("/beacon/probe"),
             _gate_row("/" + pg, method="HEAD"),
             _gate_row("/" + pg, method="POST")]
    ok(B.idle_chain_rows(noise) == [],
       "open-gate: IDLE quiescence ignores unrelated device GETs, beacons "
       "and non-GET methods")
    kept = B.idle_chain_rows(noise + [_gate_row("/r"),
                                      _gate_row("/" + pg)])
    ok(len(kept) == 2,
       "open-gate: IDLE quiescence keeps only the /r hop + chain page GETs")
    ok(not hasattr(B, "open_row_tag"),
       "open-gate: per-tag row resolver removed")

    old = dict(os.environ)
    try:
        os.environ.update({
            "W18_HID_STEP_DELAY": "0", "W18_HID_PAD": "",
            "W18_HID_TEXT_CHUNK_DELAY": "0", "W18_HID_CLOSE_TAB": "0",
            "W18_HID_URLBAR_TAPS": "1", "W18_HID_CLEAR_BACKSPACES": "0",
            "W18_OPEN_VERIFY_S": "0.05", "W18_OPEN_ATTEMPTS": "3",
            "W18_OPEN_MODE": "hid",
        })
        sink = types.SimpleNamespace(emit=lambda *a, **k: None)

        def fresh_cfg(name):
            c = _clean_cfg(tmp, name)
            os.makedirs(c.data, exist_ok=True)
            open(os.path.join(c.data, "beacons.log"), "w").close()
            open(os.path.join(c.data, "w18-events.jsonl"), "w").close()
            return c

        def write_good(cfg):
            def fn(b):
                p = server.chain_plan("", "")
                _write_rows(cfg, [_gate_row("/r", digest=p["digest"]),
                                  _gate_row("/" + pg, q=dict(p["pairs"]),
                                            digest=p["digest"])])
                _write_device_beacon(cfg)
            return fn

        cfg1 = fresh_cfg("gate_nav")
        bk = _GateBk(cfg1, sink, [lambda b: None, write_good(cfg1)])
        rec = asyncio.run(bk.bk_open_url(_gate_url()))
        ok(rec["ok"] is True and rec["verdict"] == "VERIFIED" and
           rec["attempt"] == 2 and bk.returns == 2,
           "open-gate: NO_NAV retries from IDLE and succeeds on attempt 2")

        cfg2 = fresh_cfg("gate_nobeacon")
        def write_doc_only(b):
            p = server.chain_plan("", "")
            _write_rows(cfg2, [_gate_row("/r", digest=p["digest"]),
                               _gate_row("/" + pg, q=dict(p["pairs"]),
                                         digest=p["digest"])])
        bk2 = _GateBk(cfg2, sink, [write_doc_only, write_doc_only])
        rec2 = asyncio.run(bk2.bk_open_url(_gate_url()))
        ok(rec2["ok"] is False and rec2["verdict"] == "NAV_NO_BEACON" and
           rec2["fq_required"] is True and bk2.returns == 1,
           "open-gate: NAV_NO_BEACON fails closed with no retry in same "
           "Safari")
        hid_n = len(bk2.hid_calls)
        rec2b = asyncio.run(bk2.bk_open_url(_gate_url()))
        ok(rec2b["verdict"] == "FQ_REQUIRED" and
           len(bk2.hid_calls) == hid_n,
           "open-gate: next open refuses until verified FQ (no tap/type)")
        asyncio.run(bk2.bk_clean_start(run=os.path.join(cfg2.runs, "og2b")))
        ok(bk2._needs_fq is False,
           "open-gate: verified clean_start clears the FQ-required state")

        cfg3 = fresh_cfg("gate_params")
        def write_wrong_params(b):
            _write_rows(cfg3, [
                _gate_row("/" + pg, q={"cap": "0"}),
                _gate_row("/" + pg, q={"cap": "0"})])
            _write_device_beacon(cfg3)
        bk3 = _GateBk(cfg3, sink, [write_wrong_params])
        rec3 = asyncio.run(bk3.bk_open_url(_gate_url()))
        ok(rec3["verdict"] == "NAV_WRONG_PARAMS" and
           rec3["fq_required"] is True and bk3.returns == 1,
           "open-gate: NAV_WRONG_PARAMS fails closed, no retry")

        cfg5 = fresh_cfg("gate_hung")
        def write_hop_only(b):
            p = server.chain_plan("", "")
            _write_rows(cfg5, [_gate_row("/r", digest=p["digest"])])
        bk5 = _GateBk(cfg5, sink, [write_hop_only])
        rec5 = asyncio.run(bk5.bk_open_url(_gate_url()))
        ok(rec5["verdict"] == "NAV_NO_BEACON" and rec5["fq_required"] and
           rec5["state"] == "NAV_NO_BEACON",
           "open-gate: hung IN_FLIGHT hop decays to NAV_NO_BEACON after "
           "verify_s (never blocks forever)")

        cfg7 = fresh_cfg("gate_idle_ok")
        idle_noise = [_gate_row("/"),
                      _gate_row("/params", q={"json": "1"}),
                      _gate_row("/live/stream"),
                      _gate_row("/frames/f1.css"),
                      _gate_row("/" + pg, method="HEAD")]
        bk7 = _IdleBk(cfg7, sink, [write_good(cfg7)], idle_noise)
        rec7 = asyncio.run(bk7.bk_open_url(_gate_url()))
        ok(rec7["ok"] is True and rec7["verdict"] == "VERIFIED" and
           bk7.returns == 1 and not rec7.get("fq_required"),
           "open-gate: unrelated device GETs during IDLE do not abort; "
           "Return is sent and the open verifies")

        cfg8 = fresh_cfg("gate_idle_restore")
        idle_old = [_gate_row("/"), _gate_row("/live/stream"),
                    _gate_row("/" + pg)]
        bk8 = _IdleBk(cfg8, sink, [write_good8 := write_good(cfg8)], idle_old)
        rec8 = asyncio.run(bk8.bk_open_url(_gate_url()))
        ok(rec8["ok"] is True and rec8["verdict"] == "VERIFIED" and
           bk8.returns == 1 and rec8.get("ignored_idle_chain"),
           "open-gate: restored chain page GET during IDLE is ignored "
           "pre-commit; Return commits target and verifies")

        cfg9 = fresh_cfg("gate_idle_hop")
        bk9 = _IdleBk(cfg9, sink, [write_good(cfg9)], [_gate_row("/r")])
        rec9 = asyncio.run(bk9.bk_open_url(_gate_url()))
        ok(rec9["ok"] is True and rec9["verdict"] == "VERIFIED" and
           bk9.returns == 1 and rec9.get("ignored_idle_chain"),
           "open-gate: restored /r hop during IDLE is ignored pre-commit; "
           "commit proceeds")

        cfg6 = fresh_cfg("gate_held")
        with open(os.path.join(cfg6.state, "recovery-HOLD-OK.json"), "w") as fh:
            json.dump({"v": 1, "ok": True, "epoch": 1.0}, fh)
        bk6 = _GateBk(cfg6, sink, [])
        rec6 = asyncio.run(bk6.bk_open_url(_gate_url()))
        ok(rec6["verdict"] == "HOLD_REFUSED" and bk6.hid_calls == [] and
           os.path.getsize(os.path.join(cfg6.data, "w18-events.jsonl")) == 0,
           "open-gate: valid hold marker refuses before any FQ/tap/nav")
        ok("./pwn recover --clear-hold" in str(rec6.get("detail") or "") and
           "operator approval" in str(rec6.get("detail") or ""),
           "open-gate: hold refusal detail tells exact --clear-hold command")
    finally:
        os.environ.clear()
        os.environ.update(old)


class _EvalCleanBk(_CleanBk):
    """_CleanBk whose WebInspector eval helper is fakeable offline."""

    def __init__(self, cfg, sink, eval_out="ok", **sc):
        super(_EvalCleanBk, self).__init__(cfg, sink, **sc)
        self.eval_out = eval_out
        self.eval_calls = []

    def _pmd_webinspector(self, action, *args, timeout=15):
        return ["eval-helper", str(action)] + [str(a) for a in args]

    async def _exec(self, argv, timeout=120):
        if argv and argv[0] == "eval-helper":
            self.calls.append(list(argv))
            if len(argv) > 1 and argv[1] == "eval":
                self.eval_calls.append(list(argv))
                return 0, self.eval_out, ""
            return 0, "[]", ""
        return await super(_EvalCleanBk, self)._exec(argv, timeout)


def test_eval_blank_fq(tmp):
    old = dict(os.environ)
    try:
        os.environ.update({
            "W18_CLEAN_SETTLE_S": "0", "W18_CLEAN_TABS_WAIT": "0",
            "W18_CLEAN_REFRESH_S": "0", "W18_CLEAN_POLL_S": "0",
            "W18_CLEAN_ZERO_TIMEOUT": "0", "W18_CLEAN_NEWPID_TIMEOUT": "0",
            "W18_CLEAN_CLOSE_ROUNDS": "2", "W18_CLEAN_CYCLES": "2",
            "W18_HID_CLOSE_TAB_DELAY": "0", "W18_HID_START_DELAY": "0",
            "W18_HID_STEP_DELAY": "0", "W18_SKIP_FQ": "",
            "W18_FQ_PRECLOSE_SETTLE_S": "0",
            "W18_CLEAN_EVAL_BLANK_WAIT_S": "0",
            "W18_HID_TAB_SETTLE_S": "0", "W18_HID_TAB_SWIPE_DELAY_S": "0",
            "W18_HID_TAB_TAP_RETRY_S": "0",
        })
        sink = types.SimpleNamespace(emit=lambda *a, **k: None)
        chain_s = [{"page_id": "2", "page_key": "2",
                    "page_type": "web_page",
                    "bundle": "com.apple.mobilesafari", "app": "Safari",
                    "url": "https://example.test:8443/r/old1?pre=1"}]
        blank_s = [{"page_id": "9", "page_key": "9",
                    "page_type": "web_page",
                    "bundle": "com.apple.mobilesafari", "app": "Safari",
                    "url": "about:blank"}]

        cfg = _clean_cfg(tmp, "clean_eval_pre")
        bk = _EvalCleanBk(cfg, sink, pre_tabs=[chain_s, blank_s],
                          tabs=[blank_s])
        r = asyncio.run(bk.bk_clean_start(run=os.path.join(cfg.runs, "ep1")))
        pre = r.get("preclose") or {}
        ok(r["verified"] is True and pre.get("method") == "eval" and
           pre.get("cleared") is True and
           not any(c and c[0] == "hid" for c in bk.calls) and
           any(len(c) > 2 and c[0] == "eval-helper" and c[1] == "eval"
               and c[2] == "2" for c in bk.calls),
           "clean-start: preclose eval-blanks chain tab without HID ceremony")

        cfg2 = _clean_cfg(tmp, "clean_eval_fresh")
        bk2 = _EvalCleanBk(cfg2, sink, pre_tabs=None,
                           tabs=[chain_s, blank_s])
        r2 = asyncio.run(bk2.bk_clean_start(run=os.path.join(cfg2.runs, "ep2")))
        ok(r2["verified"] is True and r2.get("close_rounds") == 0 and
           not any(c and c[0] == "hid" for c in bk2.calls) and
           any(len(c) > 2 and c[0] == "eval-helper" and c[1] == "eval"
               and c[2] == "2" for c in bk2.calls),
           "clean-start: restored tab after relaunch is eval-blanked "
           "(no HID close round)")

        # eval JS error falls back to bounded HID cleanup, never success
        cfg3 = _clean_cfg(tmp, "clean_eval_err")
        bk3 = _EvalCleanBk(cfg3, sink, eval_out="err:boom",
                           pre_tabs=[chain_s, blank_s], tabs=[blank_s])
        r3 = asyncio.run(bk3.bk_clean_start(run=os.path.join(cfg3.runs, "ep3")))
        pre3 = r3.get("preclose") or {}
        ok(r3["verified"] is True and pre3.get("method") == "hid" and
           pre3.get("cleared") is True and
           any(c and c[0] == "hid" for c in bk3.calls),
           "clean-start: eval JS error falls back to bounded HID close")
    finally:
        os.environ.clear()
        os.environ.update(old)


class _EvalOpenBk(B.AirBackend):
    def __init__(self, cfg, sink, tabs, behavior=None):
        super(_EvalOpenBk, self).__init__(cfg, sink)
        self.tabs = tabs
        self.behavior = behavior or {}
        self.calls = []
        self.eval_calls = 0

    async def bk_ensure_safari(self):
        return True

    async def _opened_tabs(self):
        return self.tabs

    def _pmd_webinspector(self, action, *args, timeout=15):
        return ["eval-helper", str(action)] + [str(a) for a in args]

    async def _exec(self, argv, timeout=120):
        self.calls.append(list(argv))
        if (argv and argv[0] == "eval-helper" and len(argv) > 1
                and argv[1] == "eval"):
            self.eval_calls += 1
            fn = self.behavior.get("eval")
            if fn is not None:
                return fn(self, self.eval_calls)
            return 0, "ok", ""
        return 0, "", ""


def _eval_tab(page_id="1", url="about:blank"):
    return [{"page_id": page_id, "page_key": page_id,
             "page_type": "web_page",
             "bundle": "com.apple.mobilesafari", "app": "Safari",
             "url": url}]


def test_eval_open_safety(tmp):
    ok(B.AirBackend._select_safari_tab(
        _eval_tab("1", "https://example.test/r"))[0] == "1",
        "eval: single Safari web_page selected")
    ok(B.AirBackend._select_safari_tab([
        {"page_id": "7", "page_type": "web_page",
         "bundle": "com.example.other", "app": "Other",
         "url": "https://example.test/r"}])[0] is None,
        "eval: non-Safari web page is never eligible")
    ok(B.AirBackend._select_safari_tab(
        _eval_tab("1") + _eval_tab("2"))[1] == "ambiguous-safari",
        "eval: multiple unmarked Safari tabs refuse instead of guessing")
    two = _eval_tab("1", "https://example.test/a") + _eval_tab(
        "2", "https://example.test/b")
    two[1]["active"] = True
    ok(B.AirBackend._select_safari_tab(two)[0] == "2",
        "eval: explicit active Safari tab wins")
    ok(B.AirBackend._select_safari_tab(
        _eval_tab("1", "about:blank"), require_nonblank=True)[0] is None,
        "eval: about:blank is not a chain tab target")
    ok(B.AirBackend._eval_output_ok("ok", 0) and
       B.AirBackend._eval_output_ok('"ok"', 0) and
       not B.AirBackend._eval_output_ok("err:boom", 0) and
       not B.AirBackend._eval_output_ok("ok", 1) and
       not B.AirBackend._eval_output_ok("", 0),
       "eval: only rc=0 + ok is committed success (JS err fails closed)")

    old = dict(os.environ)
    try:
        os.environ.update({
            "W18_OPEN_MODE": "eval", "W18_OPEN_VERIFY_S": "0.05",
            "W18_OPEN_ATTEMPTS": "2", "W18_OPEN_RETRY_S": "0",
        })
        sink = types.SimpleNamespace(emit=lambda *a, **k: None)
        url = "https://example.test:8443/r"

        cfg = _clean_cfg(tmp, "eval_open_retry")
        open(os.path.join(cfg.data, "beacons.log"), "w").close()
        open(os.path.join(cfg.data, "w18-events.jsonl"), "w").close()

        def eval_retry(b, n):
            if n == 1:
                return 0, "err:boom", ""
            p = server.chain_plan("", "")
            _write_rows(cfg, [
                _gate_row("/r", digest=p["digest"]),
                _gate_row("/" + server.PAGE, q=dict(p["pairs"]),
                          digest=p["digest"])])
            with open(os.path.join(cfg.data, "beacons.log"), "a") as fh:
                fh.write("2026-12-24T00:00:01Z 1.2.3.4 "
                         "/beacon/probe?{} 204 -\n")
            return 0, "ok", ""
        bk = _EvalOpenBk(cfg, sink, _eval_tab("1"), {"eval": eval_retry})
        rec = asyncio.run(bk.bk_open_url(url))
        ok(rec["ok"] is True and rec["verdict"] == "VERIFIED" and
           rec["attempt"] == 2 and bk.eval_calls == 2,
           "eval: JS error is not committed and retries boundedly")

        cfg2 = _clean_cfg(tmp, "eval_open_err")
        open(os.path.join(cfg2.data, "beacons.log"), "w").close()
        open(os.path.join(cfg2.data, "w18-events.jsonl"), "w").close()
        bk2 = _EvalOpenBk(cfg2, sink, _eval_tab("1"),
                          {"eval": lambda b, n: (0, "err:boom", "")})
        rec2 = asyncio.run(bk2.bk_open_url(url))
        ok(rec2["ok"] is False and rec2["verdict"] == "NO_NAV" and
           rec2.get("state") == "NO_NAV" and
           not rec2.get("committed_at") and not bk2._needs_fq and
           bk2.eval_calls == 2,
           "eval: repeated JS error fails closed without FQ lockout")

        cfg3 = _clean_cfg(tmp, "eval_open_multitab")
        open(os.path.join(cfg3.data, "beacons.log"), "w").close()
        open(os.path.join(cfg3.data, "w18-events.jsonl"), "w").close()
        bk3 = _EvalOpenBk(cfg3, sink,
                          _eval_tab("1") + _eval_tab("2"))
        rec3 = asyncio.run(bk3.bk_open_url(url))
        ok(rec3["ok"] is False and rec3["verdict"] == "NO_NAV" and
           "ambiguous-safari" in (rec3.get("detail") or "") and
           bk3.eval_calls == 0,
           "eval: multi-tab selection refuses without navigating a tab")

        cfg4 = _clean_cfg(tmp, "eval_open_held")
        open(os.path.join(cfg4.data, "beacons.log"), "w").close()
        open(os.path.join(cfg4.data, "w18-events.jsonl"), "w").close()
        with open(os.path.join(cfg4.state, "recovery-HOLD-OK.json"),
                  "w") as fh:
            json.dump({"v": 1, "ok": True, "epoch": 1.0}, fh)
        bk4 = _EvalOpenBk(cfg4, sink, _eval_tab("1"))
        rec4 = asyncio.run(bk4.bk_open_url(url))
        ok(rec4["verdict"] == "HOLD_REFUSED" and
           rec4.get("state") == "HELD" and bk4.calls == [] and
           bk4.eval_calls == 0,
           "eval: hold guard refusal preserves HOLD_REFUSED/HELD")
    finally:
        os.environ.clear()
        os.environ.update(old)


class _LiveBk(B.AirBackend):
    def __init__(self, cfg, sink, wc, tabs):
        super(_LiveBk, self).__init__(cfg, sink)
        self.wc = wc
        self.tabs = tabs

    async def _proc_wc_text(self):
        return "".join('{"pid":"%s"}\n' % p for p in self.wc)

    async def _opened_tabs(self):
        return self.tabs


def test_live_chain_check(tmp):
    sink = types.SimpleNamespace(emit=lambda *a, **k: None)
    cfg = _clean_cfg(tmp, "live_chain")
    chain = _eval_tab("1", "https://example.test:8443/r")
    blank = _eval_tab("1", "about:blank")
    bk = _LiveBk(cfg, sink, ["77"], chain)
    r = asyncio.run(bk.bk_live_chain_check("https://example.test:8443/r"))
    ok(r["ok"] is True and r["wc_pids"] == ["77"] and
       r["chain_tabs"] and r["chain_tabs"][0]["page_id"] == "1",
       "live-chain: WebContent + Safari chain tab passes")
    bk2 = _LiveBk(cfg, sink, [], chain)
    r2 = asyncio.run(bk2.bk_live_chain_check("https://example.test:8443/r"))
    ok(r2["ok"] is False and "WebContent" in (r2.get("detail") or ""),
       "live-chain: missing WebContent fails")
    bk3 = _LiveBk(cfg, sink, ["77"], blank)
    r3 = asyncio.run(bk3.bk_live_chain_check("https://example.test:8443/r"))
    ok(r3["ok"] is False and "chain page" in (r3.get("detail") or ""),
       "live-chain: about:blank tab is not a live chain page")


# ----------------------------------------- host-side effective-pair consumers
def test_host_plan_consumers():
    ok(arroll.cap_wanted("https://x/r?nc=1") is True,
       "host: cap_wanted resolves short /r levers via effective plan (cap=1)")
    ok(arroll.cap_wanted("https://x/r", plan={"pairs": [("cap", "0")]})
       is False,
       "host: transaction plan overrides short-URL re-parsing for cap")
    ok(arroll.halfboard_wanted("https://x/r?halfauto=0") is False and
       arroll.halfboard_wanted("https://x/r?halfauto=0",
                               plan={"pairs": [("halfauto", "1")]}) is True,
       "host: halfboard_wanted consumes plan pairs (override no longer "
       "lost on a short URL)")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        test_short_route(tmp)
        test_automation_config(tmp)
        test_hid_helpers()
        test_lockstate()
        test_hold_from_runlog(tmp)
        test_driver_short_url()
        test_arroll_noautomation(tmp)
        test_attach_config(tmp)
        test_hid_transient_and_first_beacon(tmp)
        test_hid_text_chunking(tmp)
        test_chain_plan_matrix()
        test_clean_start_policy(tmp)
        test_eval_blank_fq(tmp)
        test_open_gate_matrix(tmp)
        test_eval_open_safety(tmp)
        test_live_chain_check(tmp)
        test_host_plan_consumers()
    print("ALL PASS (%d checks)" % N[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
