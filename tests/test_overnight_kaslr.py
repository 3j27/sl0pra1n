#!/usr/bin/env python3
"""Offline tests for tools/overnight_kaslr.py and ./pwn kaslr dispatch.

No device, network, or subprocess device calls: all subprocess/time/device
helpers are mocked.  Run: python3 tests/test_overnight_kaslr.py
"""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import types
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


def load_overnight():
    path = os.path.join(ROOT, "tools", "overnight_kaslr.py")
    spec = importlib.util.spec_from_file_location("overnight_kaslr_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = load_overnight()


class Patches(object):
    def __init__(self):
        self.old = []

    def set(self, obj, name, value):
        self.old.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)

    def restore(self):
        for obj, name, val in reversed(self.old):
            setattr(obj, name, val)
        self.old = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.restore()


class TempEnv(object):
    """Point all overnight output/data paths at a temp dir; restore after."""

    def __init__(self):
        self.td = tempfile.TemporaryDirectory()
        self.p = Patches()

    def __enter__(self):
        base = Path(self.td.name)
        out = base / "out"
        out.mkdir(parents=True)
        data = base / "data"
        (data / "state").mkdir(parents=True)
        kc = base / "kernelcache"
        kc.write_text("dummy")
        self.out = out
        self.data = data
        self.p.set(M, "OUT", out)
        self.p.set(M, "LOG", out / "overnight.log")
        self.p.set(M, "STATS", out / "stats.jsonl")
        self.p.set(M, "SLIDES", out / "slides.jsonl")
        self.p.set(M, "SUMMARY", out / "summary.json")
        self.p.set(M, "DATA_DIR", data)
        self.p.set(M, "RECOVERY_STATE", data / "state" / "recovery.json")
        self.p.set(M, "RECOVERY_PASSES", data / "state" / "recovery-passes.jsonl")
        self.p.set(M, "HOLD_MARKER", data / "state" / "recovery-HOLD-OK.json")
        self.p.set(M, "KC", str(kc))
        self.p.set(M, "resolve_kernelcache_for_run", lambda args: {
            "path": M.KC, "source": "test", "size": 5,
            "sha256": "0" * 64,
            "uuid": "A5A62616-FA9C-337E-9C97-41BB2D427C63"})
        self.p.set(M, "MAX_CYCLES", 0)
        self.p.set(M, "REPLICATES_PER_BOOT", 5)
        self.p.set(M, "REPLICATES_PER_PAGE", 2)
        self.p.set(M, "MAX_PAGES", 5)
        self.p.set(M, "MAX_SAMPLES", 220)
        self.p.set(M, "PACE_MS", 100)
        self.p.set(M, "PREFLIGHT", False)
        self.p.set(M, "RECOVER_TIMEOUT", 300.0)
        self.p.set(M, "MAX_BAD_BOOTS", 0)
        self.p.set(M, "HOLD_ATTEMPTS", 2)
        self.p.set(M, "MAX_HOLD_ATTEMPTS", 2)
        self.p.set(M, "CLEANUP", True)
        self.p.set(M, "EXPECTED_KC_UUID", "A5A62616-FA9C-337E-9C97-41BB2D427C63")
        self.p.set(M, "LAST_NEEDLE", {"needle": ""})
        return self

    def __exit__(self, *exc):
        self.p.restore()
        self.td.cleanup()


def ready_info(S="0x111"):
    return {"hasSys": True, "g": 1, "S": S, "frame": True,
            "hasSet": True, "href": "https://sl0p.ra1n/", "widgetK": "—"}


def base_rec(cycle=1):
    return {
        "cycle": cycle, "started_at": M.now_iso(), "pages": [],
        "hold_ok": False, "hold_attempts": 0, "slide": None,
        "boot_session": "", "S": "",
    }


def write_marker(env, boot="BOOT-NEW", ok_val=True):
    env.p.set(M, "HOLD_MARKER", env.data / "state" / "recovery-HOLD-OK.json")
    M.HOLD_MARKER.write_text(json.dumps({"v": 1, "ok": ok_val,
                                         "verified": True, "boot": boot}))


# ------------------------------------------------------- classification
def test_recovery_classification():
    v, d = M.classify_recovery(
        1, {"state": "POOL2", "verdict": "D_ZERO", "probeD": "0x0"},
        {"verdict": "D_ZERO", "D": "0x0"})
    ok(v == "D_ZERO" and "probeD=0x0" in d,
       "classify: recover D_ZERO verdict -> D_ZERO with probeD detail")
    v, _ = M.classify_recovery(7, {"verdict": "BOOT_MISMATCH"})
    ok(v == "BOOT_MISMATCH", "classify: exit 7/BOOT_MISMATCH -> BOOT_MISMATCH")
    v, _ = M.classify_recovery(124, {"verdict": "D_ZERO"})
    ok(v == "TIMEOUT", "classify: timeout rc 124 wins as TIMEOUT")
    v, _ = M.classify_recovery(1, {"verdict": "RELOAD"})
    ok(v == "RELOAD", "classify: RELOAD verdict")
    v, _ = M.classify_recovery(1, {"verdict": "STAGE_BAD"})
    ok(v == "OTHER", "classify: unknown failure -> OTHER")
    v, _ = M.classify_recovery(0, {"state": "HOLD_OK", "verdict": "HOLD_OK"})
    ok(v == "HOLD_OK", "classify: rc 0 + HOLD_OK -> HOLD_OK")
    v, _ = M.classify_recovery(
        3, {"state": "BUSY", "verdict": "BUSY",
            "last_pass": {"verdict": "D_ZERO"}})
    ok(v == "BUSY", "classify: BUSY rc 3 wins over stale last_pass D_ZERO")


def test_d_zero_cycle_fast_reboot():
    with TempEnv() as env, Patches() as p:
        calls = []
        p.set(M, "get_boot_id", lambda: "BOOT-OLD")
        p.set(M, "reboot_and_wait", lambda old, timeout=140: "BOOT-NEW")
        p.set(M, "restart_server", lambda: (calls.append("server"),
                                            "https://x:8443")[1])
        def rec_hold(base):
            calls.append("recover")
            return {"ok": False, "verdict": "D_ZERO", "detail": "rc=1 D_ZERO",
                    "rc": 1, "probeD": "0x0", "info": None}
        p.set(M, "recover_hold", rec_hold)
        p.set(M, "fresh_run", lambda S: calls.append("fresh") or {})
        rec, bad = M.run_cycle(1, base_rec())
        ok(bad is True and rec["boot_outcome"] == "D_ZERO",
           "d_zero: cycle classified bad boot with boot_outcome=D_ZERO")
        ok(rec["hold_attempts"] == 1 and calls.count("recover") == 1,
           "d_zero: fast-fail ends cycle with no wasted retry")
        ok(rec["probeD"] == "0x0" and "fresh" not in calls,
           "d_zero: probeD recorded and no capture attempted")

        # BOOT_MISMATCH also fast-fails without retry
        calls[:] = []
        def rec_bm(base):
            calls.append("recover")
            return {"ok": False, "verdict": "BOOT_MISMATCH", "detail": "rc=7",
                    "rc": 7, "probeD": "", "info": None}
        p.set(M, "recover_hold", rec_bm)
        rec2, bad2 = M.run_cycle(2, base_rec(2))
        ok(bad2 is True and rec2["boot_outcome"] == "BOOT_MISMATCH" and
           rec2["hold_attempts"] == 1,
           "boot_mismatch: fast-fail ends cycle with one attempt")


def test_hold_failure_retry():
    with TempEnv() as env, Patches() as p:
        p.set(M, "REPLICATES_PER_BOOT", 1)
        p.set(M, "get_boot_id", lambda: "BOOT-OLD")
        p.set(M, "reboot_and_wait", lambda old, timeout=140: "BOOT-NEW")
        p.set(M, "restart_server", lambda: "https://x:8443")
        seq = [
            {"ok": False, "verdict": "RELOAD", "detail": "reload", "rc": 1,
             "probeD": "", "info": None},
            {"ok": True, "verdict": "HOLD_OK", "detail": "rc=0", "rc": 0,
             "probeD": "0x123", "info": ready_info("0x111")},
        ]
        p.set(M, "recover_hold", lambda base: seq.pop(0))
        p.set(M, "page_ready", lambda timeout=45: ready_info("0x111"))
        p.set(M, "fresh_run", lambda S: {"running": False, "stop": "max-samples",
                                         "samples": 5, "chainPages": 0,
                                         "chainBest": 0, "elapsedMs": 500,
                                         "transport": "w18eval_poll"})
        p.set(M, "cleanup_after_run", lambda max_files=None: {
            "enabled": True, "skipped": False, "matched": 0, "truncated": 0,
            "bfree_before": 1, "bfree_after": 1})
        rec, bad = M.run_cycle(1, base_rec())
        ok(bad is False and rec["hold_ok"] and rec["hold_attempts"] == 2 and
           [x["verdict"] for x in rec["hold_verdicts"]] == ["RELOAD", "HOLD_OK"],
           "hold: RELOAD retried once then HOLD_OK succeeds")
        ok(rec["probeD"] == "0x123", "hold: probeD captured from HOLD_OK pass")

        # TIMEOUT/OTHER retries exhausted -> hold_failed / reboot next cycle
        seq2 = [
            {"ok": False, "verdict": "TIMEOUT", "detail": "timeout", "rc": 124,
             "probeD": "", "info": None},
            {"ok": False, "verdict": "TIMEOUT", "detail": "timeout", "rc": 124,
             "probeD": "", "info": None},
        ]
        p.set(M, "recover_hold", lambda base: seq2.pop(0))
        rec2, bad2 = M.run_cycle(2, base_rec(2))
        ok(bad2 is True and rec2["error"] == "hold_failed" and
           rec2["hold_attempts"] == 2 and
           rec2["boot_outcome"] == "HOLD_FAILED",
           "hold: TIMEOUT retried to bound then reboot decision")


def test_preflight_bad_draw():
    with TempEnv() as env, Patches() as p:
        p.set(M, "PREFLIGHT", True)
        p.set(M, "get_boot_id", lambda: "BOOT-OLD")
        p.set(M, "reboot_and_wait", lambda old, timeout=140: "BOOT-NEW")
        p.set(M, "preflight_probe", lambda: {
            "enabled": True, "verdict": "BAD-DRAW", "d": "0x0",
            "boot": "BOOT-NEW", "rc": 0})
        p.set(M, "restart_server",
              lambda: (_ for _ in ()).throw(AssertionError("server called")))
        p.set(M, "recover_hold",
              lambda base: (_ for _ in ()).throw(AssertionError("recover called")))
        rec, bad = M.run_cycle(1, base_rec())
        ok(bad is True and rec["boot_outcome"] == "BAD-DRAW" and
           rec["probeD"] == "0x0",
           "preflight: BAD-DRAW ends boot cycle before server/recover")


# --------------------------------------------------- good boot / replicates
def test_good_boot_reuse_and_fresh_hold_ordering():
    with TempEnv() as env, Patches() as p:
        events = []
        p.set(M, "REPLICATES_PER_BOOT", 3)
        p.set(M, "HOLD_ATTEMPTS", 2)
        p.set(M, "get_boot_id", lambda: "BOOT-NEW")
        p.set(M, "reboot_and_wait", lambda old, timeout=140: "BOOT-NEW")
        p.set(M, "restart_server", lambda: "https://x:8443")
        def rec_hold(base):
            events.append("recover")
            return {"ok": True, "verdict": "HOLD_OK", "detail": "rc=0",
                    "rc": 0, "probeD": "0x55", "info": ready_info("0x111")}
        p.set(M, "recover_hold", rec_hold)
        p.set(M, "page_ready", lambda timeout=45: (events.append("page_ready"),
                                                   ready_info("0x111"))[1])
        p.set(M, "reload_page",
              lambda: (_ for _ in ()).throw(
                  AssertionError("reload must not be used")))
        p.set(M, "blank_page_for_fresh_hold",
              lambda: events.append("blank") or {"blanking": True})
        def fresh_run(S):
            events.append("fresh_run")
            return {"running": False, "stop": "max-samples", "samples": 3,
                    "chainPages": 0, "chainBest": 0, "elapsedMs": 300,
                    "transport": "w18eval_poll", "wrapper_seconds": 1.2}
        p.set(M, "fresh_run", fresh_run)
        p.set(M, "cleanup_after_run",
              lambda max_files=None: (events.append("cleanup") or {
                  "enabled": True, "skipped": False, "matched": 2,
                  "truncated": 2, "bfree_before": 100, "bfree_after": 200}))

        rec, bad = M.run_cycle(1, base_rec())
        ok(bad is False and rec["hold_ok"] and rec["replicate_count"] == 3,
           "reuse: good boot runs N=3 replicates in one cycle")
        ok(rec["boot_reused"] is True and
           [pg["replicate_index"] for pg in rec["pages"]] == [1, 2, 3],
           "reuse: replicate indices and boot reuse accounting recorded")
        ok(events.count("fresh_run") == 3 and events.count("blank") == 1 and
           events.count("recover") == 2,
           "reuse: one fresh_run per hold; reuse page then blank+recover")
        # Replicate 2 reuses the still-held page (no reload/recover);
        # replicate 3 hits the per-page cap and blanks+recovers on same boot.
        seq = [e for e in events if e in ("fresh_run", "cleanup", "blank",
                                          "reload", "recover")]
        expected = ["recover", "fresh_run", "cleanup",
                    "fresh_run", "cleanup",
                    "blank", "recover", "fresh_run", "cleanup"]
        ok(seq == expected,
           "reuse: strict one-replicate-per-page sequencing with reuse cap")
        ok([pg.get("refresh_method") for pg in rec["pages"]] ==
           ["initial", "reuse", "blank_recover"],
           "reuse: refresh method recorded per replicate")
        ok(all(pg.get("cleanup", {}).get("truncated") == 2 for pg in rec["pages"]),
           "cleanup: post-run cleanup result recorded per replicate")

        # held_page_ready confirms same boot/S without touching the page.
        p.set(M, "get_boot_id", lambda: "BOOT-NEW")
        p.set(M, "page_ready", lambda timeout=10: ready_info("0x111"))
        info = M.held_page_ready("BOOT-NEW", "0x111")
        ok(info and info.get("refresh_method") == "reuse",
           "reuse: held_page_ready accepts matching live page")
        ok(M.held_page_ready("BOOT-OTHER", "0x111") is None,
           "reuse: held_page_ready rejects boot change")
        ok(M.held_page_ready("BOOT-NEW", "0x222") is None,
           "reuse: held_page_ready rejects S change")

        # refresh_hold_after_page blanks then recovers on same boot; rejects
        # boot/S changes; retries recover and returns None when all fail.
        blank_calls = []
        p.set(M, "blank_page_for_fresh_hold",
              lambda: blank_calls.append("blank") or {"blanking": True})
        p.set(M, "recover_hold", lambda base: {
            "ok": True, "verdict": "HOLD_OK", "detail": "rc=0", "rc": 0,
            "probeD": "", "info": ready_info("0x111")})
        info = M.refresh_hold_after_page("https://x:8443", "BOOT-NEW", "0x111")
        ok(info and info["S"] == "0x111" and
           info.get("refresh_method") == "blank_recover" and
           blank_calls == ["blank"],
           "refresh: blank+recover same boot/S succeeds")
        p.set(M, "get_boot_id", lambda: "BOOT-OTHER")
        ok(M.refresh_hold_after_page("https://x:8443", "BOOT-NEW", "0x111") is None,
           "refresh: boot change rejected")
        p.set(M, "get_boot_id", lambda: "BOOT-NEW")
        p.set(M, "recover_hold", lambda base: {
            "ok": True, "verdict": "HOLD_OK", "detail": "rc=0", "rc": 0,
            "probeD": "", "info": ready_info("0x222")})
        ok(M.refresh_hold_after_page("https://x:8443", "BOOT-NEW", "0x111") is None,
           "refresh: S change rejected")
        fails = []
        def fail_recover(base):
            fails.append("recover")
            return {"ok": False, "verdict": "RELOAD", "detail": "reload",
                    "rc": 1, "probeD": "", "info": None}
        p.set(M, "recover_hold", fail_recover)
        ok(M.refresh_hold_after_page("https://x:8443", "BOOT-NEW", "0x111") is None
           and len(fails) == M.HOLD_ATTEMPTS,
           "refresh: failed recover retries HOLD_ATTEMPTS then returns None")

        # fresh_hold_after_page rejects boot or S change / failed recover
        p.set(M, "get_boot_id", lambda: "BOOT-NEW")
        p.set(M, "recover_hold", lambda base: {
            "ok": True, "verdict": "HOLD_OK", "detail": "rc=0", "rc": 0,
            "probeD": "", "info": ready_info("0x111")})
        info = M.fresh_hold_after_page("https://x:8443", "BOOT-NEW", "0x111")
        ok(info and info["S"] == "0x111",
           "fresh_hold: same boot + same S succeeds")
        p.set(M, "get_boot_id", lambda: "BOOT-OTHER")
        ok(M.fresh_hold_after_page("https://x:8443", "BOOT-NEW", "0x111") is None,
           "fresh_hold: boot change rejected")
        p.set(M, "get_boot_id", lambda: "BOOT-NEW")
        p.set(M, "recover_hold", lambda base: {
            "ok": True, "verdict": "HOLD_OK", "detail": "rc=0", "rc": 0,
            "probeD": "", "info": ready_info("0x222")})
        ok(M.fresh_hold_after_page("https://x:8443", "BOOT-NEW", "0x111") is None,
           "fresh_hold: S change rejected")
        p.set(M, "recover_hold", lambda base: {
            "ok": False, "verdict": "RELOAD", "detail": "reload", "rc": 1,
            "probeD": "", "info": None})
        ok(M.fresh_hold_after_page("https://x:8443", "BOOT-NEW", "0x111") is None,
           "fresh_hold: failed recover returns None")


# -------------------------------------------------------- vote/publish
def _chain_fresh():
    return {
        "running": False, "stop": "chain-found s=7 best=4", "samples": 7,
        "ok": 7, "fail": 0, "chainPages": 1, "chainBest": 4,
        "elapsedMs": 1234, "transport": "w18eval_poll",
        "wrapper_seconds": 2.5, "hitSample": 7,
        "chainDetails": [{"links": [{"retLo": "0xfffffe0000123456"},
                                    {"retLo": "0xfffffe0000234567"}]}],
    }


def _decisive_vote(uuid=None):
    return {
        "kernel_uuid": uuid or "A5A62616-FA9C-337E-9C97-41BB2D427C63",
        "best_slide": "0x40000000", "best_votes": 8,
        "runner_up_votes": 2,
        "top": [{"slide": "0x40000000", "votes": 8},
                {"slide": "0x44000000", "votes": 2}],
    }


def test_vote_uuid_assertion():
    with TempEnv() as env, Patches() as p:
        p.set(M, "run_capture", lambda *a, **k: (
            0, json.dumps(_decisive_vote("DEAD-BEEF")), ""))
        v = M.host_vote([0x12345678])
        ok(v.get("error") == "kernel-uuid-mismatch" and
           v.get("expected_kernel_uuid") == "A5A62616-FA9C-337E-9C97-41BB2D427C63",
           "vote: kernel UUID mismatch refused with expected/actual recorded")
        p.set(M, "run_capture", lambda *a, **k: (
            0, json.dumps(_decisive_vote()), ""))
        v2 = M.host_vote([0x12345678])
        ok("error" not in v2 and v2.get("best_slide") == "0x40000000",
           "vote: matching kernel UUID accepted")
        # run_cycle refuses publish on vote UUID mismatch
        p.set(M, "get_boot_id", lambda: "BOOT-NEW")
        p.set(M, "reboot_and_wait", lambda old, timeout=140: "BOOT-NEW")
        p.set(M, "restart_server", lambda: "https://x:8443")
        p.set(M, "recover_hold", lambda base: {
            "ok": True, "verdict": "HOLD_OK", "detail": "rc=0", "rc": 0,
            "probeD": "0x1", "info": ready_info("0x111")})
        p.set(M, "page_ready", lambda timeout=45: ready_info("0x111"))
        p.set(M, "fresh_run", lambda S: _chain_fresh())
        p.set(M, "cleanup_after_run", lambda max_files=None: {
            "enabled": True, "skipped": False, "matched": 0, "truncated": 0,
            "bfree_before": 1, "bfree_after": 1})
        p.set(M, "host_vote", lambda returns: {
            "error": "kernel-uuid-mismatch", "expected_kernel_uuid": "A",
            "kernel_uuid": "B"})
        p.set(M, "publish_slide",
              lambda *a, **k: (_ for _ in ()).throw(AssertionError("publish called")))
        rec, bad = M.run_cycle(1, base_rec())
        ok(rec["pages"][0]["result"] == "vote_error" and
           rec["error"].startswith("vote_error:kernel-uuid-mismatch"),
           "vote: UUID mismatch records error and refuses publish")


def test_publish_precheck_refusal_and_verify():
    with TempEnv() as env, Patches() as p:
        p.set(M, "REPLICATES_PER_BOOT", 1)
        p.set(M, "reboot_and_wait", lambda old, timeout=140: "BOOT-NEW")
        p.set(M, "restart_server", lambda: "https://x:8443")
        p.set(M, "recover_hold", lambda base: {
            "ok": True, "verdict": "HOLD_OK", "detail": "rc=0", "rc": 0,
            "probeD": "0x1", "info": ready_info("0x111")})
        p.set(M, "page_ready", lambda timeout=45: ready_info("0x111"))
        p.set(M, "fresh_run", lambda S: _chain_fresh())
        p.set(M, "cleanup_after_run", lambda max_files=None: {
            "enabled": True, "skipped": False, "matched": 0, "truncated": 0,
            "bfree_before": 1, "bfree_after": 1})
        p.set(M, "host_vote", lambda returns: _decisive_vote())
        published = []
        p.set(M, "publish_slide",
              lambda *a, **k: published.append(a) or {
                  "parent": {"slide": 0x40000000, "boot": "BOOT-NEW"},
                  "iframe": {"slide": 0x40000000, "boot": "BOOT-NEW"},
                  "widgetK": "0x40000000"})

        # boot mismatch
        p.set(M, "get_boot_id", lambda: "BOOT-OTHER")
        p.set(M, "page_info", lambda needle="": ready_info("0x111"))
        write_marker(env)
        rec, _ = M.run_cycle(1, base_rec())
        ok(not published and rec["pages"][0]["result"] == "publish_refused" and
           rec["pages"][0]["publish_boot_match"] is False and
           rec["error"] == "publish_precheck_failed",
           "publish: boot mismatch before publish refuses and records match=false")

        # S mismatch
        p.set(M, "get_boot_id", lambda: "BOOT-NEW")
        p.set(M, "page_info", lambda needle="": ready_info("0x222"))
        rec, _ = M.run_cycle(2, base_rec(2))
        ok(not published and rec["pages"][0]["result"] == "publish_refused" and
           rec["pages"][0]["publish_boot_match"] is False,
           "publish: page S mismatch before publish refuses")

        # hold marker missing
        p.set(M, "page_info", lambda needle="": ready_info("0x111"))
        if M.HOLD_MARKER.exists():
            M.HOLD_MARKER.unlink()
        rec, _ = M.run_cycle(3, base_rec(3))
        ok(not published and rec["pages"][0]["publish_boot_match"] is False,
           "publish: missing hold marker before publish refuses")

        # success path: boot/S/page/marker match, post-publish verify ok
        write_marker(env)
        rec, bad = M.run_cycle(4, base_rec(4))
        pg = rec["pages"][0]
        ok(published and pg["result"] == "slide" and
           pg["publish_boot_match"] is True and pg["publish_verified"] is True and
           pg["publish_post_boot_match"] is True and rec["slide"] == "0x40000000",
           "publish: success records precheck match, verified publish, post boot")
        ok(rec["hit_sample"] == 7 and pg["hit_sample"] == 7 and
           pg["capture_transport"] == "w18eval_poll" and
           pg["capture_wrapper_seconds"] == 2.5 and
           pg["capture_inpage_elapsedMs"] == 1234,
           "capture: transport/wrapper/in-page elapsed/hit sample recorded")

        # verify_publish_result rejects each mismatch
        good_pub = {"parent": {"slide": 0x40000000, "boot": "BOOT-NEW"},
                    "iframe": {"slide": 0x40000000, "boot": "BOOT-NEW"},
                    "widgetK": "0x40000000"}
        ok(M.verify_publish_result(good_pub, "0x40000000", "BOOT-NEW") is True,
           "publish verify: all matching fields accepted")
        bad_parent = dict(good_pub, parent={"slide": 0x44000000, "boot": "BOOT-NEW"})
        bad_iframe = dict(good_pub, iframe={"slide": 0x44000000, "boot": "BOOT-NEW"})
        bad_widget = dict(good_pub, widgetK="0x44000000")
        bad_boot = dict(good_pub, parent={"slide": 0x40000000, "boot": "OTHER"})
        ok(not M.verify_publish_result(bad_parent, "0x40000000", "BOOT-NEW") and
           not M.verify_publish_result(bad_iframe, "0x40000000", "BOOT-NEW") and
           not M.verify_publish_result(bad_widget, "0x40000000", "BOOT-NEW") and
           not M.verify_publish_result(bad_boot, "0x40000000", "BOOT-NEW"),
           "publish verify: parent/iframe/widgetK/boot mismatches rejected")


# ----------------------------------------------------------- capture
def test_fresh_run_transport_and_fallback():
    with TempEnv() as env, Patches() as p:
        p.set(M, "MAX_SAMPLES", 300)
        p.set(M, "PACE_MS", 100)
        p.set(M, "CAPTURE_MARGIN_S", 120.0)
        cmds = []
        def fake_capture(cmd, timeout=30, cwd=None, env=None):
            cmds.append((cmd, timeout))
            doc = {"url": "https://sl0p.ra1n/", "start": "started",
                   "state": {"running": False, "stop": "max-samples",
                             "samples": 4, "elapsedMs": 900,
                             "chainPages": 0, "chainBest": 0},
                   "elapsed": 1.1, "polls": 2, "timeout": False}
            return 0, json.dumps(doc), ""
        p.set(M, "run_capture", fake_capture)
        st = M.fresh_run("0x111")
        ok(st.get("transport") == "w18eval_poll" and
           st.get("elapsedMs") == 900 and
           isinstance(st.get("wrapper_seconds"), (int, float)),
           "capture: persistent poll helper used and elapsed/wrapper recorded")
        cmd, timeout = cmds[0]
        ok(str(M.W18EVAL_POLL) in cmd and "@" in cmd[4] and
           "w18eval_poll.py" in " ".join(cmd),
           "capture: helper receives @start file and state expr")
        # timeout derived from 300 * 100ms + 120s margin = 150s, not 80s
        to_idx = cmd.index("--timeout") + 1
        ok(float(cmd[to_idx]) >= 149.0 and timeout >= 175.0,
           "capture: timeout derived from maxSamples*paceMs + margin")
        body = (env.out / "overnight_fresh_body.js").read_text()
        ok('"maxSamples": 300' in body and '"paceMs": 100' in body and
           '"xattrMode": "lzfse"' in body,
           "capture: cfg honors OVERNIGHT_MAX_SAMPLES/OVERNIGHT_PACE_MS and xattrMode")
        p.set(M, "XATTR_MODE", "lzbitmap")
        st_lb = M.fresh_run("0x111")
        body_lb = (env.out / "overnight_fresh_body.js").read_text()
        ok(st_lb.get("transport") == "w18eval_poll" and
           '"xattrMode": "lzbitmap"' in body_lb,
           "capture: xattrMode lzbitmap is written into the fresh harness cfg")

        # fallback on helper error
        p.set(M, "time", types.SimpleNamespace(
            time=lambda: 100.0, sleep=lambda s: None))
        p.set(M, "run_capture", lambda *a, **k: (2, "", "no-page"))
        seq = [{"running": False, "stop": "max-samples", "samples": 1,
                "elapsedMs": 10}]
        p.set(M, "w18", lambda expr, timeout=30, needle="": (
            {"text": "started"} if expr.startswith("@") else seq.pop(0)))
        st2 = M.fresh_run("0x111")
        ok(st2.get("transport") == "w18eval_fallback" and
           st2.get("running") is False,
           "capture: helper error falls back to w18eval start+poll")


# -------------------------------------------------------- cleanup/stats
def test_cleanup_behavior():
    with TempEnv() as env, Patches() as p:
        ok("ncpress" in M.CLEANUP_EXPR and "truncatePath" in M.CLEANUP_EXPR,
           "cleanup: bounded ncpress truncatePath sweep expression present")
        p.set(M, "w18", lambda expr, timeout=30, needle="": {
            "matched": 5, "truncated": 3, "bfree_before": 1000,
            "bfree_after": 2000, "errors": []})
        res = M.cleanup_after_run(max_files=3)
        ok(res["matched"] == 5 and res["truncated"] == 3 and
           res["bfree_before"] == 1000 and res["bfree_after"] == 2000,
           "cleanup: matched/truncated/bfree before-after recorded")
        p.set(M, "w18", lambda expr, timeout=30, needle="": {
            "error": "no-kaslr"})
        res2 = M.cleanup_after_run()
        ok(res2.get("skipped") is True and res2.get("matched") == 0,
           "cleanup: page lost skips safely")
        p.set(M, "CLEANUP", False)
        res3 = M.cleanup_after_run()
        ok(res3.get("enabled") is False and res3.get("skipped") is True,
           "cleanup: OVERNIGHT_CLEANUP=0 disables sweep")


def test_summary_stats():
    with TempEnv() as env, Patches() as p:
        rows = [
            {
                "cycle": 1, "boot_outcome": "GOOD", "hold_ok": True,
                "hold_verdict": "HOLD_OK",
                "hold_verdicts": [{"verdict": "HOLD_OK"}],
                "hold_seconds": 999.0, "boot_seconds": 40.0,
                "hold_ok_at": "2026-01-01T00:00:00Z",
                "ended_at": "2026-01-01T00:00:50Z",
                "slide": "0x40000000", "votes": 8, "runner_up_votes": 2,
                "runner_up_slide": "0x44000000", "S": "0x111",
                "hit_sample": 22, "publish_verified": True,
                "replicate_count": 2,
                "pages": [{"result": "slide", "duration_s": 10.0,
                           "capture_seconds": 5.0, "vote_seconds": 2.0,
                           "publish_seconds": 3.0, "hit_sample": 22}],
            },
            {
                "cycle": 2, "boot_outcome": "D_ZERO", "hold_ok": False,
                "hold_verdict": "D_ZERO",
                "hold_verdicts": [{"verdict": "D_ZERO"}],
                "boot_seconds": 45.0, "ended_at": "2026-01-01T00:02:00Z",
                "pages": [],
            },
            {
                "cycle": 3, "boot_outcome": "GOOD", "hold_ok": True,
                "hold_verdict": "HOLD_OK", "hold_seconds": 100.0,
                "boot_seconds": 30.0,
                "hold_ok_at": "2026-01-01T00:03:00Z",
                "ended_at": "2026-01-01T00:03:30Z",
                "slide": "0x44000000", "votes": 7, "runner_up_votes": 1,
                "runner_up_slide": "0x48000000", "S": "0x222",
                "hit_sample": 217, "publish_verified": True,
                "replicate_count": 3,
                "pages": [{"result": "slide", "duration_s": 20.0,
                           "hit_sample": 217}],
            },
            {
                "cycle": 4, "boot_outcome": "GOOD", "hold_ok": True,
                "hold_verdict": "HOLD_OK", "hold_seconds": 10.0,
                "boot_seconds": 35.0,
                "hold_ok_at": "2026-01-01T00:04:00Z",
                "ended_at": "2026-01-01T00:04:30Z",
                "pages": [{"result": "miss", "hit_sample": 41},
                          {"result": "miss"}],
                "replicate_count": 2,
            },
        ]
        M.STATS.write_text("".join(json.dumps(r) + "\n" for r in rows))
        summary = M.update_summary()
        ok(summary["cycles"] == 4 and summary["holds_ok"] == 3 and
           summary["hold_failures"] == 1 and summary["slides_found"] == 2,
           "summary: existing cycle/hold/slide counts preserved")
        ok(summary["boot_outcomes"] == {"GOOD": 3, "D_ZERO": 1} and
           summary["boot_good_rate"] == 0.75 and
           summary["d_zero_rate"] == 0.25,
           "summary: boot good rate and D_ZERO rate")
        ok(summary["hold_verdicts"].get("HOLD_OK") == 3 and
           summary["hold_verdicts"].get("D_ZERO") == 1,
           "summary: hold verdict breakdown")
        ok(summary["total_page_attempts"] == 4 and
           summary["replicates_slid"] == 2 and
           summary["replicate_hit_rate"] == 0.5,
           "summary: replicate hit rate")
        ok(summary["median_time_to_slide_seconds"] == 40.0 and
           summary["p90_time_to_slide_seconds"] == 50.0 and
           summary["avg_hold_to_slide_seconds"] == 40.0,
           "summary: median/p90 time-to-slide and hold_ok->ended_at average "
           "(not hold_seconds+duration)")
        ok(summary["hit_samples"] == [22, 41, 217] and
           summary["hit_sample_median"] == 41 and
           summary["hit_sample_p90"] == 217 and
           summary["hit_sample_distribution"]["count"] == 3,
           "summary: hit sample distribution")
        ok(summary["boots_reused"] == 3 and
           summary["avg_replicates_per_boot"] == 1.0 and
           summary["avg_slide_capture_seconds"] == 5.0,
           "summary: boot reuse accounting and existing averages preserved")

        # append_record writes slides.jsonl with extended fields
        M.STATS.write_text("")
        M.append_record(rows[0])
        srec = json.loads(M.SLIDES.read_text().splitlines()[-1])
        ok(srec["slide"] == "0x40000000" and srec["hit_sample"] == 22 and
           srec["publish_verified"] is True and
           "page_records" in srec,
           "summary: slides.jsonl keeps old fields and adds new fields")


def test_log_rotation():
    with TempEnv() as env:
        (env.out / "overnight.log").write_text("x" * 100)
        (env.out / "recover.log").write_text("y" * 10)
        (env.out / "server.log").write_text("z" * 100)
        rotated = M.rotate_logs(max_bytes=50)
        ok(len(rotated) == 2 and
           (env.out / "overnight.log.1").exists() and
           (env.out / "server.log.1").exists() and
           not (env.out / "recover.log.1").exists(),
           "logs: startup size cap rotates oversized logs only")


# ---------------------------------------------------------- CLI/dispatch
def test_plan_and_pwn_dispatch():
    with TempEnv() as env, Patches() as p:
        p.set(M, "get_boot_id",
              lambda: (_ for _ in ()).throw(AssertionError("device touched")))
        p.set(M, "reboot_and_wait",
              lambda *a, **k: (_ for _ in ()).throw(AssertionError("rebooted")))
        p.set(M, "restart_server",
              lambda: (_ for _ in ()).throw(AssertionError("server touched")))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = M.main(["--plan", "--max-cycles", "2",
                         "--replicates-per-boot", "3", "--max-samples", "300",
                         "--pace-ms", "50", "--preflight", "--no-cleanup",
                         "--max-bad-boots", "4", "--hold-attempts", "1",
                         "--recover-timeout", "123",
                         "--expected-kc-uuid", "deadbeef"])
        out = buf.getvalue()
        ok(rc == 0 and "KASLR plan" in out and "max_cycles=2" in out and
           "replicates_per_boot=3" in out and "max_samples=300" in out and
           "preflight=True" in out and "cleanup=False" in out and
           "hold_attempts=1" in out and "DEADBEEF" in out and
           "xattr_mode=lzfse (CVE-2026-132470) plain=698 xattr_bytes=58" in out,
           "cli: --plan prints config/actions and returns 0 with no device calls")
        buf_lb = io.StringIO()
        with contextlib.redirect_stdout(buf_lb):
            rc_lb = M.main(["--plan", "--bug", "lzbitmap"])
        out_lb = buf_lb.getvalue()
        ok(rc_lb == 0 and
           "xattr_mode=lzbitmap (CVE-2026-113910) plain=0 xattr_bytes=370" in out_lb,
           "cli: --bug lzbitmap --plan selects LZBITMAP/CVE-2026-113910")
        parsed = M.build_parser().parse_args(["--bug", "lzbitmap"])
        ok(parsed.bug == "lzbitmap", "cli: --bug lzbitmap parses")
        try:
            M.build_parser().parse_args(["--bug", "bogus"])
            invalid_rejected = False
        except SystemExit:
            invalid_rejected = True
        ok(invalid_rejected, "cli: invalid --bug is rejected")
        # --help exits 0 through argparse
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            try:
                rc2 = M.main(["--help"])
            except SystemExit as exc:
                rc2 = 0 if exc.code in (None, 0) else int(exc.code)
        ok(rc2 == 0 and "--replicates-per-boot" in buf2.getvalue() and
           "--kernelcache" in buf2.getvalue() and
           "--no-fetch" in buf2.getvalue() and
           "--force-fetch" in buf2.getvalue(),
           "cli: --help returns 0 and lists options including kernelcache flags")

        # max_bad_boots stops cleanly after bound
        p.set(M, "rotate_logs", lambda max_bytes=None: [])
        p.set(M, "time", types.SimpleNamespace(
            time=lambda: 1000.0, sleep=lambda s: None))
        def bad_cycle(cycle, rec):
            rec["boot_outcome"] = "D_ZERO"
            rec["error"] = "hold_failed"
            return rec, True
        p.set(M, "run_cycle", bad_cycle)
        buf3 = io.StringIO()
        with contextlib.redirect_stdout(buf3):
            rc3 = M.main(["--overnight", "--max-bad-boots", "1",
                          "--max-cycles", "5"])
        summary = json.loads(M.SUMMARY.read_text())
        ok(rc3 == 0 and summary["cycles"] == 1 and
           summary["d_zero_rate"] == 1.0 and
           "max bad boots" in buf3.getvalue(),
           "cli: positive --max-bad-boots stops cleanly and logs")

    # ./pwn kaslr dispatch / help integration (offline)
    import pwn_cli as C
    import pwn_foreground as FG
    ok("kaslr" in C.SUBCOMMANDS and
       callable(C.HANDLERS.get("kaslr")) and
       C.HANDLERS.get("kaslr") is C.cmd_kaslr,
       "pwn: kaslr registered in SUBCOMMANDS and HANDLERS")
    ok("kaslr" in FG.build_parser().format_help(),
       "pwn: kaslr listed in foreground build_parser help epilog")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = C.main(["kaslr", "--plan"], fg=types.SimpleNamespace(ROOT=ROOT))
    ok(rc == 0 and "KASLR plan" in buf.getvalue(),
       "pwn: ./pwn kaslr --plan dispatches in-process through sink and returns 0")
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        rc2 = C.main(["kaslr", "--help"], fg=types.SimpleNamespace(ROOT=ROOT))
    ok(rc2 == 0 and "KASLR slide recovery" in buf2.getvalue() and
       "--overnight" in buf2.getvalue(),
       "pwn: ./pwn kaslr --help dispatches and returns 0")


def test_current_boot_recovery_and_hold():
    with TempEnv() as env, Patches() as p:
        p.set(M, "rotate_logs", lambda max_bytes=None: [])
        p.set(M, "wait_boot_id", lambda retries=6, delay=2.0: "BOOT-CUR")
        p.set(M, "get_boot_id", lambda: "BOOT-CUR")
        p.set(M, "reboot_and_wait",
              lambda *a, **k: (_ for _ in ()).throw(
                  AssertionError("initial reboot must not happen")))
        p.set(M, "ensure_server", lambda: "https://x:8443")
        def rec(base):
            write_marker(env, "BOOT-CUR")
            return {"ok": True, "verdict": "HOLD_OK", "detail": "rc=0",
                    "rc": 0, "probeD": "0x1", "info": ready_info("0x111")}
        p.set(M, "recover_hold", rec)
        p.set(M, "page_ready", lambda timeout=45: ready_info("0x111"))
        p.set(M, "fresh_run", lambda S: _chain_fresh())
        p.set(M, "cleanup_after_run", lambda max_files=None: {
            "enabled": True, "skipped": False, "matched": 0, "truncated": 0,
            "bfree_before": 1, "bfree_after": 1})
        p.set(M, "host_vote", lambda returns: _decisive_vote())
        p.set(M, "page_info", lambda needle="": ready_info("0x111"))
        p.set(M, "publish_slide", lambda *a, **k: {
            "parent": {"slide": 0x40000000, "boot": "BOOT-CUR"},
            "iframe": {"slide": 0x40000000, "boot": "BOOT-CUR"},
            "widgetK": "0x40000000"})
        held = []
        p.set(M, "hold_after_slide",
              lambda boot, S, slide, rec: held.append((boot, S, slide)))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = M.main([])
        out = buf.getvalue()
        recs = M.read_records()
        ok(rc == 0 and held == [("BOOT-CUR", "0x111", "0x40000000")],
           "current-boot: recovers hold, publishes slide, then holds slide")
        ok("KASLR slide recovery starting" in out and
           "overnight KASLR test" not in out,
           "current-boot: startup log is KASLR slide recovery, not overnight test")
        ok(recs and recs[-1].get("mode") == "kaslr" and
           recs[-1].get("slide") == "0x40000000" and
           recs[-1].get("boot_session") == "BOOT-CUR",
           "current-boot: stats record mode=kaslr and published slide")

    # Existing live hold is reused without recover or reboot; --no-hold exits.
    with TempEnv() as env, Patches() as p:
        p.set(M, "rotate_logs", lambda max_bytes=None: [])
        write_marker(env, "BOOT-CUR")
        p.set(M, "wait_boot_id", lambda retries=6, delay=2.0: "BOOT-CUR")
        p.set(M, "get_boot_id", lambda: "BOOT-CUR")
        p.set(M, "reboot_and_wait",
              lambda *a, **k: (_ for _ in ()).throw(AssertionError("reboot")))
        p.set(M, "ensure_server", lambda: "https://x:8443")
        p.set(M, "recover_hold",
              lambda base: (_ for _ in ()).throw(
                  AssertionError("recover should be skipped")))
        p.set(M, "page_ready", lambda timeout=45: ready_info("0x111"))
        p.set(M, "fresh_run", lambda S: _chain_fresh())
        p.set(M, "cleanup_after_run", lambda max_files=None: {
            "enabled": True, "skipped": False, "matched": 0, "truncated": 0,
            "bfree_before": 1, "bfree_after": 1})
        p.set(M, "host_vote", lambda returns: _decisive_vote())
        p.set(M, "page_info", lambda needle="": ready_info("0x111"))
        p.set(M, "publish_slide", lambda *a, **k: {
            "parent": {"slide": 0x40000000, "boot": "BOOT-CUR"},
            "iframe": {"slide": 0x40000000, "boot": "BOOT-CUR"},
            "widgetK": "0x40000000"})
        p.set(M, "hold_after_slide",
              lambda *a, **k: (_ for _ in ()).throw(
                  AssertionError("--no-hold must not hold")))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = M.main(["--no-hold"])
        recs = M.read_records()
        ok(rc == 0 and recs[-1].get("initial_hold_reused") is True and
           recs[-1].get("slide") == "0x40000000",
           "current-boot: existing hold reused without recover; --no-hold exits")

    # Bad current boot: no initial reboot; bounded failure stops cleanly.
    with TempEnv() as env, Patches() as p:
        p.set(M, "rotate_logs", lambda max_bytes=None: [])
        p.set(M, "MAX_BAD_BOOTS", 1)
        p.set(M, "wait_boot_id", lambda retries=6, delay=2.0: "BOOT-BAD")
        p.set(M, "get_boot_id", lambda: "BOOT-BAD")
        p.set(M, "reboot_and_wait",
              lambda *a, **k: (_ for _ in ()).throw(
                  AssertionError("first attempt must not reboot")))
        p.set(M, "ensure_server", lambda: "https://x:8443")
        p.set(M, "recover_hold", lambda base: {
            "ok": False, "verdict": "D_ZERO", "detail": "rc=11 D_ZERO",
            "rc": 11, "probeD": "0x0", "info": None})
        p.set(M, "hold_after_slide",
              lambda *a, **k: (_ for _ in ()).throw(AssertionError("hold")))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = M.main([])
        recs = M.read_records()
        ok(rc == 11 and recs[-1].get("boot_outcome") == "D_ZERO" and
           "without slide" in buf.getvalue(),
           "current-boot: bad D_ZERO first attempt does not reboot; bound stops")

    # No slide on current boot: no initial reboot; bounded failure stops.
    with TempEnv() as env, Patches() as p:
        p.set(M, "rotate_logs", lambda max_bytes=None: [])
        p.set(M, "MAX_BAD_BOOTS", 1)
        p.set(M, "wait_boot_id", lambda retries=6, delay=2.0: "BOOT-CUR")
        p.set(M, "get_boot_id", lambda: "BOOT-CUR")
        p.set(M, "reboot_and_wait",
              lambda *a, **k: (_ for _ in ()).throw(AssertionError("reboot")))
        p.set(M, "ensure_server", lambda: "https://x:8443")
        def rec(base):
            write_marker(env, "BOOT-CUR")
            return {"ok": True, "verdict": "HOLD_OK", "detail": "rc=0",
                    "rc": 0, "probeD": "0x1", "info": ready_info("0x111")}
        p.set(M, "recover_hold", rec)
        p.set(M, "page_ready", lambda timeout=45: ready_info("0x111"))
        p.set(M, "fresh_run", lambda S: {
            "running": False, "stop": "max-samples", "samples": 3,
            "chainPages": 0, "chainBest": 0, "elapsedMs": 100,
            "transport": "w18eval_poll"})
        p.set(M, "cleanup_after_run", lambda max_files=None: {
            "enabled": True, "skipped": False, "matched": 0, "truncated": 0,
            "bfree_before": 1, "bfree_after": 1})
        p.set(M, "hold_after_slide",
              lambda *a, **k: (_ for _ in ()).throw(AssertionError("hold")))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = M.main([])
        ok(rc == 11 and "without slide" in buf.getvalue(),
           "current-boot: capture miss fails cleanly without initial reboot")

    # Bad current boot then reroll succeeds: second attempt uses reboot path
    # and holds the slide; no reboot after slide.
    with TempEnv() as env, Patches() as p:
        p.set(M, "rotate_logs", lambda max_bytes=None: [])
        p.set(M, "time", types.SimpleNamespace(
            time=lambda: 0.0, sleep=lambda s: None))
        calls = []
        def first_cycle(rec):
            calls.append("current")
            rec.update({"boot_outcome": "D_ZERO", "error": "hold_failed",
                        "boot_session": "BOOT-BAD"})
            return rec, True
        def reroll_cycle(cycle, rec):
            calls.append("reroll")
            rec.update({"boot_outcome": "GOOD", "hold_ok": True,
                        "slide": "0x40000000", "votes": 8,
                        "publish_verified": True,
                        "boot_session": "BOOT-GOOD", "S": "0x111"})
            return rec, False
        p.set(M, "run_slide_cycle", first_cycle)
        p.set(M, "run_cycle", reroll_cycle)
        held = []
        p.set(M, "hold_after_slide",
              lambda boot, S, slide, rec: held.append((boot, S, slide)))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = M.main([])
        ok(rc == 0 and calls == ["current", "reroll"] and
           held == [("BOOT-GOOD", "0x111", "0x40000000")],
           "current-boot: failed first attempt rerolls, then holds slide")
        ok("rebooting and retrying" in buf.getvalue() and
           "KASLR HOLD" not in buf.getvalue(),
           "current-boot: reroll log clear; hold callback used")


def test_ensure_server_and_boot_wait():
    with TempEnv() as env, Patches() as p:
        p.set(M, "http_status",
              lambda timeout=5: {"listener": {"public_host": "h.test"}})
        p.set(M, "restart_server",
              lambda: (_ for _ in ()).throw(AssertionError("restart")))
        ok(M.ensure_server() == "https://h.test:8443",
           "server: healthy existing :8443 server is reused")
        p.set(M, "http_status",
              lambda timeout=5: (_ for _ in ()).throw(RuntimeError("down")))
        p.set(M, "restart_server", lambda: "https://new:8443")
        ok(M.ensure_server() == "https://new:8443",
           "server: missing server falls back to restart_server")
        seq = ["", "", "BOOT-OK"]
        p.set(M, "get_boot_id", lambda: seq.pop(0) if seq else "")
        p.set(M, "time", types.SimpleNamespace(
            time=lambda: 0.0, sleep=lambda s: None))
        ok(M.wait_boot_id(5, 0.0) == "BOOT-OK",
           "boot: wait_boot_id retries transient device-not-found")


def test_repo_local_helpers():
    ok(Path(M.W18EVAL).resolve() == (Path(ROOT) / "tools" / "w18eval.py").resolve() and
       Path(M.W18EVAL).is_file(),
       "paths: repo-local tools/w18eval.py is the default WebInspector helper")
    ok("/Users/admin" not in str(M.W18EVAL) and
       "/Users/admin" not in str(M.PY) and
       "/Users/admin" not in " ".join(str(x) for x in M.PMD_ARGV),
       "paths: no /Users/admin external defaults in overnight helpers")
    ok(isinstance(M.PMD_ARGV, list) and
       any("pymobiledevice3" in str(x) for x in M.PMD_ARGV),
       "paths: PMD uses pymobiledevice3 resolver argv")
    swipe = M.hid_argv(M.PMD_ARGV, "UDID-TEST", "swipe",
                       "--from-x", "0.5", "--from-y", "0.95",
                       "--to-x", "0.5", "--to-y", "0.25", "--steps", "20")
    ok("developer" in swipe and "core-device" in swipe and
       "hid" in swipe and "drag" in swipe and
       "--udid" in swipe and swipe[swipe.index("--udid") + 1] == "UDID-TEST",
       "boot: wake swipe uses pymobiledevice3 CoreDevice HID argv")
    ns = M.build_parser().parse_args(["--plan", "--udid", "UDID-TEST"])
    ok(ns.udid == "UDID-TEST",
       "cli: --udid is accepted for kaslr runs")


def test_publish_mode_metadata():
    with TempEnv() as env, Patches() as p:
        seen = []
        def fake_w18(expr, timeout=25, needle=""):
            seen.append(expr)
            return {"ok": True}
        p.set(M, "w18", fake_w18)
        p.set(M, "XATTR_MODE", "lzbitmap")
        p.set(M, "LAST_NEEDLE", {"needle": ""})
        M.publish_slide("0x40000000", 8, 2, "0x44000000", "BOOT-NEW", 2, 1)
        ok(len(seen) == 1 and '"xattrMode": "lzbitmap"' in seen[0] and
           '"cve": "CVE-2026-113910"' in seen[0],
           "publish: setKaslrSlide payload carries xattrMode/cve for widget display")
        p.set(M, "XATTR_MODE", "lzfse")
        seen[:] = []
        M.publish_slide("0x40000000", 8, 2, "0x44000000", "BOOT-NEW", 2, 1)
        ok(len(seen) == 1 and '"xattrMode": "lzfse"' in seen[0] and
           '"cve": "CVE-2026-132470"' in seen[0],
           "publish: default LZFSE payload carries xattrMode/cve")


def main():
    test_recovery_classification()
    test_d_zero_cycle_fast_reboot()
    test_hold_failure_retry()
    test_preflight_bad_draw()
    test_good_boot_reuse_and_fresh_hold_ordering()
    test_vote_uuid_assertion()
    test_publish_mode_metadata()
    test_publish_precheck_refusal_and_verify()
    test_fresh_run_transport_and_fallback()
    test_cleanup_behavior()
    test_summary_stats()
    test_log_rotation()
    test_plan_and_pwn_dispatch()
    test_current_boot_recovery_and_hold()
    test_ensure_server_and_boot_wait()
    test_repo_local_helpers()
    print("ALL PASS (%d checks)" % N[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
