#!/usr/bin/env python3
"""vphone_kaslr_testbed.py -- live vPhone (Guava) testbed for the
decmpfs/LZFSE freed-page KASLR leak and pageout/stack grooming protocols.

Never touches the physical Air or any other VM.  Deploys a private copy of the
proven Guava wide-multibyte chain tree to studio:/var/tmp/vphone-kaslr-testbed,
starts a private HTTP server on 8250, takes the per-VM Guava lock, launches a
fresh Safari page, and drives an eval channel through tools/vphone_kaslr_probe.js
(loaded after sys_extras.js attaches window.sys.kaslr).

Usage:
  python3 tools/vphone_kaslr_testbed.py run --run vk1 --out tmp/vphone-kaslr-testbed/run1
  python3 tools/vphone_kaslr_testbed.py cleanup --out tmp/vphone-kaslr-testbed/run1

The run verb executes: deploy -> lock -> fresh page -> compat probe ->
fresh walk (no pressure) -> fresh walk + 120 workers + writev pressure ->
E-A quiet-decay runs (T=90, T=150) -> cleanup -> copy logs local.
"""
import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
import vphone_lib as V  # noqa: E402

SSH_HOST = "studio"
VM = "Guava"
WORK = "/var/tmp/vphone-kaslr-testbed"
TREE = WORK + "/tree"
PORT = 8250
CLI = "/Applications/vphone-launchpad.app/Contents/MacOS/vphone-launchpad-cli"
PROVEN_TREE = "/var/tmp/guava-wide-zero4-test/tree"
CLEAR_TABS = "/var/tmp/vpc45/clear_guava_tabs.py"


def nowiso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def ssh(cmd, timeout=120, input_bytes=None):
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            SSH_HOST, cmd]
    try:
        p = subprocess.run(argv, input=input_bytes, capture_output=True,
                           timeout=timeout)
        return p.stdout, p.stderr, p.returncode
    except Exception as exc:  # noqa: BLE001
        return b"", repr(exc).encode(), -1


def ssh_text(cmd, timeout=120):
    out, err, rc = ssh(cmd, timeout)
    return out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), rc


def scp(local, remote):
    argv = ["scp", "-q", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            local, "%s:%s" % (SSH_HOST, remote)]
    p = subprocess.run(argv, capture_output=True, timeout=120)
    return p.returncode, (p.stderr or b"").decode("utf-8", "replace")


def rpc(method, params=None, timeout=90):
    body = json.dumps(params or {}, separators=(",", ":"))
    cmd = "%s guest rpc %s %s %s" % (CLI, VM, method, shlex_quote(body))
    out, err, rc = ssh_text(cmd, timeout=timeout)
    try:
        j = json.loads(out)
        return j.get("result", j) if isinstance(j, dict) else j
    except Exception:
        return None


def shlex_quote(s):
    import shlex
    return shlex.quote(s)


def procs():
    r = rpc("processes.list", {})
    if not isinstance(r, dict):
        return []
    return r.get("processes") or []


def wc_info():
    out = []
    for p in procs():
        ex = str(p.get("executable") or "")
        if "WebContent" in ex or ex.endswith("/MobileSafari"):
            out.append({
                "pid": p.get("pid"), "exe": ex[-90:],
                "name": p.get("name"),
                "fp_mb": round(float(p.get("footprint_bytes") or 0) / 1e6, 1),
                "threads": p.get("thread_count"),
                "cpu": round(float(p.get("cpu_seconds") or 0), 1),
            })
    return out


def pressure():
    r = rpc("memory.pressure", {})
    if isinstance(r, dict):
        return r.get("memory")
    return None


def crash_names():
    r = rpc("logs.crashes", {})
    if not isinstance(r, dict):
        return []
    return [str(c.get("name") or "") for c in (r.get("crashes") or [])]


class Runner:
    def __init__(self, label, outdir):
        self.label = label
        self.out = outdir
        os.makedirs(outdir, exist_ok=True)
        self.eval_id = 0
        self.off = {"evalres": 0, "beacon": 0, "http": 0}
        self.logf = open(os.path.join(outdir, "run.log"), "a", encoding="utf-8")
        self.lock_release = None
        self.page_started = False
        self.page_open = False
        self.launch_seq = 0
        self.cleaned = False

    def log(self, msg):
        line = "%s %s" % (nowiso(), msg)
        print(line, flush=True)
        self.logf.write(line + "\n")
        self.logf.flush()

    # ---- remote file helpers ----
    def write_remote(self, path, data, mode=None):
        if isinstance(data, str):
            data = data.encode()
        b64 = base64.b64encode(data).decode()
        cmd = "printf %%s %s | base64 -d > %s.tmp && mv %s.tmp %s" % (
            shlex_quote(b64), shlex_quote(path), shlex_quote(path), shlex_quote(path))
        if mode:
            cmd += " && chmod %s %s" % (shlex_quote(mode), shlex_quote(path))
        out, err, rc = ssh_text(cmd, timeout=60)
        if rc != 0:
            raise RuntimeError("write_remote %s failed rc=%s err=%s" % (path, rc, err[:200]))

    def read_remote_delta(self, name, path):
        off = self.off.get(name, 0)
        out, err, rc = ssh("tail -c +%d %s 2>/dev/null" % (off + 1, shlex_quote(path)), timeout=60)
        if rc != 0 or not out:
            return ""
        self.off[name] = off + len(out)
        return out.decode("utf-8", "replace")

    def read_evalres(self):
        txt = self.read_remote_delta("evalres", WORK + "/evalres.jsonl")
        recs = []
        for ln in txt.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                recs.append(json.loads(ln))
            except Exception:
                pass
        return recs

    def drain_beacons(self):
        txt = self.read_remote_delta("beacon", WORK + "/beacon.log")
        keys = ("%2FD?", "%2FD ", "/beacon/vk", "%2Fpl%2Finstall", "%2Fpl%2Fselftest",
                "%2Fpl%2Fphasec", "%2Fpl%2Frestored", "%2Fbudget", "%2Fnc%2Fdone",
                "%2Fnofake", "%2Fdone?")
        if not hasattr(self, "seen_done"):
            self.seen_done = set()
        for ln in txt.splitlines():
            if not ln.strip():
                continue
            if "%2Fdone?" in ln or "%2Fnofake?" in ln:
                try:
                    seg = ln.split("/beacon/", 1)[1].split("%2F", 1)[0]
                    self.seen_done.add(seg)
                except Exception:
                    pass
            if any(k in ln for k in keys) or "/beacon/vk" in ln:
                self.log("BEACON " + ln[:300])

    # ---- deploy ----
    def deploy(self):
        self.log("deploy: copying proven Guava tree -> %s" % TREE)
        cmd = ("rm -rf %s && mkdir -p %s && cp -a %s %s && "
               "rm -f %s/beacon.log %s/http.log %s/evalres.jsonl %s/serve.log %s/serve.pid && "
               "printf '{\"id\":\"\"}' > %s/eval-cmd.json" % (
                   shlex_quote(TREE), shlex_quote(WORK),
                   shlex_quote(PROVEN_TREE), shlex_quote(TREE),
                   shlex_quote(WORK), shlex_quote(WORK), shlex_quote(WORK),
                   shlex_quote(WORK), shlex_quote(WORK), shlex_quote(WORK)))
        out, err, rc = ssh_text(cmd, timeout=120)
        if rc != 0:
            raise RuntimeError("deploy copy failed rc=%s err=%s" % (rc, err[:300]))
        # current sys_extras.js + loader for our probe
        src = open(os.path.join(REPO, "native-call", "sys_extras.js"), encoding="utf-8").read()
        loader = (
            "\n;(function(){try{if(window.__vkgProbeLoaded)return;"
            "window.__vkgProbeLoaded=1;var s=document.createElement('script');"
            "s.src='/vphone_probe.js?v='+Date.now();s.async=true;"
            "(document.head||document.documentElement).appendChild(s);"
            "}catch(e){try{window.__vkgProbeErr=String(e);}catch(_){}}})();\n")
        tmp_sys = os.path.join(self.out, "sys_extras_with_probe.js")
        open(tmp_sys, "w", encoding="utf-8").write(src + loader)
        for local, remote in [
            (tmp_sys, TREE + "/native-call/sys_extras.js"),
            (os.path.join(HERE, "vphone_kaslr_probe.js"), TREE + "/vphone_probe.js"),
            (os.path.join(HERE, "vphone_kaslr_server.py"), WORK + "/serve.py"),
        ]:
            rc, err = scp(local, remote)
            if rc != 0:
                raise RuntimeError("scp %s failed: %s" % (local, err[:200]))
        # start private server
        out, err, rc = ssh_text(
            "cd %s && (nohup python3 serve.py > serve.log 2>&1 & echo $! > serve.pid)" % shlex_quote(WORK),
            timeout=30)
        time.sleep(1.5)
        out, err, rc = ssh_text("curl -s --max-time 5 http://127.0.0.1:%d/status" % PORT)
        if rc != 0 or '"ok": true' not in out:
            out2, err2, rc2 = ssh_text("cat %s/serve.log 2>/dev/null | tail -20" % shlex_quote(WORK))
            raise RuntimeError("private server failed: rc=%s out=%s err=%s log=%s" % (rc, out[:200], err[:200], out2[:400]))
        self.log("deploy: server on :%d ready" % PORT)

    # ---- lock ----
    def acquire_lock(self):
        try:
            self.lock_release = V.lock_acquire(VM, self.label, ssh=SSH_HOST)
        except V.VmLocked as exc:
            raise RuntimeError("Guava lock held: %s" % exc)
        self.log("lock: acquired Guava.lock label=%s" % self.label)

    def release_lock(self):
        if self.lock_release:
            try:
                self.lock_release()
            except Exception:
                pass
            self.lock_release = None
            self.log("lock: released")

    # ---- page launch ----
    def fresh_page(self, attempt):
        self.launch_seq += 1
        page_id = "%sp%d" % (self.label, self.launch_seq)
        self.log("fresh: attempt=%d page=%s" % (attempt, page_id))
        rpc("apps.terminate", {"bundle_id": "com.apple.mobilesafari"})
        for _ in range(20):
            ps = procs()
            if not any("MobileSafari" in str(p.get("executable") or "") or
                       "WebContent" in str(p.get("executable") or "") for p in ps):
                break
            time.sleep(1)
        out, err, rc = ssh_text("python3 %s %s" % (shlex_quote(CLEAR_TABS), shlex_quote(page_id)), timeout=120)
        self.log("fresh: clear tabs rc=%s %s" % (rc, out.strip()[:180]))
        rpc("apps.launch", {"bundle_id": "com.apple.mobilesafari"})
        for _ in range(20):
            if any("MobileSafari" in str(p.get("executable") or "") for p in procs()):
                break
            time.sleep(1)
        rpc("screen.unlock", {})
        url = ("http://192.168.64.1:%d/w18-wide-multibyte.html?os=27.0"
               "&pre=1&need=3&nostatus=1&killflush=0&p2=0&gcbuf=1&gc=1"
               "&stages=dbfree,uc1,uc2,pe,ae,btn,trans,fill&beacon=1&uc=130"
               "&btnpre=160&cv=1&iso=1&dbnore=1&inb=1&nc=1&pdet=1&blank=0"
               "&vfall=1&show=1&stages2=uc1,uc2,pe&alive=1&cap=1&poolq=100&wide=1"
               % PORT)
        self.log("fresh: open %s" % url)
        r = rpc("apps.open_url", {"url": url})
        self.log("fresh: open_url %s" % json.dumps(r)[:200])
        # wait for arm
        t0 = time.time()
        last_beacon = time.time()
        while time.time() - t0 < 80:
            recs = self.read_evalres()
            self.drain_beacons()
            for rec in recs:
                rid = str(rec.get("id", ""))
                if rid == "arm" and str(rec.get("ok")) == "1":
                    self.log("ARM %s" % str(rec.get("body"))[:1200])
                    self.log("fresh: wc=%s pressure=%s" % (json.dumps(wc_info()), json.dumps(pressure())))
                    return page_id
                if rid.startswith("diag"):
                    self.log("DIAG %s %s" % (rid, str(rec.get("body"))[:600]))
            if page_id in getattr(self, "seen_done", set()):
                self.log("fresh: page reported done/nofake for %s, retrying" % page_id)
                return None
            time.sleep(0.7)
        self.log("fresh: no arm after 80s; wc=%s" % json.dumps(wc_info()))
        return None

    def start_page(self, attempts=3):
        for i in range(attempts):
            page_id = self.fresh_page(i)
            if page_id:
                self.page_started = True
                self.page_open = True
                return page_id
            self.log("fresh: attempt %d failed" % i)
        raise RuntimeError("no held page / eval channel after %d attempts" % attempts)

    # ---- eval ----
    def eval(self, js, timeout=60, label=""):
        self.eval_id += 1
        cid = "%s-%03d" % (self.label, self.eval_id)
        cmd = {"id": cid, "js": js, "timeoutMs": int(min(timeout, 30) * 1000)}
        self.write_remote(WORK + "/eval-cmd.json", json.dumps(cmd))
        t0 = time.time()
        started = False
        while time.time() - t0 < timeout + 5:
            recs = self.read_evalres()
            for rec in recs:
                if rec.get("id") != cid:
                    continue
                if str(rec.get("ok")) == "2":
                    started = True
                    continue
                ok = str(rec.get("ok")) == "1"
                body = str(rec.get("body", ""))
                if label:
                    self.log("EVAL %s ok=%s len=%d t=%ss" % (label, ok, len(body), rec.get("t")))
                if not ok:
                    self.log("EVAL-ERR %s %s" % (label, body[:500]))
                return ok, body
            self.drain_beacons()
            time.sleep(0.35)
        self.log("EVAL TIMEOUT %s started=%s" % (label, started))
        return False, ""

    def eval_json(self, js, timeout=60, label=""):
        ok, body = self.eval(js, timeout=timeout, label=label)
        if not ok:
            return None
        try:
            return json.loads(body)
        except Exception:
            self.log("EVAL-JSON-PARSE %s %r" % (label, body[:300]))
            return None

    def start_harness(self, cfg, label):
        script = open(os.path.join(HERE, "vphone_kaslr_exp.js"), encoding="utf-8").read()
        js = "window.__vkgCfg = %s;\n%s" % (json.dumps(cfg), script)
        ok, body = self.eval(js, timeout=30, label=label + "-start")
        self.log("HARNESS %s start ok=%s %s" % (label, ok, body[:300]))
        return ok

    def wait_harness(self, label, timeout=240, poll=5):
        t0 = time.time()
        last = None
        while time.time() - t0 < timeout:
            st = self.eval_json("JSON.stringify(window.__vkg ? window.__vkg.status() : null)", timeout=30, label=label + "-status")
            if isinstance(st, dict):
                last = st
                wci = wc_info()
                maxfp = max([x.get("fp_mb") or 0 for x in wci] or [0])
                bfg = (st.get("bfree") or {}).get("bfreeGiB")
                self.log("STATUS %s running=%s phase=%s samples=%s ok=%s kptrMax=%s cleanMax=%s chains=%s best=%s fp=%s words=%s bf=%s stop=%s hostfp=%.0fMB" % (
                    label, st.get("running"), st.get("phase"), st.get("samples"),
                    st.get("ok"), st.get("kptrMax"), st.get("cleanKptrMax"),
                    st.get("chainPages"), st.get("chainBest"), st.get("framePairs"),
                    st.get("wordsLen"), bfg, st.get("stopReason"), maxfp))
                if st.get("running") and (maxfp > 1800 or (bfg is not None and bfg < 8)):
                    self.log("STATUS %s GUARD stopNow hostfp=%.0f bf=%s" % (label, maxfp, bfg))
                    self.eval("window.__vkg && window.__vkg.stopNow('guard-fp-or-disk')", timeout=30, label=label + "-stop")
                if not st.get("running"):
                    data = self.eval_json("JSON.stringify(window.__vkg.exportData())", timeout=60, label=label + "-export")
                    if isinstance(data, dict):
                        snap = []
                        for i in range(len(data.get("snapHexLens") or [])):
                            ok, hx = self.eval("window.__vkg.snapHex[%d] || ''" % i, timeout=30, label=label + "-snap%d" % i)
                            if ok:
                                snap.append(hx)
                        data["snapHex"] = snap
                        self.save_json(label + "-export.json", data)
                    self.save_json(label + "-status.json", st)
                    return data
            else:
                self.log("STATUS %s null (page lost?)" % label)
                return None
            time.sleep(poll)
        self.log("HARNESS TIMEOUT %s last=%s" % (label, json.dumps(last)[:500] if last else None))
        return None

    def save_json(self, name, obj):
        p = os.path.join(self.out, name)
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=1, sort_keys=True)
        self.log("saved %s" % p)

    # ---- cleanup ----
    def sweep_and_close_page(self):
        if not self.page_open:
            return
        try:
            js = r"""(function(){try{
              var s=window.sys,k=s&&s.kaslr; if(!k) return JSON.stringify({ok:false,e:'no-kaslr'});
              if(window.__vkg && window.__vkg.cleanupNow) try{window.__vkg.cleanupNow();}catch(e){}
              var cr=k.containerPath(); if(!cr||!cr.ok) return JSON.stringify({ok:false,e:'container'});
              var dir=cr.root+'/tmp', ls=s.listdir(dir), arr=(ls&&ls.entries)||[];
              var swept=0,freed=0,errors=[],kept=0,bigger=0;
              for(var i=0;i<arr.length;i++){
                var e=arr[i]; if(!e||e.type!=='file'||!/^(vkg|vkgpress|vkgf|ncpress|nck)/.test(e.name||'')) continue;
                var p=dir+'/'+e.name, st=s.stat64(p);
                var sz=(st&&!st.e&&st.size!=null)?Number(st.size):null; if(sz==null) continue;
                if(sz<=1048576){kept++;continue;}
                bigger++;
                var tr=k.truncatePath(p,1);
                if(tr&&tr.ok){swept++;freed+=Math.max(0,sz-1);}
                else if(errors.length<10) errors.push({n:e.name,sz:sz,e:tr&&tr.e,errno:tr&&tr.errno});
              }
              var fs=s.statfs(dir);
              return JSON.stringify({ok:true,swept:swept,bigger:bigger,kept:kept,
                freedGiB:+(freed/1073741824).toFixed(3),errors:errors,
                bfree:fs&&fs.bfree,bsize:fs&&fs.bsize,
                bfreeGiB:fs?+(Number(fs.bfree)*Number(fs.bsize)/1073741824).toFixed(2):null});
            }catch(e){return JSON.stringify({ok:false,e:String(e&&(e.stack||e.message)||e)});}})()"""
            ok, body = self.eval(js, timeout=60, label="cleanup")
            self.log("cleanup: %s" % body[:500])
        except Exception as exc:  # noqa: BLE001
            self.log("cleanup eval exc: %r" % (exc,))
        try:
            rpc("apps.terminate", {"bundle_id": "com.apple.mobilesafari"})
            time.sleep(1)
            out, err, rc = ssh_text("python3 %s %s-clean" % (shlex_quote(CLEAR_TABS), shlex_quote(self.label)), timeout=120)
            self.log("cleanup: tabs rc=%s %s" % (rc, out.strip()[:160]))
        except Exception as exc:  # noqa: BLE001
            self.log("cleanup tabs exc: %r" % (exc,))
        try:
            self.write_remote(WORK + "/eval-cmd.json", '{"id":""}')
        except Exception:
            pass
        self.page_open = False

    def new_page(self, attempts=3):
        self.sweep_and_close_page()
        return self.start_page(attempts=attempts)

    def cleanup(self, stop_server=True):
        if self.cleaned:
            return
        self.cleaned = True
        self.sweep_and_close_page()
        # copy remote logs local
        try:
            for nm in ("beacon.log", "http.log", "evalres.jsonl", "serve.log"):
                out, err, rc = ssh("cat %s/%s 2>/dev/null" % (shlex_quote(WORK), nm), timeout=60)
                if out:
                    open(os.path.join(self.out, nm), "wb").write(out)
        except Exception:
            pass
        if stop_server:
            try:
                ssh_text("if [ -f %s/serve.pid ]; then kill $(cat %s/serve.pid) 2>/dev/null; fi" % (
                    shlex_quote(WORK), shlex_quote(WORK)))
            except Exception:
                pass
        self.release_lock()


def compat_js():
    return r"""(function(){
      try {
        var s=window.sys||window.NCSYS, k=s&&s.kaslr, out={};
        var st=null; try{st=s.status();}catch(e){}
        var pg=window.__pg||null;
        out.hold={w18status:(typeof w18status!=='undefined'?w18status:null),
                  w18ready:(typeof w18ready!=='undefined'?w18ready:null),
                  pg:pg?{g:pg.g,S:String(pg.S),pf:String(pg.pf||'')}:null,
                  S:st?String(st.S):null};
        out.sysKeys=s?Object.keys(s):null;
        out.kaslrKeys=k?Object.keys(k):null;
        if(!s||!k){out.e='no-sys-or-kaslr'; return JSON.stringify(out);}
        var g=s.b2.gates();
        out.b2gates={ok:g.ok,S:g.S,dispatcher:g.dispatcher,
          failed:Object.keys(g.gates||{}).filter(function(n){return !g.gates[n].ok;}),
          rows:Object.fromEntries(Object.keys(g.gates||{}).map(function(n){
            var x=g.gates[n]; return [n,{ok:x.ok,why:x.why||null}];}))};
        var kg=k.gates();
        out.kgates={ok:kg.ok,failed:Object.keys(kg.gates||{}).filter(function(n){return !kg.gates[n].ok;}),
          rows:Object.fromEntries(Object.keys(kg.gates||{}).map(function(n){
            var x=kg.gates[n]; return [n,{ok:x.ok,why:x.why||null}];}))};
        out.container=k.containerPath({refresh:true});
        var one=k.one({});
        out.one={ok:one.ok,e:one.e,
          xattr:one.xattr&&{ok:one.xattr.ok,e:one.xattr.e},
          flag:one.flag&&{ok:one.flag.ok,e:one.flag.e},
          fstat:one.fstat&&{ok:one.fstat.ok,flags:one.fstat.flags,size:one.fstat.size},
          read:one.read,
          stats:one.stats&&{nonzero:one.stats.nonzero,foreign:one.stats.foreign,
            first32:one.stats.first32,bytes698:one.stats.bytes698,
            kptrCount:one.stats.kptrCount,chainPages:one.stats.chainPages,
            chainBest:one.stats.chainBest},
          close:one.close&&{ok:one.close.ok,closed:one.close.closed}};
        var ru=k.run(5,{reuse:true});
        out.reuse={ok:ru.ok,done:ru.done,successes:ru.successes,
          foreign:ru.totalForeign,chainPages:ru.totalChainPages,
          samples:ru.samples.map(function(x){return {ok:x.ok,e:x.e,foreign:x.foreign,first32:null};})};
        var fr=k.run(5,{reuse:false});
        out.fresh={ok:fr.ok,done:fr.done,successes:fr.successes,
          foreign:fr.totalForeign,chainPages:fr.totalChainPages,
          samples:fr.samples.map(function(x){return {ok:x.ok,e:x.e,foreign:x.foreign};})};
        return JSON.stringify(out);
      } catch(e){ return JSON.stringify({e:String(e&&(e.stack||e.message)||e)}); }
    })()"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("verb", choices=["run", "cleanup"])
    ap.add_argument("--run", default="vk1")
    ap.add_argument("--out", default=os.path.join(REPO, "tmp", "vphone-kaslr-testbed", "run1"))
    ap.add_argument("--no-eA", action="store_true")
    ap.add_argument("--compat-only", action="store_true")
    a = ap.parse_args()
    r = Runner(a.run, a.out)
    if a.verb == "cleanup":
        r.acquire_lock()
        try:
            r.cleanup()
        finally:
            r.release_lock()
        return 0
    try:
        info0 = rpc("device.info", {})
        boot0 = info0.get("boot_session_uuid") if isinstance(info0, dict) else None
        r.log("START run=%s boot=%s ios=%s model=%s" % (a.run, boot0,
              (info0 or {}).get("ios_version"), (info0 or {}).get("model")))
        r.log("BASELINE pressure=%s wc=%s" % (json.dumps(pressure()), json.dumps(wc_info())))
        cr0 = crash_names()
        r.log("BASELINE crashes=%d" % len(cr0))
        r.deploy()
        r.acquire_lock()
        try:
            page_id = r.start_page(attempts=3)
            r.log("PAGE page=%s pressure=%s wc=%s" % (page_id, json.dumps(pressure()), json.dumps(wc_info())))
            comp = r.eval_json(compat_js(), timeout=90, label="compat")
            if isinstance(comp, dict):
                r.save_json("compat.json", comp)
                r.log("COMPAT %s" % json.dumps(comp)[:1800])
            else:
                raise RuntimeError("compat probe failed")
            if a.compat_only:
                r.log("COMPAT-ONLY done")
                return 0

            # 1) fresh-file free-list walk, no pressure, on the page that just
            #    completed compat (mirrors run1's chain hit).
            cfg1 = {"mode": "fresh", "maxSamples": 120, "paceMs": 100,
                    "pressureCalls": 0, "workers": 0, "fastFresh": True,
                    "stopOnChain": False, "captureMax": 2, "captureKptr": 8,
                    "prefix": "vkgf", "expectedS": "0x0", "keepDirty": True}
            if r.start_harness(cfg1, "fresh0"):
                r.wait_harness("fresh0", timeout=90, poll=3)

            # 2) fresh page, fresh-file walk again (reproducibility)
            r.new_page()
            if r.start_harness(cfg1, "fresh1"):
                r.wait_harness("fresh1", timeout=90, poll=3)

            # 3) fresh page: fresh-file walk + 120 workers + ~5.1 GiB writev
            r.new_page()
            cfg2 = {"mode": "fresh", "maxSamples": 220, "paceMs": 150,
                    "pressureCalls": 18, "pressureBufMB": 8, "workers": 120,
                    "workerIdleMs": 1500, "waitAfterChurnMs": 6000,
                    "keepPressure": True, "keepDirty": True, "stopOnChain": False,
                    "fastFresh": True, "captureMax": 3, "captureKptr": 8,
                    "prefix": "vkgf", "expectedS": "0x0"}
            if r.start_harness(cfg2, "fresh_churn"):
                r.wait_harness("fresh_churn", timeout=120, poll=4)
            r.log("MID pressure=%s wc=%s" % (json.dumps(pressure()), json.dumps(wc_info())))
            ok, body = r.eval("window.__vkg ? window.__vkg.cleanupNow() : 'no-vkg'", timeout=60, label="cleanup-fresh_churn")
            r.log("CLEAN fresh_churn %s" % body[:400])

            if not a.no_eA:
                # 4) fresh page: E-A quiet-decay ordering T=150 (Kimi E-A)
                r.new_page()
                cfg = {"mode": "eA", "primePresses": 4, "primeMB": 8, "primeCalls": 8,
                       "workers": 120, "workerIdleMs": 2000, "decayMs": 150000,
                       "maxSamples": 300, "paceMs": 300, "drawMs": 90000,
                       "eAPressMB": 8, "eAPressCalls": 2,
                       "keepPressure": True, "keepDirty": True,
                       "stopOnChain": True, "fastFresh": True,
                       "captureMax": 3, "captureKptr": 8,
                       "prefix": "vkgf", "expectedS": "0x0"}
                if r.start_harness(cfg, "eA_T150"):
                    r.wait_harness("eA_T150", timeout=300, poll=5)
                r.log("MID eA_T150 pressure=%s wc=%s" % (json.dumps(pressure()), json.dumps(wc_info())))
                ok, body = r.eval("window.__vkg ? window.__vkg.cleanupNow() : 'no-vkg'", timeout=60, label="cleanup-eA_T150")
                r.log("CLEAN eA_T150 %s" % body[:400])

                # 5) fresh page: GLM pulse shape (dirty prime -> decay -> workers
                #    -> initial press + 3 MiB pulses every 4 s during draw)
                r.new_page()
                cfgp = {"mode": "pulse", "primePresses": 4, "primeMB": 8, "primeCalls": 8,
                        "decayMs": 90000, "workers": 120, "workerIdleMs": 15000,
                        "waitAfterChurnMs": 0, "initialPressDelayMs": 3500,
                        "initialPressMB": 8, "initialPressCalls": 8,
                        "pulseEveryMs": 4000, "pulseMB": 3, "pulseCalls": 1,
                        "pulseUntilMs": 90000, "pulseMax": 24,
                        "maxSamples": 300, "paceMs": 300, "drawMs": 90000,
                        "keepPressure": True, "keepDirty": True,
                        "stopOnChain": True, "fastFresh": True,
                        "captureMax": 3, "captureKptr": 8,
                        "prefix": "vkgf", "expectedS": "0x0"}
                if r.start_harness(cfgp, "pulse"):
                    r.wait_harness("pulse", timeout=240, poll=5)
                r.log("MID pulse pressure=%s wc=%s" % (json.dumps(pressure()), json.dumps(wc_info())))
                ok, body = r.eval("window.__vkg ? window.__vkg.cleanupNow() : 'no-vkg'", timeout=60, label="cleanup-pulse")
                r.log("CLEAN pulse %s" % body[:400])
        finally:
            r.cleanup()
        boot1 = (rpc("device.info", {}) or {}).get("boot_session_uuid")
        cr1 = crash_names()
        newc = [n for n in cr1 if n not in set(cr0)]
        r.log("END boot=%s (same=%s) crashes=%d new=%d %s" % (
            boot1, boot1 == boot0, len(cr1), len(newc), json.dumps(newc[:20])))
        r.save_json("summary.json", {
            "run": a.run, "boot_before": boot0, "boot_after": boot1,
            "crashes_before": len(cr0), "crashes_after": len(cr1),
            "new_crashes": newc, "pressure_end": pressure(), "wc_end": wc_info(),
            "at": nowiso(),
        })
    finally:
        r.release_lock()
        try:
            r.logf.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
