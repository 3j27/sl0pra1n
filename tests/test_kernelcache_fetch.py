#!/usr/bin/env python3
"""Offline tests for tools/kernelcache_fetch.py.

No network or device calls; HTTP/ZIP64/LZFSE boundaries are mocked or built
in memory.  Run: python3 tests/test_kernelcache_fetch.py
"""
import hashlib
import json
import os
import struct
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import kernelcache_fetch as K

N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


class Patches(object):
    def __init__(self):
        self.old = []

    def set(self, obj, name, value):
        self.old.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        for obj, name, val in reversed(self.old):
            setattr(obj, name, val)


def uuid_bytes(s):
    return bytes.fromhex(s.replace("-", ""))


def make_macho(uuid_s, vm=0xFFFFFE00084B0000, vs=0x2FF8000, fo=0x14AC000):
    eid = b"com.apple.kernel\0"
    seg_cmd = struct.pack(
        "<II16sQQQQIIII", 0x19, 72, b"__TEXT_EXEC".ljust(16, b"\0"),
        vm, vs, fo, vs, 0, 0, 0, 0)
    fse_cmd = struct.pack("<IIQQII", 0x80000035, 32 + len(eid),
                          vm, fo, 32, 0) + eid
    hdr = struct.pack("<IiiIIII", 0xFEEDFACF, 0, 0, 0, 2,
                      len(seg_cmd) + len(fse_cmd), 0)
    lc_uuid = struct.pack("<II16s", 0x1B, 24, uuid_bytes(uuid_s))
    khdr = struct.pack("<IiiIIII", 0xFEEDFACF, 0, 0, 0, 1, len(lc_uuid), 0)
    buf = bytearray(fo + 32 + len(lc_uuid))
    buf[0:32] = hdr
    buf[32:32 + len(seg_cmd)] = seg_cmd
    p = 32 + len(seg_cmd)
    buf[p:p + len(fse_cmd)] = fse_cmd
    buf[fo:fo + 32] = khdr
    buf[fo + 32:fo + 32 + len(lc_uuid)] = lc_uuid
    return bytes(buf)


def der(tag, content):
    l = len(content)
    if l < 128:
        lb = bytes([l])
    elif l < 256:
        lb = bytes([0x81, l])
    else:
        lb = bytes([0x82, (l >> 8) & 0xff, l & 0xff])
    return bytes([tag]) + lb + content


def make_im4p(payload):
    body = (der(0x16, b"IM4P") + der(0x16, b"krnl") +
            der(0x16, b"KernelManagement_host-514.2.2") +
            der(0x04, payload))
    return der(0x30, body)


def make_zip64(member, payload):
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    cdata = comp.compress(payload) + comp.flush()
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    usize = len(payload)
    csize = len(cdata)
    name = member.encode()
    lh = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0, 8, 0, 0,
                     crc, csize, usize, len(name), 0) + name
    data_off = len(lh)
    cd_off = data_off + csize
    extra = struct.pack("<HHQQQ", 0x0001, 24, usize, csize, 0)
    cd = struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 0, 8,
                     0, 0, crc, 0xFFFFFFFF, 0xFFFFFFFF, len(name), len(extra),
                     0, 0, 0, 0, 0xFFFFFFFF) + name + extra
    z64_off = cd_off + len(cd)
    z64 = struct.pack("<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0,
                      1, 1, len(cd), cd_off)
    loc = struct.pack("<4sIQI", b"PK\x06\x07", 0, z64_off, 1)
    eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0xFFFF, 0xFFFF, 0xFFFF,
                       0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    return lh + cdata + cd + z64 + loc + eocd


def test_metadata_and_paths():
    ok(K.META["device"] == "iPhone18,4" and
       K.META["build"] == "24A437" and
       K.META["member"] == "kernelcache.release.d23" and
       K.META["decompressed_size"] == 78528512 and
       K.META["decompressed_sha256"].startswith("55e83b2d") and
       K.META["kernel_uuid"] == "A5A62616-FA9C-337E-9C97-41BB2D427C63" and
       K.META["text_exec_base"] == 0xFFFFFE00084B0000,
       "metadata: pinned exact Air 24A437 d23 image")
    p = K.default_cache_path("/repo")
    ok(str(p) == "/repo/tmp/kernelcache/24A437/kernelcache.release.d23.decompressed",
       "cache path: default under repo tmp/kernelcache/24A437")
    with Patches() as pch:
        pch.set(K.os, "environ", dict(os.environ,
                                      KERNELCACHE_CACHE_DIR="/tmp/kc-cache"))
        ok(str(K.default_cache_path("/repo")) ==
           "/tmp/kc-cache/kernelcache.release.d23.decompressed",
           "cache path: KERNELCACHE_CACHE_DIR overrides")
        pch.set(K.os, "environ", dict(os.environ,
                                      OVERNIGHT_KC="/legacy/kc",
                                      KERNELCACHE_PATH="/other/kc"))
        # resolver precedence is explicit > env; verify explicit path wins
        calls = []
        pch.set(K, "verify_kernelcache", lambda path, meta=None, strict=True: (
            calls.append((str(path), strict)) or {
                "ok": True, "path": str(path), "exact": True,
                "size": 1, "sha256": "x", "uuid": K.META["kernel_uuid"],
                "text_exec": None, "reason": "ok"}))
        info = K.resolve_kernelcache(repo="/repo", explicit="/explicit/kc",
                                     fetch=False)
        ok(calls and calls[0] == ("/explicit/kc", False) and
           info["source"] == "explicit",
           "resolver: explicit path takes precedence and skips fetch")
        calls.clear()
        info = K.resolve_kernelcache(repo="/repo", fetch=False)
        ok(calls and calls[0] == ("/legacy/kc", False) and
           info["source"] == "explicit",
           "resolver: OVERNIGHT_KC takes precedence over default cache")


def test_macho_and_verify():
    u = "A5A62616-FA9C-337E-9C97-41BB2D427C63"
    data = make_macho(u)
    mm = K.parse_macho_meta(data)
    ok(mm["uuid"] == u and
       mm["segments"]["__TEXT_EXEC"][:3] ==
       (0xFFFFFE00084B0000, 0x2FF8000, 0x14AC000),
       "macho: parses __TEXT_EXEC and kernel UUID")
    meta = dict(K.META)
    meta.update({
        "decompressed_size": len(data),
        "decompressed_sha256": hashlib.sha256(data).hexdigest(),
        "kernel_uuid": u,
        "text_exec_base": 0xFFFFFE00084B0000,
        "text_exec_size": 0x2FF8000,
        "text_exec_fileoff": 0x14AC000,
    })
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "kc"
        p.write_bytes(data)
        v = K.verify_kernelcache(p, meta=meta, strict=True)
        ok(v["ok"] and v["exact"] and v["uuid"] == u,
           "verify: accepts exact synthetic kernelcache")
        bad = dict(meta, decompressed_sha256="0" * 64)
        ok(not K.verify_kernelcache(p, meta=bad, strict=True)["ok"],
           "verify: rejects wrong sha256")
        bad2 = dict(meta, decompressed_size=len(data) + 1)
        ok(not K.verify_kernelcache(p, meta=bad2, strict=True)["ok"],
           "verify: rejects wrong size")
        bad3 = dict(meta, kernel_uuid="DEADBEEF-0000-0000-0000-000000000000")
        ok(not K.verify_kernelcache(p, meta=bad3, strict=True)["ok"],
           "verify: rejects wrong UUID")
        ok(K.verify_kernelcache(Path(td) / "missing", meta=meta)["reason"] == "missing",
           "verify: reports missing file")


def test_im4p_zip64_and_fetch():
    payload = b"bvx2" + b"hello-lzfse-payload"
    im4p = make_im4p(payload)
    ok(K.extract_im4p_payload(im4p) == payload,
       "im4p: extracts bvx2 octet-string payload from DER")
    archive = make_zip64("kernelcache.release.d23", im4p)
    meta = dict(K.META)
    meta["member_compressed_size"] = None
    with Patches() as pch:
        pch.set(K, "http_head_size", lambda url, timeout=30, retries=3: len(archive))
        pch.set(K, "http_range",
                lambda url, start, end, timeout=120, retries=3:
                archive[start:end + 1])
        got = K.fetch_zip_member("https://example.invalid/ipsw", len(archive),
                                 "kernelcache.release.d23", log=lambda s: None,
                                 meta=meta)
    ok(got == im4p, "zip64: range fetch + central dir + deflate + CRC32")
    # End-to-end fetch_kernelcache with mocked LZFSE and tiny meta.
    macho = make_macho(K.META["kernel_uuid"])
    fake = dict(K.META)
    fake.update({
        "ipsw_size": len(archive),
        "member_compressed_size": None,
        "member_uncompressed_size": len(im4p),
        "im4p_sha256": hashlib.sha256(im4p).hexdigest(),
        "decompressed_size": len(macho),
        "decompressed_sha256": hashlib.sha256(macho).hexdigest(),
        "text_exec_base": 0xFFFFFE00084B0000,
        "text_exec_size": 0x2FF8000,
        "text_exec_fileoff": 0x14AC000,
    })
    with tempfile.TemporaryDirectory() as td:
        dest = Path(td) / "cache" / "kernelcache.release.d23.decompressed"
        with Patches() as pch:
            pch.set(K, "http_head_size",
                    lambda url, timeout=30, retries=3: len(archive))
            pch.set(K, "http_range",
                    lambda url, start, end, timeout=120, retries=3:
                    archive[start:end + 1])
            pch.set(K, "lzfse_decompress", lambda p, n: macho)
            info = K.fetch_kernelcache(dest, meta=fake, log=lambda s: None)
        ok(dest.is_file() and dest.read_bytes() == macho and
           info["ok"] and info["exact"],
           "fetch: mocked HTTP/LZFSE writes verified cache atomically")
        with Patches() as pch:
            pch.set(K, "fetch_kernelcache",
                    lambda *a, **k: (_ for _ in ()).throw(
                        AssertionError("no fetch expected")))
            pch.set(K, "META", fake)
            info = K.resolve_kernelcache(repo=td, cache_dir_override=str(dest.parent),
                                         fetch=False, log=None)
            ok(info["source"] == "cache" and info["ok"],
               "resolver: valid cache is accepted without fetching")


def test_resolve_missing_and_no_fetch():
    with tempfile.TemporaryDirectory() as td:
        with Patches() as pch:
            pch.set(K, "META", dict(K.META))
            try:
                K.resolve_kernelcache(repo=td, fetch=False, log=None)
                ok(False, "resolver: missing cache without fetch raises")
            except RuntimeError as exc:
                ok("kernelcache missing" in str(exc),
                   "resolver: missing cache without fetch gives actionable error")
            called = []
            pch.set(K, "fetch_kernelcache",
                    lambda dest, meta=None, log=print, url=None: (
                        called.append(str(dest)) or {
                            "ok": True, "path": str(dest), "exact": True,
                            "size": 1, "sha256": "x",
                            "uuid": K.META["kernel_uuid"],
                            "text_exec": None, "reason": "ok"}))
            info = K.resolve_kernelcache(repo=td, fetch=True, log=None)
            ok(called and called[0].endswith("kernelcache.release.d23.decompressed") and
               info["source"] == "fetched",
               "resolver: missing cache auto-fetches into default cache path")


def main():
    test_metadata_and_paths()
    test_macho_and_verify()
    test_im4p_zip64_and_fetch()
    test_resolve_missing_and_no_fetch()
    print("ALL PASS (%d checks)" % N[0])


if __name__ == "__main__":
    main()
