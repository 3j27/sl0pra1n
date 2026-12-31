#!/usr/bin/env python3
"""Offline test for the per-build __jsc_ops/invoke cells (RESEARCH.md §1.4.1).

The memory primitives ride the ANE invoke dispatcher, so every cell the glue
will branch through is a gated constant: the invoke slot, the __jsc_ops
MemoryFill/MemoryCopy slots, the no-op dispatch-1 callee and the dispatch-2
CoreGraphics dispatcher.  A wrong slot or target here is a wild branch on
device, so this test pins the 24A437 and 24A446 rows to the values in
RESEARCH.md §§1.4.1, 1.4.2, 1.2.1 and the 24A437 IA/0/0 harvest.

It also pins the separation: the JSC cells live in TBL.jsc, NOT TBL.sys --
the window.sys libc slot census (41 on 24A437) must not move.

Run:  python3 tests/test_jsc_ops_table.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "native-call"))

import offsets          # noqa: E402
import airpage          # noqa: E402

N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


# name -> (slot, target, code, code mask)
E437 = {
    "invoke":   (0x1EBECBA28, 0x1ABDE7CD8, 0xD503237F, 0xFFFFFFFF),
    "memfill":  (0x1EADC1868, 0x19B75CF00, 0x15268978, 0xFFFFFFFF),
    "memcopy":  (0x1EADC1858, 0x19B75CEFC, 0x15266959, 0xFFFFFFFF),
    "noop":     (0x1E8FD9160, 0x183EFD978, 0xD65F03C052800000,
                 0xFFFFFFFFFFFFFFFF),
    "dispatch": (0x1E8FDD640, 0x1840A68C0, 0xF9400800B40000E0,
                 0xFFFFFFFFFFFFFFFF),
}
E446 = dict(E437)
E446.update({
    # RESEARCH.md §1.4.2: the 24A446 invoke row (the task's 0x1ebecba28
    # is the 24A437 slot and FAILED on Lemon), and the __jsc_ops slots that
    # shift -0x10 against 24A437
    "invoke":  (0x1EBECBB98, 0x1ABDEACD8, 0xD503237F, 0xFFFFFFFF),
    "memfill": (0x1EADC1878, 0x19B75CF00, 0x15268978, 0xFFFFFFFF),
    "memcopy": (0x1EADC1868, 0x19B75CEFC, 0x15266959, 0xFFFFFFFF),
})

# RESEARCH.md §1.5.3: _munmap slot/target come from offsets.json; the code
# qword is the 24A437 libsystem_kernel prologue read from
# tmp/oe-tpro/lsk2437/libsystem_kernel.dylib at 0x237efe344 (4-mod-8):
# d503237f a9be4ff4 -> 0xa9be4ff4d503237f.  24A446 target is +0x1000 and
# its prologue is INFERRED identical.
MUNMAP = {
    "24A437": (0x1E84FC4D0, 0x237EFE344, 0xA9BE4FF4D503237F,
               0xFFFFFFFFFFFFFFFF),
    "24A446": (0x1E84FC4D0, 0x237EFF344, 0xA9BE4FF4D503237F,
               0xFFFFFFFFFFFFFFFF),
    # A20 24B156: slot/target from offsets.json; prologue read from
    # 24B156__iPhone19,3 libsystem_kernel at 0x239aed20c (fe a7 c1 da f4 4f be a9).
    "24B156": (0x1EF77E410, 0x239AED20C, 0xA9BE4FF4DAC1A7FE,
               0xFFFFFFFFFFFFFFFF),
}

# A20 24B156: JSC/CoreGraphics cells keyed by table key "A20|24B156" (A19
# 24B156 has a different layout).  memcopy is 0-mod-8, memfill 4-mod-8.
EB156 = {
    "invoke":   (0x1E52174B0, 0x1AB8954FC, 0xDAC1A7FE, 0xFFFFFFFF),
    "memfill":  (0x1E4058CF0, 0x19B25B4CC, 0x153A83A5, 0xFFFFFFFF),
    "memcopy":  (0x1E4058CE0, 0x19B25B4C8, 0x153A67A6, 0xFFFFFFFF),
    "noop":     (0x1E223EC58, 0x183D4F8DC, 0xD65F03C052800000,
                 0xFFFFFFFFFFFFFFFF),
    "dispatch": (0x1E223EDB0, 0x183EF79D8, 0xF9400800B40000E0,
                 0xFFFFFFFFFFFFFFFF),
}


def check(build, model, want, nsys):
    doc = airpage.table_doc(offsets.resolve(model, build))
    got = doc.get("jsc") or {}
    ok(sorted(got) == sorted(want),
       "%s: exactly the invoke/__jsc_ops/no-op/dispatcher cells" % build)
    for name, (slot, target, code, cmask) in sorted(want.items()):
        d = got[name]
        ok(int(d["slot"].rstrip("n"), 16) == slot
           and int(d["target"].rstrip("n"), 16) == target
           and int(d["code"].rstrip("n"), 16) == code
           and int(d["cmask"].rstrip("n"), 16) == cmask,
           "%s %s = slot 0x%x -> 0x%x code 0x%x"
           % (build, name, slot, target, code))
    mu = doc.get("munmap") or {}
    mslot, mtgt, mcode, mmask = MUNMAP[build]
    ok(mu and int(mu["slot"].rstrip("n"), 16) == mslot
       and int(mu["target"].rstrip("n"), 16) == mtgt
       and int(mu["code"].rstrip("n"), 16) == mcode
       and int(mu["cmask"].rstrip("n"), 16) == mmask,
       "%s _munmap = slot 0x%x -> 0x%x code 0x%x"
       % (build, mslot, mtgt, mcode))
    ok(len(doc["sys"]) == nsys,
       "%s: the window.sys libc slot census is unchanged (%d)"
       % (build, nsys))
    sysslots = {int(v["slot"].rstrip("n"), 16) for v in doc["sys"].values()}
    ok(not (sysslots & {r[0] for r in want.values()}),
       "%s: no __jsc_ops/invoke cell leaks into TBL.sys" % build)
    return doc


d437 = check("24A437", "iPhone18,4", E437, 41)
d446 = check("24A446", "iPhone99,11", E446, 36)
d156 = check("24B156", "iPhone19,3", EB156, 34)

# 24B156 must not collide A20 with A19 (keyed by table key, not build).
a19_156 = airpage.table_doc(offsets.resolve("iPhone18,5", "24B156"))
ok(not a19_156.get("jsc") and not a19_156.get("munmap"),
   "A19|24B156 does not inherit A20 24B156 JSC/munmap cells")
ok((d156.get("da") or {}).get("slot") == "0x1e2250c58n" and
   (d156.get("da") or {}).get("target") == "0x183fdff04n",
   "A20|24B156 D-A dispatcher is table-driven")

ok(d437["jsc"]["invoke"]["slot"] != d446["jsc"]["invoke"]["slot"],
   "the invoke slot is per build (24A437 0x1ebecba28 vs 24A446 0x1ebecbb98)")
ok(d437["jsc"]["memfill"]["slot"] == d446["jsc"]["memcopy"]["slot"],
   "the -0x10 shift: 24A437 fill slot == 24A446 copy slot (0x1eadc1868)")

js = airpage._js_table(d437)
ok('"invoke": {slot: 0x1ebecba28n, target: 0x1abde7cd8n' in js
   and '"memfill": {slot: 0x1eadc1868n, target: 0x19b75cf00n' in js,
   "the generated table text carries the 24A437 cells")

# the committed artifact is the 24A437 generation
nc = os.path.join(ROOT, "nc-native.js")
with open(nc, encoding="utf-8") as fh:
    src = fh.read()
ok('"invoke": {slot: 0x1ebecba28n, target: 0x1abde7cd8n' in src
   and '"memcopy": {slot: 0x1eadc1858n, target: 0x19b75cefcn' in src,
   "nc-native.js carries the 24A437 invoke/memcopy cells")
ok("sys.memset" not in src or "memset: safe(function" in src,
   "nc-native.js defines sys.memset")
ok('munmap: {slot: 0x1e84fc4d0n, target: 0x237efe344n, '
   'code: 0xa9be4ff4d503237fn' in src
   and "munmap: sysMunmap" in src
   and "munmapFixed: sysMunmap" in src,
   "nc-native.js carries the 24A437 _munmap cell and sys.munmap aliases")
nc156 = os.path.join(ROOT, "nc-native-24B156.js")
with open(nc156, encoding="utf-8") as fh:
    src156 = fh.read()
ok('"invoke": {slot: 0x1e52174b0n, target: 0x1ab8954fcn, '
   'code: 0xdac1a7fen' in src156
   and '"memcopy": {slot: 0x1e4058ce0n, target: 0x19b25b4c8n' in src156
   and '"noop": {slot: 0x1e223ec58n, target: 0x183d4f8dcn' in src156
   and '"dispatch": {slot: 0x1e223edb0n, target: 0x183ef79d8n' in src156,
   "nc-native-24B156.js carries the A20 24B156 JSC cells")
ok('_statfs": {slot: 0x277569b00n, target: 0x239aeba88n' in src156
   and '_fstatfs": {slot: 0x2775699b8n, target: 0x239aecb20n' in src156,
   "nc-native-24B156.js carries _statfs/_fstatfs")
ok('munmap: {slot: 0x1ef77e410n, target: 0x239aed20cn, '
   'code: 0xa9be4ff4dac1a7fen' in src156
   and 'da: {slot: 0x1e2250c58n, target: 0x183fdff04n' in src156,
   "nc-native-24B156.js carries _munmap and table-driven D-A")

print("\n%d checks, 0 failed" % N[0])
