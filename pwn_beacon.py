"""Tagless beacon-path classification shared by the server and host tools.

The active protocol has no per-run tag: a parent page beacon is
`/beacon/<stage>` (stage may contain slashes, e.g. `pl/install`, `nc/done`,
`stage/uc1`) and a child frame beacon is `/beacon/f<N>/<stage>` with a fixed
frame id (`f1`, `f2`, ...).  Historical logs used `/beacon/<tag>/<stage>`
(and `<tag>b<N>` for child frames); read-only decoders still recognise that
shape so old evidence stays readable, but nothing in the live path depends
on a tag.
"""
import re

FRAME_RE = re.compile(r"^f(\d+)$")
LEGACY_FRAME_RE = re.compile(r"^(.+)b(\d+)$")

# First path segment of a tagless multi-segment stage.
TAGLESS_PREFIXES = frozenset((
    "pl", "nc", "dfg", "stage", "in", "cont", "drv", "scan",
))


def classify_target(target):
    """Classify one decoded path after `/beacon/` (query stripped).

    Returns (frame, stage, legacy_tag):
      * frame is "" for the parent page, or "f<N>" for a fixed child frame.
      * stage is the full beacon stage (e.g. "D", "pl/install", "stage/uc1").
      * legacy_tag is non-empty only for a historical tagged path; live code
        must never filter or match on it.
    """
    p = str(target or "").strip().strip('"').strip("/")
    if not p:
        return "", "", ""
    segs = p.split("/")
    first = segs[0]
    if len(segs) > 1 and FRAME_RE.match(first):
        return first, "/".join(segs[1:]), ""
    if first in TAGLESS_PREFIXES:
        return "", p, ""
    if len(segs) == 1:
        return "", first, ""
    legacy_tag = first
    stage = "/".join(segs[1:])
    frame = ""
    m = LEGACY_FRAME_RE.match(legacy_tag)
    if m:
        frame = "f" + m.group(2)
    return frame, stage, legacy_tag


def split_target(path):
    """`/beacon/...` or bare target -> (frame, stage, legacy_tag)."""
    s = str(path or "")
    if "/beacon/" in s:
        s = s.split("/beacon/", 1)[1]
    s = s.split("?", 1)[0]
    return classify_target(s)
