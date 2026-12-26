"""Record the sequence of views(src, lang) lookups in one scan (-j 1, package), then replay it through LRU caches of
several sizes. Counts only, no timing.

usage: PYTHONPATH=REPO python3 benchmark/evidence/views_working_set.py TARGET [scan args]"""
import collections
import contextlib
import importlib
import io
import pkgutil
import sys

import breakpoint
import breakpoint.engines.text as text

mods = [importlib.import_module(m.name) for m in pkgutil.walk_packages(breakpoint.__path__, "breakpoint.")]
seq, size = [], {}
compute = getattr(text, "_views", None) or text.views.__wrapped__  # the uncached function, before or after the fix


def record(src, lang):
    key = (hash(src), len(src), lang)
    seq.append(key)
    out = compute(src, lang)
    size[key] = 0 if out[0] is src else sum(map(len, out))
    return out


cached = text.views
for m in mods:
    if getattr(m, "views", None) is cached:
        m.views = record
cli = importlib.import_module("breakpoint.cli")
with contextlib.redirect_stdout(io.StringIO()):
    cli.main(["scan", *sys.argv[1:], "--json", "-j", "1"])


def misses(n):
    cache, missed = collections.OrderedDict(), 0
    for key in seq:
        if key in cache:
            cache.move_to_end(key)
            continue
        missed += 1
        cache[key] = 1
        if n and len(cache) > n:
            cache.popitem(last=False)
    return missed


print(f"{sys.argv[1].rsplit('/', 1)[-1]}: {len(seq)} calls, {len(set(seq))} distinct (src, lang); "
      + ", ".join(f"maxsize {n}: {misses(n)} misses" for n in (8, 64, 256, 1024, 4096))
      + f"; unbounded: {misses(0)}; unbounded cache holds {sum(size.values()) / 1e6:.1f} M chars")
