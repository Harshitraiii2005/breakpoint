"""Old vs new check_dockerfile / check_compose: two built files, the same inputs, findings compared in order.

usage: python3 docker_differential.py OLD_BUILT NEW_BUILT ROOTS...
Inputs: every Dockerfile (Dockerfile*, *.dockerfile) and compose file under ROOTS, each line deleted in turn (first
400 lines) and a set of token swaps; Dockerfiles run twice, with and without being a compose health target."""
import importlib.util
import re
import sys
from pathlib import Path


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


old, new = load("old_bp", sys.argv[1]), load("new_bp", sys.argv[2])
SWAPS = [("true", "false"), ("false", "true"), (":latest", ""), ("USER ", "# USER "), ("HEALTHCHECK", "# HC"),
         ("restart:", "# r:"), ("healthcheck:", "# h:"), ("127.0.0.1:", ""), ("--no-cache-dir", ""), ("| sh", "> x"),
         ("COPY ", "ADD "), ("ADD ", "COPY "), ("${", "$"), ("build:", "# b:"), ("image: ", "image: x/"), ("AS ", "as "),
         ("@sha256", ""), ("host", "bridge"), ("777", "755"), ("gunicorn", "nodemon"), ("rm -rf /var/lib/apt/lists", "")]


def variants(src):
    yield src
    lines = src.splitlines(keepends=True)
    for i in range(min(len(lines), 400)):
        yield "".join(lines[:i] + lines[i + 1 :])
    for a, b in SWAPS:
        if a in src:
            yield src.replace(a, b)
            k = src.find(a)
            yield src[:k] + b + src[k + len(a) :]


def findings(mod, root, kind, p, src, health):
    s = mod.Scanner(root)
    out = []
    s.add = lambda *a, **k: out.append((a, tuple(sorted(k.items()))))
    s.compose_health = {p.resolve()} if health else set()
    getattr(s, kind)(p, src)
    return out


files = inputs = found = bad = 0
for root in map(Path, sys.argv[3:]):
    for p in root.rglob("*"):
        n = p.name
        if not p.is_file() or p.stat().st_size > 400_000:
            continue
        if n.lower() == "dockerfile" or n.lower().startswith("dockerfile.") or n.lower().endswith(".dockerfile"):
            kind, health_cases = "check_dockerfile", (False, True)
        elif re.match(r"(docker-)?compose.*\.ya?ml$", n):
            kind, health_cases = "check_compose", (False,)
        else:
            continue
        src = p.read_text(errors="replace")
        files += 1
        for v in variants(src):
            for h in health_cases:
                inputs += 1
                o, w = findings(old, root, kind, p, v, h), findings(new, root, kind, p, v, h)
                found += len(o)
                if o != w:
                    bad += 1
                    if bad <= 5:
                        print("DIFF", kind, p, "\n old", o[:3], "\n new", w[:3])
print(f"files {files}, inputs {inputs}, findings (old) {found}, differing inputs {bad}")
sys.exit(1 if bad else 0)
