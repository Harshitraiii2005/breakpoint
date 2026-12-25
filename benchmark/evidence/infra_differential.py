"""Old (main's built file) vs new (this branch's built file) check_k8s / check_terraform on corpus files + mutations."""
import importlib.util, re, sys
from pathlib import Path
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
old, new = load("old_bp", sys.argv[1]), load("new_bp", sys.argv[2])
roots = [Path(a) for a in sys.argv[3:]]
class OldStub:
    def __init__(self): self.out = []
    def add(self, *a, **k): self.out.append((a, tuple(sorted(k.items()))))
class NewStub(new.InfraChecks):
    def __init__(self): self.out = []
    def add(self, *a, **k): self.out.append((a, tuple(sorted(k.items()))))
def run(kind, p, src):
    o, n = OldStub(), NewStub()
    getattr(old.Scanner, kind)(o, p, src); getattr(n, kind)(p, src)
    return o.out, n.out
SWAPS = [("true", "false"), ("false", "true"), ("0.0.0.0/0", "10.0.0.0/8"), ("10.0.0.0/8", "0.0.0.0/0"), ('"22"', '"8080"'),
         ("= 22", "= 0"), ("= 0", "= -1"), ("65535", "443"), ('"*"', '"s3:Get"'), ('"s3:GetObject"', '"*"'), ("Allow", "Deny"),
         ("Deny", "Allow"), ("Deployment", "DaemonSet"), ("DaemonSet", "Deployment"), (":latest", ""), (":1.27.0", ":latest"),
         ("optional", "required"), ("required", "optional"), ("private", "public-read"), ("tcp", "-1"), ("Inbound", "Outbound"),
         ("EGRESS", "INGRESS"), ("[", ""), ("}", ""), ("{", "")]
def variants(src):
    yield src
    lines = src.splitlines(keepends=True)
    for i in range(min(len(lines), 400)):
        yield "".join(lines[:i] + lines[i + 1 :])
    for a, b in SWAPS:
        if a in src:
            yield src.replace(a, b)
            k = src.find(a); yield src[:k] + b + src[k + len(a):]
files, inputs, findings, bad = 0, 0, 0, 0
for root in roots:
    for p in root.rglob("*"):
        if not p.is_file() or p.stat().st_size > 400_000: continue
        if p.suffix == ".tf": kind = "check_terraform"
        elif p.suffix in (".yml", ".yaml"):
            try: src = p.read_text(errors="replace")
            except OSError: continue
            if not old.K8S_WORKLOAD.search(src): continue
            kind = "check_k8s"
        else: continue
        src = p.read_text(errors="replace"); files += 1
        for v in variants(src):
            inputs += 1
            o, n = run(kind, p, v); findings += len(o)
            if o != n:
                bad += 1
                if bad <= 5: print("DIFF", kind, p, "\n old", o[:3], "\n new", n[:3])
print(f"files {files}, inputs {inputs}, findings (old) {findings}, differing inputs {bad}")
sys.exit(1 if bad else 0)
