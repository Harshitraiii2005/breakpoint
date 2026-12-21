"""The two new mutators (text-to-html, delete-guard) on the 28 OLD repos only, in scratch copies: frozen 1.1.2 vs 1.1.3. Post-hoc.

usage: python3 benchmark/evidence/new_mutators_v113.py SCANNER SCRATCH_DIR > benchmark/evidence/v113_new_mutators.txt"""
import sys,json,random,shutil,subprocess
from pathlib import Path
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
B=Path(__file__).resolve().parents[1]; S=Path(sys.argv[2]).resolve()
sys.path.insert(0,str(B/"mutators"))
import run as R
from mutators import candidates
h5={r["name"].replace("/","__") for r in json.load(open(B/"holdout5_repos.json"))["repos"]}
h4=[r["name"].replace("/","__") for r in json.load(open(B/"holdout4_repos.json"))["repos"]]
repos={p.name:p for p in (B/"work/pinned").iterdir() if p.is_dir()}|{n:B/"work"/n for n in h4}
repos={k:v for k,v in repos.items() if k not in h5}
V={"112":B/"work/breakpoint_scan.v112.py","113":Path(sys.argv[1]).resolve()}
muts=[]
for name in("text-to-html","delete-guard"):
    pool=[]
    for n,d in sorted(repos.items()):
        pool+=[(n,*x) for x in candidates(d,sorted(R.git(d,"ls-files").splitlines()),name)]
    print(name,len(pool)); muts+=[(name,*m) for m in random.Random(7).sample(pool,min(40,len(pool)))]
def work(item):
    n,ms=item; w=S/"mutcopies"/n; shutil.rmtree(w,ignore_errors=True); w.parent.mkdir(exist_ok=True)
    subprocess.run(["git","clone","-q","--no-hardlinks",str(repos[n].resolve()),str(w)],check=True,capture_output=True)
    base={v:Counter(f["fp"] for f in R.scan(w,p)) for v,p in V.items()}; out=[]
    for name,_,f,line,new in ms:
        p=w/f; t=p.read_text(); L=t.split("\n"); old=L[line-1]; L[line-1]=new; p.write_text("\n".join(L)); r={}
        for v,s in V.items():
            F=R.scan(w,s); nf=Counter(x["fp"] for x in F)-base[v]
            r[v]=[(x["sev"],x["rule"]) for x in F if nf.get(x["fp"]) and x["file"]==f and abs(x["line"]-line)<=3]
        p.write_text(t); out.append((name,n,f,line,old.strip()[:110],r))
    shutil.rmtree(w); return out
by={}
for m in muts: by.setdefault(m[1],[]).append(m)
with ThreadPoolExecutor(4) as ex: res=[x for y in ex.map(work,by.items()) for x in y]
for name in("text-to-html","delete-guard"):
    q=[r for r in res if r[0]==name]; print(name,len(q),{v:sum(bool(r[5][v]) for r in q) for v in V})
for r in res:
    if bool(r[5]["112"])!=bool(r[5]["113"]) or not r[5]["113"]: print(r)
