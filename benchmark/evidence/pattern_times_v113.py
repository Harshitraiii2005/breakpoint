"""Time every regex in breakpoint_scan.py (compiled, inline and rule tables) on 100 KB of hostile text built from the pattern itself: repeats of its pieces and near-misses. Run from the repo root, nothing else running. usage: pattern_times_v113.py [KB] [limit ms]"""
import re,sys,os,time,signal,ast,random
sys.path.insert(0,os.getcwd())
import breakpoint_scan as b
N=int(sys.argv[1])*1000 if len(sys.argv)>1 else 100_000; LIM=float(sys.argv[2])/1000 if len(sys.argv)>2 else .1
pats={}
def walk(x,name,d=0):
    if isinstance(x,re.Pattern): pats.setdefault((x.pattern,x.flags),name)
    elif isinstance(x,dict) and d<5: [walk(v,name,d+1) for v in x.values()]
    elif isinstance(x,(list,tuple,set,frozenset)) and d<5: [walk(v,name,d+1) for v in x]
for k,v in vars(b).items():
    if not k.startswith("__"): walk(v,k)
# patterns written inline in functions, and JS_RULES-style string rules
for node in ast.walk(ast.parse(open(b.__file__).read())):
    if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and isinstance(node.func.value,ast.Name) and node.func.value.id=="re" and node.args and isinstance(node.args[0],ast.Constant) and isinstance(node.args[0].value,str):
        fl=0
        for a in node.args[1:]+[k.value for k in node.keywords]:
            for n in ast.walk(a):
                if isinstance(n,ast.Attribute) and isinstance(n.value,ast.Name) and n.value.id=="re": fl|=getattr(re,n.attr,0) if isinstance(getattr(re,n.attr,0),re.RegexFlag) else 0
        try: c=re.compile(node.args[0].value,fl)
        except re.error: continue
        pats.setdefault((c.pattern,c.flags),f"inline {node.func.attr} :{node.lineno}")
SRC=open(b.__file__).read()
def how(name):
    if name.startswith("inline"): m={name.split()[1].replace("compile","match")}
    else: m=set(re.findall(r"\b"+re.escape(name)+r"\.(match|fullmatch|search|finditer|findall|sub|split)\b",SRC)) or {"finditer"}
    return "finditer" if m-{"match","fullmatch"} else "fullmatch" if m=={"fullmatch"} else "match"
for k in ("JS_RULES","GO_RULES","PY_RULES","ANY_RULES"):
    for r in getattr(b,k,[]):
        for x in r:
            if isinstance(x,str) and re.search(r"[\\(\[]",x):
                try: pats.setdefault((x,32),k+" "+str(r[2]))
                except re.error: pass
for k,v in b.DEP_INDEX.items(): pats.setdefault((v,32),"DEP_INDEX "+k)
import re._parser as P, re._constants as C
def sample(tree,rng,depth=0):
    """one string that the pattern (or a piece of it) matches, near enough"""
    out=""
    for op,av in tree:
        n=str(op)
        if n=="LITERAL": out+=chr(av)
        elif n=="NOT_LITERAL": out+="a" if av!=97 else "b"
        elif n=="ANY": out+="a"
        elif n=="IN":
            c=None
            neg=str(av[0][0])=="NEGATE"
            if neg: c=next((x for x in " a(1,x\"'-" if not any(hit(i,x) for i in av[1:])),"z")
            else:
                i=rng.choice(av); c=chr(i[1]) if str(i[0])=="LITERAL" else chr(i[1][0]) if str(i[0])=="RANGE" else {"CATEGORY_SPACE":" ","CATEGORY_WORD":"a","CATEGORY_DIGIT":"1"}.get(str(i[1]),"-")
            out+=c
        elif n in("MAX_REPEAT","MIN_REPEAT","POSSESSIVE_REPEAT"):
            lo,hi,sub=av; k=lo if rng.random()<.4 else min(int(hi) if hi is not C.MAXREPEAT else lo+2,lo+2); out+="".join(sample(sub,rng,depth+1) for _ in range(min(k,6)))
        elif n=="SUBPATTERN": out+=sample(av[3],rng,depth+1)
        elif n=="ATOMIC_GROUP": out+=sample(av,rng,depth+1)
        elif n=="BRANCH": out+=sample(rng.choice(av[1]),rng,depth+1)
    return out
def hit(i,x):
    k=str(i[0])
    return k=="LITERAL" and chr(i[1])==x or k=="RANGE" and i[1][0]<=ord(x)<=i[1][1] or k=="CATEGORY" and {"CATEGORY_SPACE":x.isspace(),"CATEGORY_WORD":x.isalnum() or x=="_","CATEGORY_DIGIT":x.isdigit()}.get(str(i[1]),False)
def seeds(pat,fl,rng):
    out={" ","a","\n","a ","a.","a-","(","{","[","\"","'","/","a\n"," \n","a(","1","A","-","\t","a,"}
    try: T=P.parse(pat,fl)
    except Exception: return out
    for _ in range(10): out.add(sample(T,rng))
    L=list(T)
    for i in range(1,len(L)+1):          # prefixes: near-misses that fail late
        for _ in range(2): out.add(sample(L[:i],rng))
    for i in range(len(L)):              # each piece alone
        out.add(sample(L[i:i+1],rng))
    full=sample(T,rng)
    for c in range(1,min(len(full),40)): out.add(full[:c])
    return {x for x in out if x}
class TO(BaseException): pass
def boom(*_): raise TO
signal.signal(signal.SIGALRM,boom)
bad={}; rng=random.Random(1); t00=time.time()
for (pat,fl),name in pats.items():
    H=how(name); rx=re.compile(pat,fl); worst=(0,"")
    S=seeds(pat,fl,rng)
    texts={("rep",x):(x*(N//len(x)+1))[:N] for x in S}
    for x in list(S)[:25]:
        for tail in ("a"," ","(","\n","\\","-"):
            texts[("pre",x,tail)]=x+tail*(N-len(x))
    if name in ("SEED_DATA","AGENT_INSTRUCTIONS","AGENT_CONFIG"): texts={k:v[:4096] for k,v in texts.items()}      # matched against paths only
    if "[^={;" in pat and "inline match" in name: texts={k:v[:200] for k,v in texts.items()}      # the scanner passes 200 characters
    for k,s in texts.items():
        signal.setitimer(signal.ITIMER_REAL,0.4); t=time.perf_counter()
        try:
            if H=="finditer":
                for _ in rx.finditer(s): pass
            else: getattr(rx,H)(s)
        except TO: pass
        signal.setitimer(signal.ITIMER_REAL,0); t=time.perf_counter()-t
        if t>worst[0]: worst=(t,k)
        if t>=.4: break
    if worst[0]>LIM: bad[name+" "+pat[:90]]=worst
for k,(t,x) in sorted(bad.items(),key=lambda z:-z[1][0]): print(f"{t*1000:6.0f}ms {k!r:.130}  <- {str(x)[:80]!r}")
print(len(pats),"patterns,",len(bad),f"over {LIM*1000:.0f} ms on {N//1000} KB; took {time.time()-t00:.0f}s")
