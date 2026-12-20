"""Scan time of crafted files, 1.1.1 vs 1.1.2 (seconds). Run from the repo root, with nothing else running.

usage: python3 benchmark/evidence/hostile_v112.py > benchmark/evidence/v112_hostile.txt"""
import subprocess,sys,tempfile,time
from pathlib import Path
H={"sinks.js":"".join(f"let a{i} = a{i-1};\nx.innerHTML = a{i};\n" for i in range(1,9000)),
 "samevar.js":"x.innerHTML = a;\na = b + a;\n"*9000,
 "tmpl.js":"x.innerHTML = `"+"${`"*9000,
 "tmpl2.js":("x.innerHTML = `"+"${a}"*1200+"`;\n")*60,
 "parens.js":"x.innerHTML = "+"("*40000,
 "braces.js":"const {"*30000+"\nx.innerHTML = a\n",
 "colon.js":"a : b "*30000+"\nx.innerHTML = a\n",
 "dots.js":"a.b"*40000+"\nx.innerHTML = a\n",
 "cond.js":"x.innerHTML = "+"a 'b' "*900+";\n"+"x.innerHTML = a;\n"*3000,
 "sql.js":"db.query(`select ${a} ${b}`);\n"*6000,
 "sql2.js":'db.query("a" + '+"b + "*2000+"c);\n"*1+'db.query("a" + b);\n'*5000,
 "use.js":"const express=require('express');\nconst app=express();\n"+"app.use(auth, r);\n"*8000,
 "use2.js":"const express=require('express');\n"+"app.use("*20000,
 "routes.js":"const express=require('express');\n"+"router.post('/x', a, b);\n"*4000,
 "q.go":"package a\nfunc f(t string) {\n"+'\tdb.Query("SELECT * FROM " + t)\n'*9000+"}\n",
 "v.go":"package a\nfunc f(t string) {\n"+'\tq := "SELECT * FROM " + t\n\tdb.Query(q)\n'*5000+"}\n",
 "clean.go":"package a\nfunc f(t string) {\n"+'\tdb.Query("SELECT * FROM " + quote('+"a("*200+"))\n"*1+'\tdb.Query("S" + '+"quote"*6000+")\n}\n",
 "names.go":"package a\nfunc f(t string) {\n"+"".join(f'\tq{i} := "SELECT * FROM " + t\n' for i in range(6000))+"}\n",
 "sql.py":"def f(c,t):\n"+"    c.execute(f'select * from {t}')\n"*5000,
 "sqlv.py":"def f(c,t):\n    q = f'select {t}'\n"+"    q += f' {t}'\n    c.execute(q)\n"*700,
 "cls.py":"from fastapi import Depends\n"+"".join(f"class A{i}(A{i+1}):\n    x = Depends(y)\n" for i in range(4000)),
 "inc.py":"app.include_router("+"("*20000,}
only=sys.argv[1:]
for n,t in H.items():
    if only and n not in only: continue
    d=tempfile.mkdtemp(); (Path(d)/n).write_text(t); r={}
    for v in ("benchmark/work/breakpoint_scan.v111.py","breakpoint_scan.py"):
        t0=time.time()
        try: subprocess.run([sys.executable,v,"scan",d],capture_output=True,timeout=40); r[v[-7:]]=round(time.time()-t0,1)
        except subprocess.TimeoutExpired: r[v[-7:]]=">40"
    print(n,len(t)//1000,"KB",*r.values(),flush=True)
