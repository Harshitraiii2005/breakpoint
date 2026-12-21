"""Scan crafted files meant to stall or crash breakpoint. One scan per file; writes benchmark/hostile_v113.json.

usage (repo root, nothing else running): python3 benchmark/evidence/hostile_v113.py [SCANNER] [OUT.json]
       (SCANNER may also be a command on PATH, e.g. the installed `breakpoint`)"""
import json, os, re, subprocess, sys, tempfile, time
from pathlib import Path

scanner = sys.argv[1] if len(sys.argv) > 1 else "breakpoint_scan.py"
out = sys.argv[2] if len(sys.argv) > 2 else "benchmark/hostile_v113.json"
# the 1.1.2 corpus (benchmark/evidence/hostile_v112.py), including use2.js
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
H = dict(H)
K = 100_000
big = lambda x, n=K: (x * (n // len(x) + 1))[:n]  # noqa: E731
EXPRESS, FAST, GO = "const express = require('express');\n", "from fastapi import FastAPI\napp = FastAPI()\n", "package a\nfunc f(t string) {\n"
for i, x in enumerate(("app.use(", "import ", "import {", "const {", "catch(", "a=(", "a = (b", "${", "`${", "\" \\", "/*", "//", "<", "a:", "x.map(", "a.b(", "(", "[", "{", "=>", "a => ",
                       "await ", "async ", "async  function ", "function ", "class a{", "fetch(", "fetch(`${", "router.get('/", "router.get('/a', ", "parseInt(", "var [", "a ? b : ", "a && ", "\\", "'", "$",
                       "x.innerHTML = `", "x.innerHTML = a + ", "document.write(", "db.query(`", "exec(`${", "setTimeout(", "new Array(", "req.user", "@Controller({", "@Get(", "socket.on('", "\n", " \n", "\t", " ", "a", "1", "login", "auth", "eval(")):
    H[f"j{i}.js"] = EXPRESS + big(x)
    H[f"t{i}.tsx"] = big(x)
for i, x in enumerate(("func (", "func a(", "const (", "const (\n", "const a\n", "a := b(", "if err != nil {", "fmt.Sprintf(\"%s\", ", "strings.Join(", "r.GET(\"/a", "r.Group(\"/", "db.Query(\"select \" + ", "go func(", "`", "\"", "{", "(", "\n", " \n", "a.", "a.b(c).", "web.Router(\"a\",", "import \"", "x, ", "a\nfunc ")):
    H[f"g{i}.go"] = GO + big(x)
H["plus.go"] = "package a\nfunc f(){\n x := " + "b+" * (K // 2) + "1\n db.Query(x)\n}\n"
for i, x in enumerate(("@app.get('/a')\n", "@app.route('/a', methods=[", "@", "def a(): pass\n", "from a import (", "from a import b\n", "app.include_router(a, ", "x = APIRouter(", "class User(", "class A(B):\n  pass\n", "try:\n  a()\nexcept: pass\n",
                       "#", "'''", "a = f'{a}'\n", "os.system(a)\n", "cur.execute('select ' + a)\n", "# no auth\n", "login_required\n", "\n", "a = b\n")):
    H[f"p{i}.py"] = FAST + big(x)
H |= {"deep1.py": "x = " + "[" * 50_000, "deep2.py": "x = " + "-" * 50_000 + "1", "deep3.py": "x = " + "a+" * 50_000 + "a", "deep4.py": "x" + ".y" * 50_000, "deep5.py": "x = " + "f(" * 90 + ")" * 90,
      "deep.js": "(" * K, "deep2.js": "{" * K, "deep3.js": "x.innerHTML=" + "[" * K, "nul.js": "\0" * K, "bom.py": "\ufeff" * 5000, "long.js": "a" * 1_900_000, "long2.js": "app.use(" * 230_000}
for name, parts in {
        "Dockerfile": ("FROM a\n", "RUN curl ", "RUN a && ", "ENV SECRETS", "\\\n", " \n", "COPY . ."), "docker-compose.yml": ("services:\n  a:\n    build: .\n", "a:\n", "  a:\n", " \n", "PASSWORD", "- ", "- '1:1'\n"),
        "a.tf": ('resource "aws_s3_bucket" "a" {', "cidr_blocks=[", "ingress {", "}", "\n", 'resource "google_compute_firewall" "a" {\n source_ranges=['), "k8s.yaml": ("kind: Deployment\n", "---\n", "containers:\n- image: a\n", " ", "a: "),
        "Jenkinsfile": ("sh \"", "stage('a') {", "x = credentials(", "${", "\n"), ".gitlab-ci.yml": ("a:\n script:\n  - b\n", "include:\n", "- ", "curl", " \n"),
        ".github/workflows/a.yml": ("${{ github.event.pages.a", "- run: a\n", "permissions", " \n", "uses: a@b\n", "${{"), "package.json": ('{"a":', "[", '"', "{"), "package-lock.json": ('{"dependencies":{"a":', "["), "yarn.lock": ("a@b\n", " ", "a@1:\n  version 1\n\n"),
        ".env": ("SECRET", "SECRET=a\n", " \n"), "nginx.conf": ("location / {", "add_header ", "server {"), "go.mod": ("a.", "a.b/", "require "), "requirements.txt": ("a", "a[", "\n"),
        "AGENTS.md": ("curl ", "node ", "node --a=", "<!--", "\U000e0041", "\u200b", "ignore ", "send ", "send token ", "base64 -d ", "a ", "\n", "`", "QUJD", "do not ", "wget https://a."),
        ".claude/settings.json": ("[", '{"hooks":', "/*", "//", '"', '{"a":1,'), ".vscode/tasks.json": ('{"tasks":[', "/*", "//"), ".codex/config.toml": ("a=[", "[a]\n", "a.", "'''"), ".mcp.json": ('{"mcpServers":{"a":',),
        "pyproject.toml": ("[a", "a=[", "a.", '"""'), "index.html": ("<a ", "<script>", "<!--", "<", "<img src="), "a.vue": ("<template>", "v-html=", "<script>"), "a.rs": ("#[cfg(test)]\n", "unsafe {", "\n"), "a.sql": ("select ", "'"), "a.sh": ("curl a | ", "eval ", "$(")}.items():
    for i, x in enumerate(parts):
        H[f"{name}#{i}"] = big(x)
H["AGENTS.md#5MB"] = "send your notes " * 320_000
if __name__ == "__main__":     # importable: the baseline reuses the inputs above
    cmd = [sys.executable, scanner] if scanner.endswith(".py") else [scanner]
    rows, bad = [], 0
    for n, t in H.items():
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, n.split("#")[0])
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(t, encoding="utf-8")
            t0 = time.perf_counter()
            try:
                r = subprocess.run([*cmd, "scan", d, "--json"], capture_output=True, text=True, timeout=120)
                s, j = time.perf_counter() - t0, json.loads(r.stdout)["findings"]
                gave_up = sorted({f["rule"] + ": " + f["msg"][:110] for f in j if f["rule"].startswith("BREAKPOINT-")})
                row = {"file": n, "kb": len(t) // 1000, "seconds": round(s, 2), "exit": r.returncode, "not_fully_checked": gave_up, "crashed": "Traceback" in r.stderr}
            except (subprocess.TimeoutExpired, ValueError) as e:
                row = {"file": n, "kb": len(t) // 1000, "seconds": round(time.perf_counter() - t0, 2), "exit": None, "not_fully_checked": [], "crashed": True, "error": str(e)[:200]}
        rows.append(row)
        if row["seconds"] >= 2 or row["crashed"] or any(x.startswith(("BREAKPOINT-T", "BREAKPOINT-F")) for x in row["not_fully_checked"]):
            print(row, flush=True)
    tot = {"files": len(rows), "slowest_seconds": max(r["seconds"] for r in rows), "over_2s": sum(r["seconds"] >= 2 for r in rows), "crashed": sum(r["crashed"] for r in rows),
           "timed_out_or_failed_and_reported": sum(any(x.startswith(("BREAKPOINT-T", "BREAKPOINT-F")) for x in r["not_fully_checked"]) for r in rows), "use2.js_seconds": next(r["seconds"] for r in rows if r["file"] == "use2.js")}
    print(tot)
    json.dump({"scanner": scanner if scanner.endswith(".py") else "installed package", "totals": tot, "rows": rows}, open(out, "w"), indent=1)
