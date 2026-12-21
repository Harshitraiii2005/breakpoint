"""Hidden-Unicode findings on full clones of ruff, django, fastapi, express and vscode (one folder each in CLONES):
the false-alarm gate.
usage: python3 benchmark/evidence/hidden_unicode_v113.py SCANNER OUT.json CLONES"""
import json,subprocess,sys,concurrent.futures as cf
from pathlib import Path
F,scanner,out=None,*sys.argv[1:3]; F=Path(sys.argv[3])
def go(d):
    sha=subprocess.run(["git","-C",str(d),"rev-parse","HEAD"],capture_output=True,text=True).stdout.strip()
    r=subprocess.run([sys.executable,scanner,"scan",str(d),"--json"],capture_output=True,text=True)
    j=json.loads(r.stdout)
    hid=[{k:f[k] for k in ("sev","rule","file","line","msg")} for f in j["findings"] if f["rule"] in ("SRC-HIDDEN-UNICODE","AGENT-HIDDEN-TEXT")]
    return d.name.replace("__","/",1),{"commit":sha,"files_scanned":j["stats"].get("files"),"hidden_unicode_findings":hid}
with cf.ThreadPoolExecutor(2) as ex: res=dict(ex.map(go,sorted(F.iterdir())))
json.dump(res,open(out,"w"),indent=1)
for n,r in res.items():
    print(n,r["commit"][:10],"files",r["files_scanned"],"hidden-unicode findings",len(r["hidden_unicode_findings"]))
    for f in r["hidden_unicode_findings"]: print("   ",f["sev"],f["rule"],f["file"],f["line"],f["msg"][:140])
