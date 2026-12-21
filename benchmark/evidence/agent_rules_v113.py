"""Agent-rule findings on the 16 public agent-file repos (sparse checkouts, one folder each in CLONES).
usage: python3 benchmark/evidence/agent_rules_v113.py SCANNER OUT.json CLONES"""
import json,subprocess,sys,concurrent.futures as cf
from pathlib import Path
S,scanner,out=None,*sys.argv[1:3]; S=Path(sys.argv[3])
def go(d):
    sha=subprocess.run(["git","-C",str(d),"rev-parse","HEAD"],capture_output=True,text=True).stdout.strip()
    files=len(subprocess.run(["git","-C",str(d),"ls-files","-z"],capture_output=True,text=True).stdout.split("\0"))-1
    r=subprocess.run([sys.executable,scanner,"scan",str(d),"--json"],capture_output=True,text=True)
    j=json.loads(r.stdout)["findings"]
    ag=[{k:f[k] for k in ("sev","rule","file","line","msg")} for f in j if f["rule"].startswith(("AGENT","SRC-HID"))]
    return d.name.replace("__","/",1),{"commit":sha,"files_checked_out":files,"agent_findings":ag}
with cf.ThreadPoolExecutor(4) as ex: res=dict(ex.map(go,sorted(S.iterdir())))
json.dump(res,open(out,"w"),indent=1)
import collections; c=collections.Counter((f["sev"],f["rule"]) for r in res.values() for f in r["agent_findings"])
for k,v in sorted(c.items()): print(v,*k)
for n,r in res.items():
    for f in r["agent_findings"]:
        if f["sev"] in ("CRITICAL","HIGH"): print("##",n,f["sev"],f["rule"],f["file"],f["line"],f["msg"][:200])
