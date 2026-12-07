"""Holdout 2: pick 4 repos that no breakpoint version has scanned, before any 1.0.5 rule change (PROTOCOL.md).

usage: python3 benchmark/holdout2_select.py   ->  benchmark/holdout2_repos.json

The candidate list below was written before any candidate was checked. Each is checked against the same rule as
repos.json through the GitHub API, then one repo per stack is drawn with random.Random(42) from the sorted passers.
Nothing here scans code.
"""
import base64
import json
import random
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

B = Path(__file__).resolve().parent
CANDIDATES = {
    "Python": ["CTFd/CTFd", "getredash/redash", "dgtlmoon/changedetection.io", "Netflix/dispatch",
               "lfnovo/open-notebook", "Chainlit/chainlit", "MODSetter/SurfSense", "lnbits/lnbits"],
    "Go": ["gotify/server", "binwiederhier/ntfy", "go-shiori/shiori", "photoview/photoview",
           "getfider/fider", "knadh/listmonk", "semaphoreui/semaphore", "pocket-id/pocket-id"],
    "Express": ["thedevs-network/kutt", "requarks/wiki.js", "sct/overseerr", "Lissy93/dashy",
                "OpenSignLabs/OpenSign", "danny-avila/LibreChat", "ether/etherpad-lite", "parse-community/parse-dashboard"],
    "Next.js": ["lukevella/rallly", "spliit-app/spliit", "mfts/papermark", "karakeep-app/karakeep",
                "ItzCrazyKns/Perplexica", "mckaywrigley/chatbot-ui", "usesend/useSend", "openstatusHQ/openstatus"],
}
BACKEND = {"Python": r"\b(fastapi|flask)\b", "Go": r"^module\s", "Express": r'"express"\s*:', "Next.js": r'"next"\s*:'}
DEPFILE = {"Python": r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|setup\.py)$", "Go": r"(^|/)go\.mod$",
           "Express": r"(^|/)package\.json$", "Next.js": r"(^|/)package\.json$"}
FRONTEND = re.compile(r"\.(tsx|jsx|vue|svelte)$|(^|/)(static|public|assets|web|ui|frontend|client|src)/.*\.(js|ts)$")
SKIP = re.compile(r"(^|/)(node_modules|vendor|test|tests|e2e|examples?)/")


def gh(path):
    p = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    return json.loads(p.stdout) if p.returncode == 0 else None


def check(name, stack, used):
    meta = gh(f"repos/{name}")
    if not meta:
        return {"name": name, "reason": "not found"}
    out = {"name": name, "stars": meta["stargazers_count"], "url": meta["html_url"], "branch": meta["default_branch"]}
    if name.lower() in used:
        return {**out, "reason": "already in the benchmark"}
    if meta["archived"]:
        return {**out, "reason": "archived"}
    if datetime.fromisoformat(meta["pushed_at"].replace("Z", "+00:00")) < datetime.now(timezone.utc) - timedelta(days=730):
        return {**out, "reason": "not pushed in the last 2 years"}
    sha = gh(f"repos/{name}/commits/{meta['default_branch']}")["sha"]
    tree = gh(f"repos/{name}/git/trees/{sha}?recursive=1")
    files = [t["path"] for t in tree["tree"] if t["type"] == "blob"]
    out.update(sha=sha, files=len(files), pushed_at=meta["pushed_at"][:10])
    if tree.get("truncated") or not 50 <= len(files) <= 3000:
        return {**out, "reason": f"{len(files)} tracked files (outside 50-3,000)"}
    if not any(re.search(r"(^|/)[^/]*Dockerfile[^/]*$|\.dockerfile$", f, re.I) for f in files):
        return {**out, "reason": "no Dockerfile"}
    if not any(FRONTEND.search(f) and not SKIP.search(f) for f in files):
        return {**out, "reason": "no JS/TS frontend"}
    for f in sorted((f for f in files if re.search(DEPFILE[stack], f) and not SKIP.search(f)), key=len)[:25]:
        blob = gh(f"repos/{name}/contents/{f}?ref={sha}")
        text = base64.b64decode(blob["content"]).decode("utf-8", "replace") if blob and blob.get("content") else ""
        m = re.search(BACKEND[stack], text, re.I | re.M)
        if m:
            line = next(l for l in text.splitlines() if re.search(BACKEND[stack], l, re.I))
            return {**out, "stack": stack, "backend_evidence": f"{f}: {line.strip()[:80]}"}
    return {**out, "reason": f"no {stack} backend in a dependency file"}


def main():
    used = {r["name"].lower() for r in json.loads((B / "repos.json").read_text())["repos"]}
    checked = {s: [check(n, s, used) for n in names] for s, names in CANDIDATES.items()}
    picked = []
    for s, rows in checked.items():
        ok = sorted((r for r in rows if "reason" not in r), key=lambda r: r["name"])
        picked.append(random.Random(42).choice(ok))
    out = {"selected_on": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "seed": 42,
           "rule": json.loads((B / "repos.json").read_text())["rule"] + " Not in repos.json.",
           "pick": "one per stack: random.Random(42).choice(passers sorted by name)",
           "repos": [{**r, "set": "HOLDOUT2"} for r in picked],
           "candidates": checked}
    (B / "holdout2_repos.json").write_text(json.dumps(out, indent=1) + "\n")
    for s, rows in checked.items():
        for r in rows:
            print(f"{s:8} {r['name']:34} {r.get('files', ''):>5} {r.get('reason') or 'PASS ' + r['backend_evidence']}")
    print("picked:", [r["name"] for r in picked])


if __name__ == "__main__":
    main()
