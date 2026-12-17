"""Holdout 5: pick 8 web repos no breakpoint version has scanned, before any 1.1.2 rule change (PROTOCOL.md).

usage: python3 benchmark/holdout5_select.py   ->  benchmark/holdout5_repos.json

Two repos per stack, drawn from holdout 4's passers that were not picked plus the new names below, written before any of
them was checked. Same rule as holdout 2. Nothing here scans code.
"""
import json
import random
from datetime import datetime, timezone
from pathlib import Path

from historical2_select import used
from holdout2_select import check

B = Path(__file__).resolve().parent
NEW = {
    "Python": ["arc53/DocsGPT", "ckan/ckan", "Skyvern-AI/skyvern", "fossasia/open-event-server", "OpenBMB/ChatDev",
               "assafelovic/gpt-researcher"],
    "Go": [],
    "Express": ["getmaxun/maxun", "automatisch/automatisch", "thelounge/thelounge", "heyform/heyform"],
    "Next.js": ["boxyhq/saas-starter-kit", "CapSoftware/Cap", "midday-ai/midday", "reworkd/AgentGPT", "Dokploy/dokploy",
                "pdovhomilja/nextcrm-app", "AykutSarac/jsoncrack.com", "noodle-run/noodle"],
}


def main():
    h4 = json.loads((B / "holdout4_repos.json").read_text())
    picked, names = {r["name"] for r in h4["repos"]}, used()
    repos, checked = [], {}
    for s, new in NEW.items():
        left = [r["name"] for k, rows in h4["candidates"].items() if k.startswith(s + " ") for r in rows
                if "reason" not in r and r["name"] not in picked]
        rows = [check(n, s, set()) for n in left] + [check(n, s, names) for n in new]
        checked[s] = rows
        ok = sorted((r for r in rows if "reason" not in r), key=lambda r: r["name"])
        repos += [{**r, "set": "HOLDOUT5"} for r in random.Random(42).sample(ok, min(2, len(ok)))]
    out = {"selected_on": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "seed": 42, "rule": h4["rule"],
           "pick": "two per stack: random.Random(42).sample(passers sorted by name, 2)", "repos": repos, "candidates": checked}
    (B / "holdout5_repos.json").write_text(json.dumps(out, indent=1) + "\n")
    for s, rows in checked.items():
        for r in rows:
            print(f"{s:8} {r['name']:34} {r.get('files', ''):>5} {r.get('reason') or 'PASS'}")
    print("picked:", [r["name"] for r in repos])


if __name__ == "__main__":
    main()
