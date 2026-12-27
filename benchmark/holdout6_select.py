"""Holdout 6: pick 8 web repos no breakpoint version has scanned, before any lane-1 rule change (PROTOCOL.md).

usage: python3 benchmark/holdout6_select.py   ->  benchmark/holdout6_repos.json

Two repos per stack, drawn from holdout 5's passers that were not picked plus the new names below, written before any of
them was checked. Same rule as holdouts 2-5, seed 42. Nothing here scans or clones code.
"""
import json
import random
from datetime import datetime, timezone
from pathlib import Path

from historical2_select import used
from holdout2_select import check

B = Path(__file__).resolve().parent
NEW = {
    "Python": ["mealie-recipes/mealie", "healthchecks/healthchecks", "wger-project/wger", "LibrePhotos/librephotos",
               "babybuddy/babybuddy", "TandoorRecipes/recipes"],
    "Go": ["usememos/memos", "filebrowser/filebrowser", "henrygd/beszel", "AlistGo/alist", "glanceapp/glance"],
    "Express": ["advplyr/audiobookshelf", "Yooooomi/your_spotify", "docmost/docmost", "wanderer-org/wanderer"],
    "Next.js": ["linkwarden/linkwarden", "umami-software/umami", "elie222/inbox-zero", "documenso/documenso",
                # added after the first check left one Next.js passer (midday-ai/midday); written before being checked
                "ChatGPTNextWeb/NextChat", "openpanel-dev/openpanel", "langfuse/langfuse", "unkeyed/unkey",
                "teableio/teable", "Kiranism/next-shadcn-dashboard-starter"],
}


def main():
    h5 = json.loads((B / "holdout5_repos.json").read_text())
    picked, names = {r["name"] for r in h5["repos"]}, used()
    repos, checked = [], {}
    for s, new in NEW.items():
        left = [r["name"] for r in h5["candidates"][s] if "reason" not in r and r["name"] not in picked]
        rows = [check(n, s, set()) for n in left] + [check(n, s, names) for n in new]
        checked[s] = rows
        ok = sorted((r for r in rows if "reason" not in r), key=lambda r: r["name"])
        repos += [{**r, "set": "HOLDOUT6"} for r in random.Random(42).sample(ok, min(2, len(ok)))]
    out = {"selected_on": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "seed": 42, "rule": h5["rule"],
           "pick": "two per stack: random.Random(42).sample(passers sorted by name, 2)", "repos": repos, "candidates": checked}
    (B / "holdout6_repos.json").write_text(json.dumps(out, indent=1) + "\n")
    for s, rows in checked.items():
        for r in rows:
            print(f"{s:8} {r['name']:34} {r.get('files', ''):>5} {r.get('reason') or 'PASS'}")
    print("picked:", [r["name"] for r in repos])


if __name__ == "__main__":
    main()
