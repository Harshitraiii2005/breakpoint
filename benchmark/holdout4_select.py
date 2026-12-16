"""Holdout 4: pick 8 web repos no breakpoint version has scanned, before any 1.1.1 rule change (PROTOCOL.md).

usage: python3 benchmark/holdout4_select.py   ->  benchmark/holdout4_repos.json

Two repos per stack: one from holdout 2's candidates nobody has used (list A), one from the new list below (list B),
written before any candidate was checked. Same rule as holdout 2. Nothing here scans code.
"""
import json
import random
from datetime import datetime, timezone
from pathlib import Path

from historical2_select import used
from holdout2_select import check

B = Path(__file__).resolve().parent
NEW = {
    "Python": ["rommapp/romm", "wizarrrr/wizarr", "flaskbb/flaskbb", "indico/indico", "argilla-io/argilla",
               "morpheus65535/bazarr", "fief-dev/fief", "simple-login/app"],
    "Go": ["owncast/owncast", "miniflux/v2", "photoprism/photoprism", "filebrowser/filebrowser", "traggo/server",
           "AdguardTeam/AdGuardHome", "evcc-io/evcc", "statping-ng/statping-ng"],
    "Express": ["advplyr/audiobookshelf", "louislam/dockge", "seerr-team/seerr", "FlowiseAI/Flowise", "maildev/maildev",
                "bluewave-labs/Checkmate", "requarks/wiki", "ether/etherpad-proxy"],
    "Next.js": ["documenso/documenso", "formbricks/formbricks", "xitanggg/open-resume", "ajnart/homarr", "rybbit-io/rybbit",
                "unkeyed/unkey", "sadmann7/skateshop", "steven-tey/novel"],
}
# candidates of list A that were cloned while 1.0.7's rules were written (PROTOCOL.md)
SEEN = {"getredash/redash", "lnbits/lnbits", "knadh/listmonk", "parse-community/parse-dashboard", "ether/etherpad-lite",
        "lukevella/rallly", "usesend/useSend"}


def main():
    h3 = json.loads((B / "holdout3_repos.json").read_text())
    picked = {r["name"] for r in h3["repos"]}
    old = {s: [r["name"] for r in h3["candidates"][s] if r["name"] not in picked | SEEN] for s in NEW}
    names, repos, checked = used(), [], {}
    for s in NEW:
        for lst, cands, taken in (("A", old[s], set()), ("B", NEW[s], names)):
            rows = [check(n, s, taken) for n in cands]
            checked[f"{s} {lst}"] = rows
            ok = sorted((r for r in rows if "reason" not in r), key=lambda r: r["name"])
            if ok:
                repos.append({**random.Random(42).choice(ok), "set": "HOLDOUT4"})
    out = {"selected_on": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "seed": 42, "rule": h3["rule"]["HOLDOUT3"],
           "pick": "one per stack and list: random.Random(42).choice(passers sorted by name)", "repos": repos, "candidates": checked}
    (B / "holdout4_repos.json").write_text(json.dumps(out, indent=1) + "\n")
    for s, rows in checked.items():
        for r in rows:
            print(f"{s:10} {r['name']:34} {r.get('files', ''):>5} {r.get('reason') or 'PASS'}")
    print("picked:", [r["name"] for r in repos])


if __name__ == "__main__":
    main()
