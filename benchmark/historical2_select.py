"""Historical set 2: real, fixed advisories from repos the benchmark has never used (PROTOCOL.md, historical set 2).

usage: python3 benchmark/historical2_select.py   ->  benchmark/historical2.json

The rule, fixed and committed before it was first run:
  repos      CANDIDATES below (self-hosted web apps; written before any was checked), kept if the repo exists, is not
             archived, its GitHub primary language is Python, JavaScript, TypeScript, Go, Svelte or Vue, and its
             name appears nowhere in the benchmark (USED).
  advisories every published repo security advisory of a kept repo, published in WINDOW, that names a fix commit:
             a github.com/<repo>/commit/<sha> URL in the global advisory's references or in the repo advisory's
             description, resolved to a full sha in that repo.
  draw       pool sorted by GHSA id, shuffled with random.Random(SEED), taken in order with at most PER_REPO per
             repo, until N.
historical2.json keeps only GHSA ids, repos and fix commits. This script prints counts only: nothing about an
advisory's text, CWEs or code is printed or saved.
"""
import json
import random
import re
import subprocess
from pathlib import Path

B = Path(__file__).resolve().parent
SEED, N, PER_REPO = 42, 50, 4
WINDOW = ("2025-01-01", "2026-11-30")
LANGS = {"Python", "JavaScript", "TypeScript", "Go", "Svelte", "Vue"}
CANDIDATES = [
    # Python
    "paperless-ngx/paperless-ngx", "netbox-community/netbox", "saleor/saleor", "zulip/zulip", "healthchecks/healthchecks",
    "jumpserver/jumpserver", "searxng/searxng", "frappe/frappe", "getsentry/sentry", "pretix/pretix",
    "HumanSignal/label-studio", "janeczku/calibre-web", "BerriAI/litellm", "mindsdb/mindsdb", "zenml-io/zenml",
    "pyload/pyload", "jupyterhub/jupyterhub", "goauthentik/authentik", "TandoorRecipes/recipes", "cvat-ai/cvat",
    "sissbruecker/linkding", "jhpyle/docassemble", "makeplane/plane", "chatchat-space/Langchain-Chatchat",
    "1Panel-dev/MaxKB", "khoj-ai/khoj", "mlflow/mlflow",
    # JavaScript / TypeScript
    "nocodb/nocodb", "directus/directus", "strapi/strapi", "payloadcms/payload", "n8n-io/n8n", "ToolJet/ToolJet",
    "Budibase/budibase", "TryGhost/Ghost", "NodeBB/NodeBB", "RocketChat/Rocket.Chat", "lobehub/lobe-chat",
    "actualbudget/actual", "docmost/docmost", "toeverything/AFFiNE", "activepieces/activepieces", "Infisical/infisical",
    "Fallenbagel/jellyseerr", "TriliumNext/Notes", "laurent22/joplin", "NginxProxyManager/nginx-proxy-manager",
    "teableio/teable", "labring/FastGPT", "vendure-ecommerce/vendure", "medusajs/medusa", "evershopcommerce/evershop",
    "wekan/wekan", "DIYgod/RSSHub",
    # Go
    "gogs/gogs", "grafana/grafana", "navidrome/navidrome", "zitadel/zitadel", "woodpecker-ci/woodpecker",
    "alist-org/alist", "cloudreve/Cloudreve", "portainer/portainer", "gophish/gophish", "go-vikunja/vikunja",
    "siyuan-note/siyuan", "IceWhaleTech/CasaOS", "mattermost/mattermost",
]


def gh(path, paginate=False):
    p = subprocess.run(["gh", "api", *(["--paginate"] if paginate else []), path], capture_output=True, text=True)
    if p.returncode:
        return None
    if paginate:  # --paginate concatenates JSON arrays: "][" between pages
        return json.loads(p.stdout.replace("]\n[", ",").replace("][", ",") or "[]")
    return json.loads(p.stdout)


def used():
    """Every owner/name mentioned anywhere in the benchmark's JSON, docs or selection scripts."""
    names = set()

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("name", "repo", "full_name") and isinstance(v, str) and "/" in v:
                    names.add(v.lower())
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    for f in B.glob("*.json"):
        if f.name != "historical2.json":
            walk(json.loads(f.read_text()))
    for f in [*B.glob("*.md"), *B.glob("*select.py"), B.parent / "CHANGELOG.md", B.parent / "README.md"]:
        if f.name in (Path(__file__).name, "holdout4_select.py", "holdout5_select.py", "holdout6_select.py"):  # a script's own candidate list
            continue
        names |= {m.lower() for m in re.findall(r"\b([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\b", f.read_text())}
    return names


def fix_commits(repo, adv):
    texts = [adv.get("description") or ""]
    g = gh(f"advisories/{adv['ghsa_id']}")
    if g:
        texts += g.get("references") or []
    shas = set(re.findall(rf"github\.com/{re.escape(repo)}/commit/([0-9a-f]{{7,40}})", " ".join(texts), re.I))
    full = set()
    for s in shas:
        c = gh(f"repos/{repo}/commits/{s}")
        if c:
            full.add(c["sha"])
    return sorted(full)


def main():
    names = used()
    kept, reasons = [], {}
    for r in CANDIDATES:
        meta = gh(f"repos/{r}")
        why = ("not found" if not meta else "already in the benchmark" if r.lower() in names or meta["full_name"].lower() in names
               else "archived" if meta["archived"] else f"language {meta['language']}" if meta["language"] not in LANGS else None)
        if why:
            reasons[r] = why
        else:
            kept.append(meta["full_name"])
    pool = []
    for r in kept:
        for a in gh(f"repos/{r}/security-advisories?state=published&per_page=100", paginate=True) or []:
            if a.get("published_at") and WINDOW[0] <= a["published_at"][:10] <= WINDOW[1] and not a.get("withdrawn_at"):
                commits = fix_commits(r, a)
                if commits:
                    pool.append({"repo": r, "ghsa": a["ghsa_id"], "commits": commits})
    pool.sort(key=lambda a: a["ghsa"])
    random.Random(SEED).shuffle(pool)
    picked, per = [], {}
    for a in pool:
        if len(picked) < N and per.get(a["repo"], 0) < PER_REPO:
            picked.append(a)
            per[a["repo"]] = per.get(a["repo"], 0) + 1
    out = {"rule": __doc__.split("The rule, fixed and committed before it was first run:\n")[1].strip(),
           "seed": SEED, "window": WINDOW, "candidates_kept": kept, "candidates_excluded": reasons,
           "pool_size": len(pool), "advisories": picked}
    (B / "historical2.json").write_text(json.dumps(out, indent=1) + "\n")
    print(f"candidates {len(CANDIDATES)}, kept {len(kept)}, excluded {len(reasons)}; pool {len(pool)}; "
          f"picked {len(picked)} from {len(per)} repos")


if __name__ == "__main__":
    main()
