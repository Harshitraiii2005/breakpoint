# Benchmark protocol

Written and committed on 2026-12-06, before any repo below was scanned. The commit that adds this file is tagged `bench-freeze`.

## Frozen tool

breakpoint 1.0.3 (`breakpoint_scan.py`, sha256 in `env.json`; identical to the `v1.0.3` release). Every rule change after `bench-freeze` is a post-hoc fix. Post-hoc fixes are reported in their own before/after table and never mixed into the headline numbers.

## Repos

The selection rule and every candidate, with the reason each was excluded, are in `repos.json`. 30 well-known repos were checked; 12 passed, exactly the 4 DEV + 8 SEALED needed, so no further choice was made.

DEV or SEALED was assigned by seeded random choice: one DEV repo per stack. Anyone can rerun it:

```python
import random
stacks = [["fastapi/full-stack-fastapi-template", "mealie-recipes/mealie"],
          ["apache/answer", "casdoor/casdoor", "usememos/memos"],
          ["Mintplex-Labs/anything-llm", "hoppscotch/hoppscotch", "louislam/uptime-kuma"],
          ["ChatGPTNextWeb/NextChat", "gethomepage/homepage", "linkwarden/linkwarden", "umami-software/umami"]]
rng = random.Random(42)
print([rng.choice(sorted(s)) for s in stacks])  # the 4 DEV repos; the other 8 are SEALED
```

- **DEV** repos may be used to tune rules.
- **SEALED** repos are scanned exactly once per frozen version. Their results never drive a rule change, except as a labelled post-hoc fix.
- **Acme Shop** (the planted-bug demo) is a regression suite only: tuned on, not held out, never in the headline.

## Precision (SEALED)

1. **Runs:** each repo, checked out at its pinned sha, gets two runs: `breakpoint scan <repo> --format json`, and the same with `--deps`. The output is saved unmodified, with its sha256 recorded at scan time.
2. **Sampling (seed 42):** samples are drawn per repo from the `--deps` run, with findings sorted by (rule, file, line).
   - All CRITICAL findings, or 15 random ones if there are more.
   - Then HIGH, MEDIUM and LOW split the rest of a 50-finding budget equally. When a stratum runs out, its unused share passes to the others.
   - INFO is not sampled.
3. **Labels:**
   - **TP:** the defect or condition the finding describes is present at that location.
   - **FP:** it is not.
   - **UNCLEAR:** the code alone can't settle it.
   - Every label carries a one-line reason. Whether the severity is right is not judged.
4. **Reporting:**
   - Precision per severity and per rule, with Wilson 95% intervals.
   - Both strict (UNCLEAR counts as FP) and lenient (UNCLEAR excluded).
   - Every rule under 80% is listed.
   - Every percentage shows its n.
5. **Human spot-check:** a random 20% of labels (seed 42), plus every UNCLEAR, is flagged for review by a person.

## Mutation recall (SEALED)

`mutators/mutators.py` defines 12 single-line mutations. `mutators/run.py select` pooled every candidate site across the SEALED repos and drew up to 20 per mutator (seed 42) into `mutations.json`, committed before any mutated scan. A mutation counts as **detected** only when the static scan of the mutated tree has a finding absent from that repo's recorded baseline, in the mutated file, within 3 lines of the mutated line.

## Historical vulnerabilities

- **Pool:** `historical_pool.json` holds every published GitHub security advisory of the DEV and SEALED repos plus five widely deployed projects (open-webui, outline, gitea, langflow, 1Panel) that names a fix commit. That's 174 advisories.
- **Scope:** decided from the advisory's CWEs alone, using the CWE-to-rule table in `historical.py`, before any scan. Advisories that list no CWE are classified by keywords in the summary. Anything without a mapped rule is out of scope; that includes path traversal, SSRF, IDOR, CSRF, open redirect and DoS.
- **Two sets,** both in `historical.json` and committed before any scan:
  - **random20:** 20 advisories drawn with seed 42. It shows how much of a real vulnerability stream is in scope at all.
  - **census:** every in-scope advisory, 51 of the 174. It measures recall.
- **Caught:** the static scan of a fix commit's parent has a finding of a mapped rule, in a file the fix changed, within 5 lines of a line the fix removed or of the point where it inserted code. When an advisory has several fix commits, each parent is scanned, and the advisory is caught if any of them is.
- **Lenient:** any mapped-rule finding anywhere in a changed file. This is reported as a secondary number.

## Post-hoc fixes (1.0.4) and the holdout

Everything above measures the frozen 1.0.3. The rules that failed get fixed in 1.0.4, using anything learned from the SEALED labels, the SEALED mutations, the historical census and Acme Shop.

- **SEALED and historical numbers for 1.0.4 are post-hoc.** They're reported next to 1.0.3 as "after fixing what these repos exposed", never as blind results.
- **Holdout:** the 4 DEV repos. No scan in this benchmark has touched them; `raw/` has no output for any of them at this commit. Their 139 mutations (`holdout_mutations.json`: same mutators, seed 42) were drawn and committed before any 1.0.4 change. Their scan output isn't looked at until 1.0.4 is frozen and tagged `holdout-freeze`.
- **Holdout measurement,** done once, for both 1.0.3 (`bench-freeze`) and 1.0.4 (`holdout-freeze`):
  - **Mutation recall:** the same detection rule as above. The baseline is a scan of the clean repo by the same build.
  - **Precision:** per repo and version, `sample.py`'s procedure on the `--deps` run, with a 25-finding budget (CRITICAL up to 8).
  - **Blind labelling:** both versions' samples are pooled, and a finding both versions report (same rule, file and line) is labelled once. Rows are shuffled with seed 42, and the labelling file doesn't say which version produced a finding.
- **Acme Shop** must stay at 97 of 97.
- **Release:** 1.0.4 goes to PyPI only with the owner's approval.

### How 1.0.4 was fixed on SEALED (`posthoc.py`)

Each round rescans SEALED, samples up to 12 findings per repo that 1.0.4 adds (seed 42), and labels them. The next round's fixes come from those labels, so every round is post-hoc. A finding that is sampled again keeps its label.

| Round | New findings sampled | TP | What the FPs were | Fix |
|---|---|---|---|---|
| 1 | 51 | 6 | Go dynamic WHERE / placeholder helpers / `Sprintf("%s = ?")`; JS-UNAWAITED name collisions (`Object.keys`, zod `.extend`); v-html on sanitized output; `*http.Client {` return types; Express handlers resolved past the route call | Go SQL with only clause lists, placeholder helpers or a parameterized Sprintf is skipped; JS-UNAWAITED only bare and `this.` calls; files that sanitize or render with markdown-it (html off) or highlight.js skip v-html; GO-NO-TIMEOUT only on literals, honouring a later `.Timeout =`; Express and fetch options read only the call's own parentheses |
| 2 | 30 | 15 | Go `IN "+clause, args...`; async handlers with no `await`; `/recover-account` | `args...` counts as bound parameters; API-ASYNC-NO-CATCH needs an `await`; `recover` joins the auth-exempt words |
| 3 | 16 | 15 | an example app's `{@html}` | none |

Two labelled 1.0.3 TPs are lost, both in homepage. DOCKER-NO-HEALTHCHECK is now skipped in `.devcontainer/`, deliberately. DOCKER-ROOT is skipped when the entrypoint drops privileges with su-exec, but homepage's `PUID` defaults to 0, so it still runs as root. That one is a miss.

Because the fixes target FPs that were already labelled, the post-hoc SEALED precision is an upper bound. The holdout decides.

## 1.0.5 and holdout 2

Written and committed on 2026-12-07, before any 1.0.5 rule change. The commit that adds this section is tagged `holdout2-select`.

The 4 DEV repos aren't a holdout any more: their labels are public and 1.0.5 is fixed using them. So 1.0.5 is measured on 4 new repos.

- **Selection:** the candidate list in `holdout2_select.py` was committed before any candidate was checked (commit a5d42bd). The rule is the one in `repos.json`, plus "not already in the benchmark". One repo per stack was drawn with `random.Random(42)` from the sorted passers; `holdout2_repos.json` records every check. The draw: CTFd/CTFd (Flask), getfider/fider (Go), Lissy93/dashy (Express), ItzCrazyKns/Perplexica (Next.js).
- **Mutations:** `holdout2_mutations.json`, 140 of them, drawn with the same mutators and seed before any 1.0.5 change. param-to-fstring and debug-true have no candidate site in these repos.
- **What 1.0.5 may be fixed with:** the SEALED labels, the holdout-1 labels and mutations, the historical census and Acme Shop. Every 1.0.5 number on those sets is post-hoc.
- **No scan before the freeze:** no breakpoint version scans the holdout-2 repos until 1.0.5 is tagged `holdout2-freeze` and pushed. Cloning them to draw mutations reads no scanner output.
- **Measurement, done once:** exactly as for holdout 1, comparing 1.0.4 (`holdout-freeze`) with 1.0.5 (`holdout2-freeze`):
  - Mutation recall, with the same detection rule.
  - Precision on the `--deps` run, with a 25-finding budget per repo and version (CRITICAL up to 8).
  - Both versions' samples pooled, deduplicated by (rule, file, line), shuffled with seed 42, and labelled with the version hidden.
- **Labeller:** the same AI model as before, under the same label rules, with the same caveat. A random 20% (seed 42), plus every UNCLEAR, is flagged for a person to check.
- **Release:** 1.0.5 goes to PyPI only with the owner's approval.

### What 1.0.5 changes (frozen as `holdout2-freeze`, sha256 in `env.json`)

Every change comes from a labelled FP or a missed mutation on SEALED or holdout 1:

| Rule | Change | From |
|---|---|---|
| CONTRACT-* | A Go route registered on a router this file didn't create (a function parameter) sits under a prefix built elsewhere, so it matches a call by suffix. Calls made from server-side code (`server/`, `pages/api/`, `app/api/`, or files importing Node built-ins) are not frontend calls. | answer's route groups (0/11 on holdout 1); uptime-kuma's notification providers |
| JS-UNAWAITED | Also `fetch()` / `axios.*()` whose result is used as the response, or that stands alone as a statement with no `.then`/`.catch` | remove-await, 1/20 on holdout 1 |
| JS-NO-TIMEOUT (new, LOW) | `axios.create({...})` with no timeout | drop-timeout, 0/20 on holdout 1 |
| SECRET | Private keys and obviously fake tokens (`sk_live_AAAA…`) in test files | holdout 1, SEALED |
| PY-ASSERT | `assert x is not None`, `isinstance`, a bare name: type narrowing | 0/4 on holdout 1 |
| DEP-WILDCARD, DEP-NO-LOCKFILE | `*` on a package that lives in the repo; `bun.lock` | 0/3, 0/3 on holdout 1 |
| Docker / compose | Healthchecks defined in compose or a base compose file; test-runner images; root `.dockerignore`; `image:` naming a local `build:`; test compose files; lowercase `dockerfile` names | holdout 1 |
| DEPLOY-ENV-TRACKED | Only when the file holds a secret-shaped key | 0/3 on holdout 1 |
| JS-XSS-REACT / SINK, JS-KEY-INDEX, JS-LOCALHOST, GO-PANIC, JS-PUBLIC-SECRET | Files that sanitize (DOMPurify, escape helpers); `Array.from({length})` skeletons; `placeholder=` hints; panics in `main()`/`init()`; test files | holdout 1, SEALED |
| is_test | `provider-test.ts` is app code again (the 1.0.4 regression); `.maestro/`, `playwright/` are tests | holdout 1 |

Post-hoc check before the freeze, against the 1.0.4 labels on all 12 old repos: 48 of 64 labelled FPs are gone and 167 of 169 labelled TPs are kept. The 2 lost are skeleton lists (`[...Array(n)].map((_, i) => <X key={i}/>)`) that SEALED labelled TP and holdout 1 labelled FP. The labeller was inconsistent; 1.0.5 follows the later, stricter reading. Acme Shop: 97 of 97.

## Disclosure

These are real, widely deployed projects, so the following rules apply to security findings labelled TP:

- **Private report first:** a code-level weakness (injection, hardcoded secret, missing auth, path traversal, unsafe deserialization, SSRF, credentialed CORS and the like) is reported privately to the maintainers, through their security policy, before any detail is published.
- **Withheld locations:** until the issue is fixed, or 90 days have passed, the public `labels.csv` withholds its file and line. Rule, severity and label stay, so the precision numbers can still be checked.
- **Raw output stays local:** raw scan output is not committed until disclosure is finished. Its sha256 is committed at scan time, so it can't be quietly changed later. `reproduce.sh` regenerates it from the pinned commits.
- **Known dependency CVEs (`DEP-VULN`)** are public already and are not withheld.

### 1.0.6 (post-hoc only)

The 1.0.5 historical run showed that its XSS sanitizer skip applied to the whole file, hiding a real sink in open-webui. 1.0.6 narrows that skip to the sink's own lines and to variables assigned from a sanitizer, and changes nothing else. Both holdouts are used up, so 1.0.6 has no blind measurement. A further rule change would need a third holdout before any blind claim. 1.0.5 was never published; 1.0.6 went to PyPI with the owner's approval.

## 1.0.7 and holdout 3

Written and committed on 2026-12-08. At this point no holdout-3 candidate has been checked, cloned or scanned. 1.0.7 has 19 commits on `qa/backlog-1.0.7`. Its coverage round (Jenkins and GitLab CI, test-code checks, more ML and Terraform rules) has not started, and none of that round's rule changes exist yet. The commit that adds this section is tagged `holdout3-select`.

Both earlier holdouts are used up. 1.0.7 is measured on new repos, in two strands. `holdout3_select.py` writes `holdout3_repos.json`.

- **Web strand:** the same rule and stacks as `repos.json`.
  - The candidates are holdout 2's list minus its 4 picks. That list was committed (a5d42bd) before any 1.0.7 work existed, and none of these repos has been scanned.
  - Each candidate is checked again today. One repo per stack is drawn with `random.Random(42)` from the sorted passers.
- **Infra strand:** one repo per stack (ML, Terraform, Kubernetes, CI/CD).
  - The candidate lists are in `holdout3_select.py`, written before any candidate was checked.
  - Rule:
    - not archived;
    - pushed in the last 2 years;
    - 50-3,000 tracked files;
    - has the stack's files: a dependency file naming `torch`; at least 10 `.tf` files; a `Chart.yaml`/`kustomization.yaml` or a `k8s`/`kubernetes`/`manifests` folder of YAML; or a `Jenkinsfile`, `.gitlab-ci.yml`, `.circleci/config.yml` or `azure-pipelines.yml`;
    - not a deliberately vulnerable training repo;
    - not used anywhere in the benchmark or in 1.0.7 rule development (this excludes the 11 public repos cloned for that).
  - The draw is the same: one per stack, `random.Random(42)`.
- **Mutations:** `holdout3_mutations.json` is drawn for the web strand with the same 12 mutators and seed. It is committed before any coverage-round rule change.
- **No scan before the freeze:** no breakpoint version scans a holdout-3 repo until 1.0.7 is frozen and tagged `holdout3-freeze`. Cloning a repo to draw mutations reads no scanner output.
- **Measurement, done once,** comparing 1.0.6 (`v1.0.6`) with 1.0.7 (`holdout3-freeze`):
  - **Web strand mutation recall:** the same detection rule as before.
  - **Web strand precision:** the `--deps` run, a 25-finding budget per repo and version (CRITICAL up to 8). Both versions' samples are pooled, deduplicated by (rule, file, line), shuffled with seed 42, and labelled with the version hidden.
  - **New-rule precision, both strands:**
    - The population is every non-INFO finding, in 1.0.7's `--deps` scans of all 8 repos, from a rule ID that 1.0.6 does not have.
    - Up to 10 per rule are sampled (seed 42, sorted by repo, file and line).
    - Labels follow the same rules. Results are reported per rule with Wilson 95% intervals.
    - The infra strand is measured only this way. The mutators target web code, so there is no infra mutation recall.
- **Labeller:** the same AI model as before, under the same label rules, with the same caveat. A random 20% (seed 42), plus every UNCLEAR, is flagged for a person to check.
- **No severity change from this measurement:** whatever the per-rule precision, new rules stay MEDIUM or lower in 1.0.7.

### What 1.0.7 changes (frozen as `holdout3-freeze`, sha256 in `env.json`)

1.0.7 is the 19 commits listed in `CHANGELOG.md` (1.0.7) plus the coverage round, commit e3351cb.

- **The 19 commits:**
  - Non-UTF-8 and oversized files are reported, not skipped silently.
  - Config rule-ID typos are errors.
  - `CONTRACT-*`/`API-NO-AUTH` drop to MEDIUM.
  - `PY-SQLI`/`GO-SQLI` follow SQL built in variables.
  - New `SECRET` formats.
  - New Express, ML, GitHub Actions, Kubernetes and Terraform rules.
- **The coverage round:** Jenkins and GitLab CI rules, `CI-CURL-PIPE`, `TEST-*` rules for Python and JS test code, `ML-LLM-*`, `ML-NO-EVAL-MODE`, `JS-LLM-KEY-IN-BROWSER`, `TF-IAM-WILDCARD`, more `TF-PUBLIC-BUCKET` forms, and `TF-IMDSV1`.

Every new rule is MEDIUM or LOW.

No holdout repo, at any number, was read or scanned while these rules were written.

Real-code checks used repos outside every benchmark set. Like the 11 in `holdout3_select.py`, they are excluded from future holdouts:
- getredash/redash, lnbits/lnbits, knadh/listmonk
- parse-community/parse-dashboard, ether/etherpad-lite, lukevella/rallly, usesend/useSend
- jenkinsci/kubernetes-plugin, jenkinsci/configuration-as-code-plugin, jenkins-infra/pipeline-library, jenkinsci/docker
- GNOME/gtk, GNOME/glib, wireshark/wireshark, inkscape/inkscape
- ultralytics/yolov5, Lightning-AI/litgpt, facebookresearch/dinov2
- terraform-aws-modules/terraform-aws-eks, terraform-google-modules/terraform-google-network, grafana/helm-charts

Acme Shop: 97 of 97.

### Holdout 3 results (measured once, 2026-12-08)

- **Order:** `holdout3-freeze` (commit 79aa001, 01:02:02 +0530) came before the first holdout-3 scan (01:02:10). Both holdout-3 tags were created locally and pushed only with these results, because the work brief forbade pushing at the time. So the order can't be checked from GitHub.
- **Scans:** 1.0.6 and 1.0.7 `--deps` on the 4 web repos, and 1.0.7 on the 4 infra repos, each run once. The 12 raw outputs stay local. Their sha256s were written to `raw/SHA256SUMS` at scan time, but committed only with these results, after labelling. The files still match them.
- **Web precision:** 158 rows labelled (100 per version, 42 shared), with the version hidden. Population-weighted, strict: 1.0.6 51.8% (41.0–62.6), 1.0.7 48.4% (37.0–59.8). The difference is not measurable. Files: `holdout3_precision.json`, `holdout3_labels.csv`.
- **New-rule precision:** 18 of 20 (90%, Wilson 69.9–97.2%): GHA-UNPINNED-ACTION 10/10, ML-UNSAFE-LOAD 5/7, TEST-DEAD-ASSERT 2/2, GITLAB-UNPINNED-IMAGE 1/1. No other new rule fired on these 8 repos, so the rest have no real-code measurement. This sample is 1.0.7-only by construction, so it isn't version-blind. File: `holdout3_newrules_precision.json`.
- **Mutation recall, web strand, strict:** 88/157 for both versions, the same 88 mutations. Lenient: 98/157 for both.
- **Spot-check:** flagged 32 of 158 web labels and 4 of 20 new-rule labels (random 20%, seed 42, plus the one UNCLEAR). No person has checked them yet.
- **Disclosure:**
  - 4 TPs are code-level weaknesses: TLS verification off toward remote servers (3) and a raw HTML sink fed by a user-supplied URL (1).
  - `holdout3_labels.csv` withholds their file, line and reason (the reason would point to the code), and the same for 2 FPs in the same file as one of them.
  - The private report to the maintainers comes first, under the rules above.
  - The new-rule labels stay private for now, because 5 of them are unsafe-deserialization TPs.
- **Labelling rule added:** a label's reason no longer quotes a secret-shaped string, even a fake one, so the label files pass breakpoint's own `SECRET` check.

## Historical set 2 (for 1.1.0)

Written and committed on 2026-12-08, before `historical2_select.py` was first run and before any 1.1.0 rule work. The 51-advisory census is now a training set. 1.1.0's rules are written against it, so every 1.1.0 number on it is post-hoc.

- **Selection, fixed in `historical2_select.py`:**
  - **Repos:** a candidate list of self-hosted web apps, written before any of them was checked. A repo is kept if it exists, isn't archived, and has Python, JavaScript, TypeScript, Go, Svelte or Vue as its GitHub primary language. It is dropped if its name appears anywhere in the benchmark: the current 51's repos, every holdout pick and candidate, the 1.0.7 dev clones, and anything named in these docs.
  - **Advisories:** every published repo security advisory of a kept repo, published 2025-01-01 to 2026-11-30, that names a fix commit. A fix commit is a `github.com/<repo>/commit/<sha>` URL in the global advisory's references or in the repo advisory's description, resolved to a full sha in that repo. Advisories without one are dropped. The 2026-12-06 pool was built by hand and isn't reproducible, so this rule is new.
  - **Draw:** pool sorted by GHSA id, shuffled with `random.Random(42)`, and taken in order with at most 4 per repo until 50.
- **Sealing:** `historical2.json` holds only GHSA ids, repos and fix commits. The script prints counts only. Until 1.1.0 is frozen and both versions have run, no advisory text, CWE, diff or code of set 2 is opened, read or printed.
- **Measurement, done once per version** (1.0.8 = `v1.0.8` file, 1.1.0 = the freeze commit), with `historical.py run2 SCANNER TAG`:
  - Each advisory's CWEs are fetched by the script at run time and mapped with the same `cwes()` and `CWE_RULES` as the first 51. Nothing is printed beyond verdicts.
  - Rule IDs new in 1.1.0 are added to the existing CWE rows of `CWE_RULES` before the freeze. No CWE row is added, so the scope rule doesn't change.
  - Caught (strict, 5 lines) and lenient are scored exactly as for the first 51.
  - Out-of-scope advisories count as missed in the all-50 number. They're also reported apart: in-scope caught / in-scope.
- **After the runs:** set-2 advisories may be read only to classify each by type (authorization, code execution, XSS, injection, other). A rule bug found after this is fixed in a later version and reported as such. Set 2 is never re-run with a changed rule.

### 1.1.0 development notes (training set: the 51 advisories)

**The four near misses** (lenient but not strict in the 1.0.3 run). Each fix diff was read. None led to a change in where a finding is reported:

| Advisory | Finding | Verdict |
|---|---|---|
| 1Panel GHSA-p9xf-74xh-mhw5 | `GO-SHELL`, container.go:566 | Real: this `bash -c` runs a string built from the parameters the fix now checks. The fix adds that check at the top of the function, about 10 lines above. The line is already the sink's. |
| langflow GHSA-9fpm-3445-2vx4 | `PY-EVAL`, helpers/flow.py:381 | Coincidence: the fix only edits a docstring about 85 lines away in that file. |
| open-webui GHSA-3xpf-xq7r-v8c5 | `JS-XSS-SINK`, FilePreview.svelte:141 | Coincidence: an SVG `innerHTML`. The bug is the iframe near line 403. |
| open-webui GHSA-8wvc-869r-xfqf | `JS-XSS-SINK`, notes/utils.ts:35 | Real: this is the vulnerable sink. The fix sanitizes the value where it is assigned, 23 lines above. The line is already the sink's. |

For the two real hits, a strict catch would need the finding moved from the sink to wherever the fix happened to be written. A sink finding belongs on the sink, so that would be tuning to the score, and it was not done. They stay strict misses unless another rule catches them for its own reason.

**Harness fix, before set 2 was run (2026-12-16).** While checking why langflow's Smart Transform advisory was a miss, the training set showed a bug in `historical.py`. For a large commit, GitHub's commit API returns most files without a `patch` (118 of 157 in that commit), and the harness treated those files as unchanged. A finding on the exact line the fix changed could not be credited. Diffs now come from `git diff`. The strict and lenient definitions, the 5-line window, the parent commit and the scope table are the same. Each result also keeps the verdict the old harness would have given (`verdict_api_patches_only`), so the effect of the fix is visible for every version.

**Rule mapping.** `LATER_RULES` in `historical.py` lists the rule IDs added since the census was fixed, each next to the existing rule it belongs with. It applies to every version run with a tag. It includes the two `ML-LLM-*` rules from 1.0.7, which had never been mapped, so 1.0.8 gets credit for them too. No CWE is added.

### Historical set 2 results (measured once, 2026-12-16)

- **Order:** freeze commit `5ab30e8` at 17:27:23 +0530, then 1.0.8 and 1.1.0 once each, finished at 17:56:19. Nothing was pushed, so the order can't be checked from GitHub.
- **In scope:** 13 of 50. Strict: 1 of 13 for both versions. Lenient: 3 of 13 for both.
- **Types:** `historical2_types.csv`, assigned after the runs by an AI model, not checked by a person.
- **Set 2 is used up.** It can't be a blind set for a later version.

## 1.1.1 and holdout 4

Written and committed on 2026-12-17, before any holdout-4 candidate was checked and before any 1.1.1 rule change. 1.1.1 adds no detection rule. It removes false positives whose causes are already known from the holdout 1-3 labels: auth decorators and routers breakpoint can't read, seed-data passwords, same-name functions, and values that aren't errors.

- **Repos:** 8, two per web stack, chosen by `holdout4_select.py` with the same rule and seed as holdout 2.
  - **List A:** holdout 2's candidates that were never picked and never cloned for rule work. Some stacks have a single one left.
  - **List B:** a new candidate list, in the script. A name that appears anywhere in the benchmark is dropped.
- **No scan before the freeze.** Mutations are drawn first (same 12 mutators, seed 42). No holdout-4 code or scanner output is read until 1.1.1 is committed as frozen, with its sha256 in `env.json`.
- **Measurement, done once,** 1.1.0 (commit `5ab30e8`) against 1.1.1, on `--deps` scans:
  - **Primary: what the fixes removed.** Every non-INFO finding 1.1.0 reports and 1.1.1 doesn't, by (rule, file, line). Up to 40 are sampled (seed 42) and labelled. The aim is that at least 90% are FPs. Every lost TP is listed.
  - **What they added:** the same for findings only 1.1.1 reports, up to 20.
  - **Precision of each version:** as on holdout 3, but with a budget of 15 findings per repo (CRITICAL up to 8). Pooled, shuffled, version hidden.
  - **Planted bugs:** strict mutation recall for both versions. It must not fall.
- **Expected:** with this many labels, only a precision change of 15 points or more could be told apart from noise. That is why the removed findings are the primary measure.
- **After the measurement** no rule changes in 1.1.1. A bug found then is fixed in a later version and reported.

### Holdout 4 results (measured once, 2026-12-17)

- **Order:** sealed at `b35104b`, frozen at `fd50abc` (13:45:49 +0530), then scanned. Nothing was pushed, so the order can't be checked from GitHub.
- **Primary:** 13 findings removed, all labelled, 13 FPs (Wilson 77.2-100%). The aim of at least 90% was met on the point estimate; the interval goes below it. 0 added.
- **Precision:** 1.1.0 86.8% (62.7-100), 1.1.1 85.9% (61.7-100). Not a measurable difference.
- **Planted bugs, strict:** 72 of 159 for both, the same 72.
- **Disclosure:** 1 TP (a workflow script injection) is withheld in `holdout4_labels.csv`. It has not been reported to the maintainers yet.
- **Holdout 4 is used up.**

## 1.1.2 and holdout 5

Written and committed on 2026-12-17, before any holdout-5 candidate was checked and before any 1.1.2 rule change. On holdout 4, 3 of 19 sampled HIGH and CRITICAL findings outside dependency CVEs were right. 1.1.2 works on the three groups behind that: `JS-XSS-SINK`, the SQL rules (`JS-SQLI`, `GO-SQLI`, `PY-SQLI`) and `API-NO-AUTH`. Over all earlier label sets, the SQL rules and `API-NO-AUTH` have no TP at all.

- **Repos:** 8, two per web stack, chosen by `holdout5_select.py` with holdout 2's rule and seed 42.
- **Planted bugs:** the same 12 mutators, plus two new ones, because none of the 12 plants an XSS and `delete-auth` finds few sites. `text-to-html` turns `x.textContent = value` into `innerHTML`. `delete-guard` removes a login decorator or middleware from one route. Up to 20 each, drawn and committed before any rule change. The total over the original 12 is reported apart, so it stays comparable.
- **No scan before the freeze,** and no holdout-5 code is read until then.
- **Measurement, done once,** 1.1.1 (commit `fd50abc`) against 1.1.2, static scans. Every finding of either version goes into one of two pools. Up to 60 are drawn from each (seed 42), shuffled together, and labelled with the version hidden:
  - **Pool A, blocking findings (primary):** HIGH and CRITICAL in either version, outside `DEP-VULN`. Reported: precision of what each version puts at HIGH or CRITICAL.
  - **Pool B, the three groups:** any severity above INFO. Reported: precision per group and version, at MEDIUM and above.
- **What could go wrong is measured too:** every real finding that 1.1.2 drops or lowers is listed, and planted-bug recall is reported per mutator. A finding lowered in severity still counts as reported.
- **Decided in advance:** if a group is right less than half the time at MEDIUM and above in 1.1.2's sample, with at least 5 labelled, it ships at LOW. That changes the severity only, is made after the measurement, and is reported as such. No other rule change follows the measurement.

### Holdout 5 results (measured once)

- **Order:** sealed at `9fd5c34`, frozen at `2b7be37` (tag `holdout5-freeze`), then scanned. The planted-bug gate was amended before the freeze; REPORT.md says how and why.
- **One difference from the plan:** the scans ran with `--deps`, not static. `DEP-VULN` is left out of both pools, so no number depends on it.
- **Primary:** precision of blocking findings 21.7% (14.4-28.9) for 1.1.1, 27.1% (18.2-36.0) for 1.1.2. The intervals overlap.
- **Dropped or lowered real findings:** none dropped; 6 `API-NO-AUTH` lowered from MEDIUM to LOW.
- **Planted bugs, strict:** original 12 mutators 70 of 179 for both; all 14, 86 and 83 of 207.
- **The rule decided in advance** is triggered for `JS-XSS-SINK` (0 of 9 right at MEDIUM and above). Not for SQL (1 labelled) or `API-NO-AUTH` (4 labelled).
- **Disclosure:** 9 TPs are withheld in `holdout5_labels.csv`, not reported to the maintainers yet.
- **Holdout 5 is used up.**

## Lane 1 and holdout 6

Written and committed on 2026-12-27, before any holdout-6 candidate was checked and before any lane-1 rule change (`SECRET` in dev, QA and seed files; vendored files; test files). The two lane-1 changes merged so far (#50, #52) are speed only: their findings are identical to `baseline_main_da9a499` in every CI run.

- **Repos:** 8, two per web stack, chosen by `holdout6_select.py` with holdout 2's rule and seed 42. The candidates are holdout 5's unpicked passers plus the new names in the script, which were written before any of them was checked.
- **Planted bugs:** the same 14 mutators as holdout 5, up to 20 each, drawn and committed before any lane-1 rule change.
- **No scan before the freeze,** and no holdout-6 code is read until then.
- **Measurement, done once, at the release candidate,** `main` at `0f0e4ec` (before lane 1) against the frozen candidate, static scans. Pools A and B as for holdout 5, version hidden, seed 42.
- **Decided in advance:** each lane-1 rule change keeps every labelled TP in the dev sets, and is judged here. CRITICAL and HIGH precision must not drop, and planted-bug recall per mutator is reported. A real finding that the candidate drops or lowers is listed.
