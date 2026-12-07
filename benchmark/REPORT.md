# breakpoint benchmark report

How often is a breakpoint finding real, how much does it catch, and how does it compare with Semgrep, Bandit and eslint-plugin-security? The method was fixed in [PROTOCOL.md](PROTOCOL.md) before each measurement. Every number below comes from a committed file in this folder, and [reproduce.sh](reproduce.sh) rebuilds them from the pinned commits.

**Read this first:**
- **Who labelled:** every TP/FP label was made by an AI model (Claude) reading the code, not by a person. The protocol flags a random 20% of the labels, plus every UNCLEAR, for a person to check. That check hasn't been done yet, so treat every precision figure here as unverified until it is.
- **The scanner itself uses no AI.** breakpoint's scan is rule-based, and the AI only labelled the results afterwards. The optional `--llm` flag was never used here.

## Headline

On 4 popular open-source repos no scan had touched before, measured once and labelled without showing which version produced each finding:

| | 1.0.3 | 1.0.4 |
|---|---|---|
| Precision, population-weighted (95% CI) | 48.5% (34.5–62.4) | **72.7% (60.6–84.7)** |
| Labelled findings | 100 | 100 |
| Findings reported (non-INFO) | 1,579 | 1,293 |
| Planted bugs caught (mutation recall) | 34 / 139 | 75 / 139 |

So in 1.0.4, roughly 7 in 10 findings point at a real defect or condition, but HIGH severity is still mostly wrong (see below).

The holdout repos are fastapi/full-stack-fastapi-template, apache/answer, louislam/uptime-kuma and linkwarden/linkwarden. Files: [holdout_precision.json](holdout_precision.json), [holdout_labels.csv](holdout_labels.csv), [holdout_mutation_results.v103.json](holdout_mutation_results.v103.json), [holdout_mutation_results.v104.json](holdout_mutation_results.v104.json).

## What was measured

| Test | What it answers | Set |
|---|---|---|
| Precision | When it flags something, is it real? | 8 SEALED repos (1.0.3), 4 holdout repos (1.0.3 vs 1.0.4) |
| Mutation recall | Does it catch a bug planted in real code? | 178 SEALED + 139 holdout mutations, 12 mutators |
| Historical recall | Would it have caught real, published vulnerabilities? | 51 advisories with fix commits (census) |
| Competitors | Same repos, same labelling rules | Semgrep 1.188.0 (`p/default`), Bandit 1.9.4, eslint-plugin-security 4.2.1 |
| Acme Shop | Does it still catch the 97 bugs planted in the demo? | Regression only: tuned on, never in the headline |
| Performance | Speed, scaling, cache | See below |

The 12 repos were chosen by a fixed rule from 30 well-known candidates. The DEV/SEALED split came from a seeded random draw (PROTOCOL.md).

## 1.0.3, frozen (pre-registered)

**Precision on SEALED.** 400 labelled findings, population 8,780, strict (UNCLEAR counts as FP). Files: [precision.json](precision.json), [labels.csv](labels.csv).

| Severity | Estimate (95% CI) | Sample |
|---|---|---|
| All | **64.8%** (57.2–72.4) | 175 / 400 |
| CRITICAL | 51.0% (46.5–55.5) | 31 / 62 |
| HIGH | 15.4% (4.3–26.6) | 25 / 115 |
| MEDIUM | 55.4% (37.9–73.0) | 45 / 114 |
| LOW | 90.1% (79.5–100) | 74 / 109 |

By repo it ranged from 2% (memos) to 93% (NextChat).

**Mutation recall on SEALED:** 51 / 178. Two Go mutations turned out invalid. On the 176 valid ones it's still 51.
- Caught: bare-except 20/20, cors-wildcard 5/5, frontend-method 12/20, rename-route 7/20, delete-auth 5/20.
- Missed every planted SQL string concatenation (0/20), dropped timeout (0/20), removed await (0/20) and unpinned dependency (0/20).

**Historical recall:** 3 / 51 real advisories caught strict, 7 / 51 lenient.
- Strict means a mapped rule fires within 5 lines of the fix. Lenient means a mapped rule fires anywhere in a file the fix changed.
- In a random draw of 20 advisories from the same projects, only 3 were even in breakpoint's scope. Most real vulnerabilities in these apps are authorization logic, business rules and iframe sandboxing, which a pattern scanner can't see.

**Acme Shop:** 97 / 97.

## What 1.0.3 got wrong

These rules failed on SEALED (sample TP / n):

| Rule | 1.0.3 | Why it failed |
|---|---|---|
| SECRET | 0 / 98 | test fixtures, locale strings ("Password": "Contraseña"), placeholders, PEM headers in parsing code |
| CONTRACT-MISSING-ROUTE | 0 / 21 | route prefixes and frameworks it couldn't resolve |
| GO-IGNORED-ERR | 0 / 15 | functions that return a bool, or can't fail |
| PY-SQLI | 0 / 13 | constant identifiers, migrations, admin DDL |
| API-NO-AUTH | 0 / 8 | auth applied at router or class level |
| JS-BLANK-REL / PY-SWALLOWED | 0 / 6 each | rel on the next line; narrow excepts with a comment |
| JS-UNHANDLED-PROMISE | 16 / 54 | chains that were returned, awaited or caught later |

## 1.0.4: fixing what SEALED exposed (post-hoc, not blind)

1.0.4 fixes those rules and adds new ones: Go route groups, beego and NestJS routes, dependency-CVE line locations, an offline OSV cache, and several new rules. Because the fixes came from the SEALED labels, everything in this section is post-hoc.

| On SEALED | 1.0.3 | 1.0.4 |
|---|---|---|
| Precision (estimate) | 64.8% (57.2–72.4) | 97.1% (88.1–100), an upper bound |
| Mutation recall | 51 / 178 | 98 / 178 (96 / 176 valid) |
| Historical, strict / lenient | 3 / 51, 7 / 51 | 3 / 51, 8 / 51 |
| Acme Shop | 97 / 97 | 97 / 97 |

- **Why 97.1% is an upper bound:** the fixes target false positives that were already labelled, so the labels 1.0.4 keeps are skewed toward TPs.
- **The new rules needed three rounds of fixes of their own.** Their first sample was 6/51 real, the second 15/30, the last 15/16; the fix in each round is in PROTOCOL.md.
- **Two labelled 1.0.3 TPs were lost** (both in homepage):
  - DOCKER-NO-HEALTHCHECK is now skipped in `.devcontainer/`, on purpose.
  - DOCKER-ROOT is skipped when the entrypoint drops privileges with su-exec, but homepage's PUID defaults to 0, so the container still runs as root. That one is a genuine miss.
- **Historical recall didn't improve.** The fixes cut noise; they didn't teach the scanner new vulnerability classes.

Files: [posthoc_precision.json](posthoc_precision.json), [posthoc_diff.json](posthoc_diff.json), [labels_posthoc.csv](labels_posthoc.csv), [sealed_mutation_results.v104.json](sealed_mutation_results.v104.json), [historical_results.v104.json](historical_results.v104.json).

## The holdout: did the fixes generalize?

The 4 DEV repos were held out:
- **Before any 1.0.4 change:** the 139 holdout mutations were drawn and committed, and none of these repos had been scanned.
- **After the freeze:** 1.0.4 was tagged `holdout-freeze` and pushed before any holdout scan.
- **Sampling:** both versions were scanned once and sampled 25 findings per repo, pooled, shuffled and labelled with the version hidden.

| Severity | 1.0.3 | 1.0.4 |
|---|---|---|
| All | 48.5% (34.5–62.4) | **72.7% (60.6–84.7)** |
| CRITICAL | 33.3% (14.6–52.1), N=27 | 54.5%, N=11, every one labelled |
| HIGH | 1.6% (0–20.8), N=292 | 7.4% (0–29.1), N=207 |
| MEDIUM | 41.4% (16.9–65.9), N=375 | 74.6% (52.2–97.0), N=336 |
| LOW | 67.4% (45.7–89.0), N=885 | 90.3% (72.8–100), N=739 |

| Mutator (holdout) | 1.0.3 | 1.0.4 |
|---|---|---|
| param-to-fstring (SQL concatenation, Go ORM) | 0 / 20 | 20 / 20 |
| unpin-dependency | 0 / 20 | 20 / 20 |
| frontend-method | 14 / 20 | 14 / 20 |
| rename-route | 15 / 20 | 15 / 20 |
| remove-await | 0 / 20 | 1 / 20 |
| drop-timeout | 0 / 20 | 0 / 20 |
| delete-auth | 0 / 10 | 0 / 10 |
| others (bare-except, cors, debug, db port, delete-user) | 5 / 9 | 5 / 9 |

- **Not all of the 41-mutation gain is new detection.** 1.0.3 already flagged `"*"` versions, but at line 1 of package.json, outside the location window. 1.0.4 reports the real line.
- **The SQL gain is real.** 1.0.4 inspects `.Where()`, `.Order()` and `.Joins()`, not only `Query` and `Exec`.

## What breakpoint 1.0.4 still misses or gets wrong

These come from the holdout labels:
- **HIGH findings are mostly wrong (7.4%).** CONTRACT-MISSING-ROUTE was 0/11:
  - apache/answer mounts its Go routes under a group prefix (`/answer/api/v1`) that breakpoint doesn't resolve.
  - uptime-kuma's server-side calls to Telegram, Matrix and other external APIs are treated as frontend calls to its own backend.
- **Rules that were 0 for n on the holdout:**
  - PY-ASSERT, 0/4: asserts that only narrow a type.
  - SECRET, 0/3: locale strings and test keys still get through.
  - DEP-WILDCARD, 0/3: `"*"` on internal workspace packages.
  - DEP-NO-LOCKFILE, 0/3: misses a lockfile at the workspace root.
  - Also COMPOSE-NO-HEALTHCHECK, DOCKER-NO-HEALTHCHECK, JS-KEY-INDEX and JS-LOCALHOST, each 0/2.
- **Regression found after the freeze:** 1.0.4 treats `*-test.ts` as a test file. casdoor's `web/src/lib/provider-test.ts` is app code, and it is now skipped entirely. That cost one SEALED mutation (frontend-method 12 → 11).
- **Recall on real vulnerabilities is low and stays low** (3/51 strict). Auth logic, IDOR, sandboxing and business rules are out of reach for a scanner like this, with or without AI.
- **Mutators that are still 0 on the holdout:** dropped timeouts (Node/Python clients), deleted auth middleware and removed `await`.

## Competitors (SEALED, same labelling rules)

| Tool | Findings on the 8 repos | Precision, random 30 (95% CI) | Mutation recall (176 valid) | Time on the 8 repos |
|---|---|---|---|---|
| breakpoint 1.0.3 (static) | 8,960 | 64.8% (57.2–72.4)¹ | 51 | 17 s |
| Semgrep `p/default` | 943 | 10 / 30 = 33% (19–51) | 2 | 482 s |
| Bandit (default config) | 5,384 (mealie only) | 0 / 30 (0–11) | 3 | 7 s |
| eslint-plugin-security (recommended) | 10,042 | 0 / 30 (0–11) | 0 | 60 s |

¹ Stratified estimate from 400 labels. The competitor figures are simple random samples of 30. Both use the same TP rule.

This comparison is not fair to the other tools, and here is how:
- **The tools target different things.** The mutators plant the bug classes breakpoint was built for: contract drift, missing timeouts, unpinned dependencies. Semgrep's `p/default` and Bandit target other classes, so a low mutation score here isn't a verdict on those tools.
- **Bandit and ESLint ran with default configs and no project ignores.**
  - The whole Bandit sample was `assert` statements in pytest tests.
  - More than half the ESLint sample came from casdoor's vendored, minified swagger-ui bundles.
  - A team adopting either tool would configure those away.
- **Semgrep's TPs were all CI and container hygiene:** mutable action tags, no `USER` in Dockerfiles, a secret in a workflow-level `env`. Its audit rules that suggest an injection path, such as path traversal, format strings and RegExp, were labelled FP when no attacker-controlled input reached them. breakpoint's rules were held to the same standard.

Files: [competitor_precision.json](competitor_precision.json), [labels_competitors.csv](labels_competitors.csv), [competitor_mutations.json](competitor_mutations.json), [competitor_results.json](competitor_results.json).

## Performance

The machine was an Apple M5 (10 cores, 16 GB) with Python 3.15.2. Each timing is the median of 5 runs of the frozen 1.0.3 static scan unless noted, with p95 and peak memory alongside. Files: [perf.json](perf.json), [perf.csv](perf.csv).

| Repo | Files | Median | p95 | Peak memory |
|---|---|---|---|---|
| Acme Shop | 19 | 0.13 s | 0.13 s | 37 MiB |
| full-stack-fastapi-template | 254 | 0.29 s | 0.37 s | 348 MiB |
| NextChat | 423 | 0.48 s | 0.50 s | 392 MiB |
| umami | 2,204 | 0.88 s | 0.93 s | 461 MiB |
| hoppscotch | 2,525 | 1.13 s | 1.27 s | 495 MiB |
| langflow | 11,952 | 4.46 s | 5.57 s | 1,799 MiB |
| langflow, one process (`-j 1`) | 11,952 | 14.5 s | | 1,097 MiB |

- **On the 8 SEALED repos (12,117 files):** the static scan took 17 s in total, and `--deps` took 164 s. Semgrep took 482 s on the same repos.
- **Where the static time goes:** profiled serially on hoppscotch, regex search is 36% of self time. There is no network in static mode.
- **`--deps` is network-bound:** 99% of its time is waiting on api.osv.dev. On Acme Shop it takes 8.5 s; `--url` against a local stub takes 0.13 s.
- **The OSV disk cache (new in 1.0.4)** takes a repeat `--deps` scan of Acme Shop from 8.8 s (cold) to 0.14 s (warm).
  - The cold and warm runs give identical findings.
  - They report the same advisories as 1.0.3, now at the corrected lines.
- **Memory grows with the parallel workers:** about 1.8 GiB on langflow by default, 1.1 GiB with `-j 1`.

## Limitations

- **AI labels with no human check yet.** See the top. The labeller also wrote the 1.0.4 fixes, so the holdout's version hiding is partial: some findings give their version away, such as 1.0.3's dependency CVEs pointing at the wrong line.
- **Small samples.** 100 labels per version on the holdout and 30 per competitor. The CIs are wide, especially per severity and per repo.
- **The CRITICAL figure for 1.0.4 on the holdout has no interval.** All 11 CRITICAL findings were labelled, so it's a census.
- **TP means the condition is present.** "TP" means the defect or condition the finding describes exists at that location. It doesn't mean the issue is exploitable or important; LOW rules such as TS-ANY are TP whenever `any` is there.
- **Mutations are synthetic.** They test whether a rule fires on its own bug class in real code, not whether the scanner finds the bugs that matter most.
- **Twelve repos and four stacks** (Python, Go, Node/TS, Next.js) are a small slice of real code.
- **Disclosure.** Security TPs on SEALED were handled under the disclosure rules in PROTOCOL.md. No holdout or competitor TP was a code-level weakness that needed withholding.
