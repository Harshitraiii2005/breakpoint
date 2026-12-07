# breakpoint benchmark report

This report answers three questions about breakpoint:
- How often is a finding real?
- How many bugs does it catch?
- How does it compare with Semgrep, Bandit and eslint-plugin-security?

The method was fixed in [PROTOCOL.md](PROTOCOL.md) before each measurement. Every number below comes from a committed file in this folder, and [reproduce.sh](reproduce.sh) rebuilds them from the pinned commits.

**Read this first:**
- **Who labelled:** every TP/FP label was made by an AI model (Claude) reading the code, not by a person. The protocol flags a random 20% of the labels, plus every UNCLEAR, for a person to check. That check hasn't been done yet, so treat every precision figure here as unverified until it is.
- **The scanner itself uses no AI.** breakpoint's scan is rule-based, and the AI only labelled the results afterwards. The optional `--llm` flag was never used here.
- **A correction:** an earlier version of this report said 1.0.4 caught 75 of 139 planted bugs on the holdout. That over-counted. The right figure is 46. See [the correction](#correction-planted-bug-recall-was-over-counted).

## Headline

Two sets of 4 popular open-source repos were held out:
- **Never scanned:** no breakpoint version had scanned them before its measurement.
- **Labelled blind:** findings were labelled without showing which version produced each one.

| | Holdout 1: 1.0.3 → 1.0.4 | Holdout 2: 1.0.4 → 1.0.5 |
|---|---|---|
| Precision, population-weighted (95% CI) | 48.5% (34.5–62.4) → **72.7% (60.6–84.7)** | **68.6% (57.6–79.6)** → 69.2% (58.3–80.1) |
| Planted bugs caught | 5 → **46** of 139 | **58** → 58 of 140 |
| Labelled findings per version | 100 | 100 |

1.0.4's precision held up on a second set of repos it had never seen: about 7 in 10 findings point at a real defect or condition.
- **By severity:** MEDIUM and LOW findings were right 8 to 9 times in 10. HIGH findings were mostly wrong (7–13%), nearly all of them API-contract checks on frameworks breakpoint can't fully read.
- **1.0.5:** its fixes made no measurable difference on new repos, and it had one regression. It was never released. 1.0.6 is 1.0.5 with that regression fixed, and is what PyPI ships now (post-hoc results only, see [1.0.6](#106)).

The repos:
- **Holdout 1:** fastapi/full-stack-fastapi-template, apache/answer, louislam/uptime-kuma and linkwarden/linkwarden.
- **Holdout 2:** CTFd/CTFd, getfider/fider, Lissy93/dashy and ItzCrazyKns/Perplexica.

Files: [holdout_precision.json](holdout_precision.json), [holdout2_precision.json](holdout2_precision.json), [holdout_labels.csv](holdout_labels.csv), [holdout2_labels.csv](holdout2_labels.csv), and the `holdout*_mutation_results.*.json` files.

## What was measured

| Test | What it answers | Set |
|---|---|---|
| Precision | When it flags something, is it real? | 8 SEALED repos (1.0.3); holdout 1 (1.0.3 vs 1.0.4); holdout 2 (1.0.4 vs 1.0.5) |
| Mutation recall | Does it catch a bug planted in real code? | 178 SEALED, 139 holdout-1 and 140 holdout-2 mutations, 12 mutators |
| Historical recall | Would it have caught real, published vulnerabilities? | 51 advisories with fix commits (census) |
| Competitors | Same repos, same labelling rules | Semgrep 1.188.0 (`p/default`), Bandit 1.9.4, eslint-plugin-security 4.2.1 |
| Acme Shop | Does it still catch the 97 bugs planted in the demo? | Regression only: tuned on, never in the headline |
| Performance | Speed, scaling, cache | See below |

How the repos were chosen:
- **The first 12:** a fixed rule picked them from 30 well-known candidates, and a seeded random draw split them into DEV and SEALED.
- **Holdout 2:** the same rule, applied to a new candidate list committed before any candidate was checked (PROTOCOL.md).

## Correction: planted-bug recall was over-counted

A mutation counts as detected when the mutated repo has a finding the clean repo lacked, in the mutated file, within 3 lines of the change. Findings are compared by fingerprint, and the fingerprint includes the message.

Some messages name what the mutation changed. For example, a CONTRACT-MISSING-ROUTE message names the HTTP method. So when a scanner already wrongly flagged a call as a missing route, flipping that call's method from PUT to POST changed only the message. The old finding counted as a new detection, though the scanner had noticed nothing new.

The strict score keeps a detection only if the clean scan had no finding of the same rule on the same file and line (`mutators/strict.py`). Every recall figure in this report is now strict. The old figures, in brackets, are kept in the result files.

| Set | 1.0.3 | 1.0.4 | 1.0.5 |
|---|---|---|---|
| SEALED (178) | 28 (51) | 86 (98) | 87 (99) |
| Holdout 1 (139) | 5 (34) | 46 (75) | 56 (72) |
| Holdout 2 (140) | | 58 (80) | 58 (80) |

The rename-route mutator is nearly always 0 under the strict score, because its real detection lands in another file. Renaming a backend route makes the frontend call to it a CONTRACT-MISSING-ROUTE in the frontend file, and the detection rule only looks in the mutated file. That limit was pre-registered and is kept.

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

**Mutation recall on SEALED:** 28 / 178, strict. Two Go mutations turned out invalid.
- Caught: bare-except 20/20, cors-wildcard 5/5, expose-db-port 2/2, rename-route 1/20.
- Missed every planted SQL string concatenation (0/20), dropped timeout (0/20), removed await (0/20), unpinned dependency (0/20), frontend method change (0/20) and deleted auth (0/20).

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
| Mutation recall, strict | 28 / 178 | 86 / 178 |
| Historical, strict / lenient | 3 / 51, 7 / 51 | 3 / 51, 8 / 51 |
| Acme Shop | 97 / 97 | 97 / 97 |

- **Why 97.1% is an upper bound:** the fixes target false positives that were already labelled, so the labels 1.0.4 keeps are skewed toward TPs.
- **The new rules needed three rounds of fixes of their own.** Their first sample was 6/51 real, the second 15/30, the last 15/16; the fix in each round is in PROTOCOL.md.
- **Two labelled 1.0.3 TPs were lost** (both in homepage):
  - DOCKER-NO-HEALTHCHECK is now skipped in `.devcontainer/`, on purpose.
  - DOCKER-ROOT is skipped when the entrypoint drops privileges with su-exec, but homepage's PUID defaults to 0, so the container still runs as root. That one is a genuine miss.
- **Historical recall didn't improve.** The fixes cut noise; they didn't teach the scanner new vulnerability classes.

Files: [posthoc_precision.json](posthoc_precision.json), [posthoc_diff.json](posthoc_diff.json), [labels_posthoc.csv](labels_posthoc.csv), [sealed_mutation_results.v104.json](sealed_mutation_results.v104.json), [historical_results.v104.json](historical_results.v104.json).

## Holdout 1: did the 1.0.4 fixes generalize?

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

| Mutator (holdout 1, strict) | 1.0.3 | 1.0.4 |
|---|---|---|
| param-to-fstring (SQL concatenation, Go ORM) | 0 / 20 | 20 / 20 |
| unpin-dependency | 0 / 20 | 20 / 20 |
| remove-await | 0 / 20 | 1 / 20 |
| frontend-method | 0 / 20 | 0 / 20 |
| rename-route | 0 / 20 | 0 / 20 |
| drop-timeout | 0 / 20 | 0 / 20 |
| delete-auth | 0 / 10 | 0 / 10 |
| others (bare-except, cors, debug, db port, delete-user) | 5 / 9 | 5 / 9 |

- **The SQL gain is real.** 1.0.4 inspects `.Where()`, `.Order()` and `.Joins()`, not only `Query` and `Exec`.
- **The dependency gain is partly a location fix.** 1.0.3 already flagged `"*"` versions, but at line 1 of package.json, outside the location window. 1.0.4 reports the real line.
- **frontend-method:** both versions' 14 detections were artifacts. Both already flagged every apache/answer call as a missing route.

## 1.0.5 and holdout 2

1.0.5 fixes what the holdout-1 labels and mutations exposed. The table of changes is in PROTOCOL.md; the main ones:
- **Contract checks:** Go routes mounted under a prefix built in another file now resolve, and calls made from server-side code are no longer treated as frontend calls.
- **New detections:** unawaited `fetch()` / `axios` calls, and `axios.create()` without a timeout.
- **Fewer false positives** on test fixtures, type-narrowing asserts, workspace packages, compose overlays, sanitized HTML and placeholder text.
- **The `provider-test.ts` regression is fixed.**

**Post-hoc check, on the 12 repos it was fixed with:**
- 48 of 64 labelled FPs are gone, and 167 of 169 labelled TPs are kept.
- The 2 lost TPs are a labelling inconsistency (see Limitations).
- Strict mutation recall: 87/178 on SEALED (1.0.4: 86) and 56/139 on holdout 1 (1.0.4: 46).
- Historical: 3/51 strict, 7/51 lenient (1.0.4: 3 and 8). The lost lenient hit is the regression described under 1.0.6.
- Acme Shop: 97/97.

The new rules also found a real bug in uptime-kuma: `server/notification-providers/smsir.js` builds its requests in a `.map()` callback with no `return`. So `Promise.all` receives an array of `undefined`, the provider reports success before any SMS is sent, and send failures go unhandled.

**Holdout 2, blind:** 4 new repos and 140 mutations were drawn and committed before any 1.0.5 change (tag `holdout2-select`). 1.0.5 was frozen and pushed as `holdout2-freeze` before any scan. Both versions were then measured once, exactly as for holdout 1.

| Severity | 1.0.4 | 1.0.5 |
|---|---|---|
| All | **68.6% (57.6–79.6)**, N=1,115 | 69.2% (58.3–80.1), N=1,105 |
| CRITICAL | 54.5%, N=11, every one labelled | 75.0%, N=8, every one labelled |
| HIGH | 13.1% (0–34.2), N=285 | 13.4% (0–34.5), N=284 |
| MEDIUM | 81.2% (62.4–100), N=379 | 82.0% (63.2–100), N=377 |
| LOW | 93.9% (75.8–100), N=440 | 94.4% (76.7–100), N=436 |

By repo (1.0.5), CTFd was the outlier:

| Repo | Precision |
|---|---|
| CTFd | 47% |
| dashy | 80% |
| fider | 81% |
| Perplexica | 97% |

Mutation recall was 58/140 strict for both versions:
- **Caught:** bare-except 20/20, unpin-dependency 15/20, frontend-method 8/20, rename-route 5/20, drop-timeout 4/18, remove-await 2/20, expose-db-port 2/2, cors-wildcard 1/1, delete-user 1/3.
- **Missed:** delete-auth, 0 of 16.

**Verdict on 1.0.5:**
- **Blind result:** no change. The fixes removed false-positive shapes that these 4 repos happen not to contain. The new promise and timeout rules caught no planted bug here that 1.0.4 missed.
- **CRITICAL** went from 6 of 11 to 6 of 8, because test-fixture keys are no longer reported. The sample is too small to count as an improvement.
- **Release:** 1.0.5 was never published. It went out as 1.0.6, with the regression below fixed.

## 1.0.6

The 1.0.5 historical run found a regression. 1.0.5 skipped XSS sinks in any file that used a sanitizer anywhere. In open-webui's `FilePreview.svelte`, that hid an unsanitized `wrapper.innerHTML = svg` a few lines from the fix of a published XSS advisory (GHSA-3xpf-xq7r-v8c5). 1.0.4 had flagged it.

1.0.6 skips a sink only when a sanitizer is on the sink's own lines, or the sink renders a variable assigned from a sanitizer. That is the only change from 1.0.5. Everything here is post-hoc, because both holdouts are used up:
- **open-webui:** the sink is flagged again.
- **Labels on the 12 earlier repos:** 46 of 64 FPs removed (1.0.5: 48) and 167 of 169 TPs kept.
- **Two FPs are back.** Both are in linkwarden, where the sanitized value passes through React state and a helper function before it reaches the sink. Following that would take data-flow tracking. On an XSS sink, a false alarm costs less than a hidden one.
- **Acme Shop:** 97/97.

There is no blind measurement of 1.0.6. It differs from 1.0.5 only in this skip, so its precision on new repos should be close to the 69–73% measured for 1.0.4 and 1.0.5, but that is an expectation, not a result.

## What breakpoint still misses or gets wrong

These come from the holdout labels:
- **HIGH findings are mostly wrong (7–13%):**
  - Contract checks don't understand Flask-RESTX class routes. CTFd's `@namespace.route("/<id>")` classes with `post()`/`patch()` methods led to "missing route" and "method mismatch" findings for routes that exist. Contract findings were 2 of 10 on holdout 2.
  - API-NO-AUTH misses decorators it doesn't know, such as CTFd's `@admins_only` (0/3).
  - On holdout 1, before 1.0.5: answer's route-group prefixes, and uptime-kuma's server-side calls to external APIs.
- **Smaller misses on holdout 2:**
  - SECRET on development keys outside test folders (`etc/dev-*.key`).
  - COMPOSE-LITERAL-PASSWORD in development-only compose files (0/2).
  - GO-IGNORED-ERR on the `ok` value of a type assertion.
  - Findings in minified build output that is committed to the repo (CTFd's `static/assets`).
  - JS-LOCALHOST on a `placeholder:` written on the line above the URL.
- **Recall on real vulnerabilities is low and stays low** (3/51 strict). Auth logic, IDOR, sandboxing and business rules are out of reach for a scanner like this, with or without AI.
- **Mutators that are still near 0:** deleted auth middleware, removed `await` on the project's own async functions, and dropped timeouts on non-HTTP clients.

## Competitors (SEALED, same labelling rules)

| Tool | Findings on the 8 repos | Precision, random 30 (95% CI) | Mutation recall (176 valid) | Time on the 8 repos |
|---|---|---|---|---|
| breakpoint 1.0.3 (static) | 8,960 | 64.8% (57.2–72.4)¹ | 28, strict² | 17 s |
| Semgrep `p/default` | 943 | 10 / 30 = 33% (19–51) | 2 | 482 s |
| Bandit (default config) | 5,384 (mealie only) | 0 / 30 (0–11) | 3 | 7 s |
| eslint-plugin-security (recommended) | 10,042 | 0 / 30 (0–11) | 0 | 60 s |

¹ Stratified estimate from 400 labels. The competitor figures are simple random samples of 30. Both use the same TP rule.
² The competitors' mutation counts were not re-scored. Their few detections come from rules whose messages don't name the mutated code.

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

- **AI labels with no human check yet.** See the top. The labeller also wrote the 1.0.4 and 1.0.5 fixes, so the version hiding is partial: some findings give their version away, such as 1.0.3's dependency CVEs pointing at the wrong line.
- **The labeller was inconsistent once.** Index keys on static skeleton lists (`[...Array(n)].map((_, i) => <X key={i}/>)`) were labelled TP on SEALED and FP on holdout 1. 1.0.5 follows the later, stricter reading, which cost 2 SEALED TPs in its post-hoc check. Holdout 2 followed the stricter reading too.
- **Small samples.** 100 labels per version on each holdout and 30 per competitor. The CIs are wide, especially per severity and per repo.
- **Some figures have no interval.** CRITICAL on both holdouts was a census: every finding was labelled.
- **TP means the condition is present.** "TP" means the defect or condition the finding describes exists at that location. It doesn't mean the issue is exploitable or important; LOW rules such as TS-ANY are TP whenever `any` is there.
- **Mutations are synthetic.** They test whether a rule fires on its own bug class in real code, not whether the scanner finds the bugs that matter most. The strict score can't credit a detection that lands in a different file (see the correction).
- **Sixteen repos and four stacks** (Python, Go, Node/TS, Next.js) are a small slice of real code.
- **Disclosure.** Security TPs on SEALED were handled under the disclosure rules in PROTOCOL.md. No holdout or competitor TP was a code-level weakness that needed withholding:
  - The holdout-2 TLS-off findings are local self-checks or a documented opt-in.
  - dashy's raw-HTML embed is its documented embed feature.
