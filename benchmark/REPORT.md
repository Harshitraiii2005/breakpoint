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

Three sets of popular open-source repos were held out:
- **Never scanned:** no breakpoint version had scanned them before its measurement.
- **Labelled blind:** findings were labelled without showing which version produced each one.

| | Holdout 1: 1.0.3 → 1.0.4 | Holdout 2: 1.0.4 → 1.0.5 | Holdout 3: 1.0.6 → 1.0.7 |
|---|---|---|---|
| Precision, population-weighted (95% CI) | 48.5% (34.5–62.4) → **72.7% (60.6–84.7)** | **68.6% (57.6–79.6)** → 69.2% (58.3–80.1) | 51.8% (41.0–62.6) → **48.4% (37.0–59.8)** |
| Planted bugs caught | 5 → **46** of 139 | **58** → 58 of 140 | 88 → **88** of 157 |
| Labelled findings per version | 100 | 100 | 100 |

How often a finding is real depends a lot on the repos:
- **Holdouts 1 and 2:** 1.0.4 held at about 7 in 10.
- **Holdout 3:** 1.0.6 and 1.0.7 were right about half the time, with no measurable difference between them.
- **By severity:** LOW findings were right about 9 times in 10 on all three sets. On the first two, HIGH findings were mostly wrong (7–13%), nearly all of them API-contract checks on frameworks breakpoint can't fully read. 1.0.7 reports those checks at MEDIUM. On holdout 3 its HIGH findings were right 40% of the time (1.0.6: 11%) and its MEDIUM findings 16%.
- **Why holdout 3 is lower:** four patterns cause most of its false positives (see [1.0.7 and holdout 3](#107-and-holdout-3)): an auth decorator breakpoint doesn't know, a custom Go router, a synchronous hook named like an async one, and seed-data passwords.
- **Releases:** 1.0.5 made no measurable difference on new repos and had one regression, so it was never released. 1.0.6 is 1.0.5 with that regression fixed. 1.0.7 is the current release.

The repos:
- **Holdout 1:** fastapi/full-stack-fastapi-template, apache/answer, louislam/uptime-kuma and linkwarden/linkwarden.
- **Holdout 2:** CTFd/CTFd, getfider/fider, Lissy93/dashy and ItzCrazyKns/Perplexica.
- **Holdout 3:** dgtlmoon/changedetection.io, pocket-id/pocket-id, OpenSignLabs/OpenSign and karakeep-app/karakeep. Four infra repos were measured for 1.0.7's new rules only: mlfoundations/open_clip, aws-ia/terraform-aws-eks-blueprints, open-telemetry/opentelemetry-helm-charts and f-droid/fdroidserver.

Files: [holdout_precision.json](holdout_precision.json), [holdout2_precision.json](holdout2_precision.json), [holdout3_precision.json](holdout3_precision.json), [holdout3_newrules_precision.json](holdout3_newrules_precision.json), [holdout_labels.csv](holdout_labels.csv), [holdout2_labels.csv](holdout2_labels.csv), [holdout3_labels.csv](holdout3_labels.csv), and the `holdout*_mutation_results.*.json` files.

## What was measured

| Test | What it answers | Set |
|---|---|---|
| Precision | When it flags something, is it real? | 8 SEALED repos (1.0.3); holdout 1 (1.0.3 vs 1.0.4); holdout 2 (1.0.4 vs 1.0.5); holdout 3 (1.0.6 vs 1.0.7, plus 1.0.7's new rules on 8 repos) |
| Mutation recall | Does it catch a bug planted in real code? | 178 SEALED, 139 holdout-1, 140 holdout-2 and 157 holdout-3 mutations, 12 mutators |
| Historical recall | Would it have caught real, published vulnerabilities? | 51 advisories with fix commits (census) |
| Competitors | Same repos, same labelling rules | Semgrep 1.188.0 (`p/default`), Bandit 1.9.4, eslint-plugin-security 4.2.1 |
| Acme Shop | Does it still catch the 97 bugs planted in the demo? | Regression only: tuned on, never in the headline |
| Performance | Speed, scaling, cache | See below |

How the repos were chosen:
- **The first 12:** a fixed rule picked them from 30 well-known candidates, and a seeded random draw split them into DEV and SEALED.
- **Holdout 2:** the same rule, applied to a new candidate list committed before any candidate was checked (PROTOCOL.md).
- **Holdout 3:** the web repos came from holdout 2's unused candidates, by the same rule. The infra repos came from new ML, Terraform, Kubernetes and CI/CD candidate lists, committed before any was checked.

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

When 1.0.6 shipped it had no blind measurement. It differs from 1.0.5 only in this skip, so its precision on new repos was expected to be close to the 69–73% measured for 1.0.4 and 1.0.5. Holdout 3 then measured it at 51.8% (41.0–62.6). On those repos the expectation was wrong; see the next section.

## 1.0.7 and holdout 3

1.0.7 has two parts. The full list is in PROTOCOL.md and CHANGELOG.md, and every new rule is MEDIUM or LOW.
- **19 QA fixes:**
  - Skipped files are reported, not skipped silently.
  - Config typos are errors.
  - `CONTRACT-*` and `API-NO-AUTH` move to MEDIUM.
  - SQL built in variables is followed.
  - More secret formats.
- **A coverage round:**
  - Jenkins and GitLab CI, and `curl | sh` in any CI file.
  - Checks that a Python or JS test can actually fail.
  - An LLM's reply reaching `eval`, a shell or SQL, LangChain's dangerous flags, and inference left in train mode.
  - More Terraform: IAM wildcards, public buckets and IMDSv1.

**Holdout 3, blind:**
- **Before the coverage round:** 4 new web repos and 157 mutations were drawn and committed (tag `holdout3-select`), and 4 infra repos were drawn the same way.
- **Before any scan:** 1.0.7 was frozen as `holdout3-freeze`.
- **Pushed late:** both tags were created locally and pushed only with these results, because the work brief forbade pushing at the time. So the order can't be checked from GitHub.
- **What can be checked:** the frozen file's sha256 is in `env.json`, and the raw outputs still match `raw/SHA256SUMS`.

| Severity | 1.0.6 | 1.0.7 |
|---|---|---|
| All | 51.8% (41.0–62.6), N=1,217 | 48.4% (37.0–59.8), N=1,228 |
| CRITICAL | 33.3%, N=9, every one labelled | 33.3%, N=9, every one labelled |
| HIGH | 11.3% (0–24.8), N=140 | 40.4% (25.7–55.2), N=55 |
| MEDIUM | 28.8% (11.0–46.6), N=590 | 16.5% (0–34.0), N=676 |
| LOW | 92.3% (76.2–100), N=478 | 93.9% (78.7–100), N=488 |

1.0.7's HIGH and MEDIUM figures moved because of the re-tier. Contract and auth findings that were HIGH in 1.0.6 are MEDIUM now, and on these repos nearly all of them were wrong.

| Repo (1.0.7) | Precision |
|---|---|
| changedetection.io | 65% |
| pocket-id | 33% |
| OpenSign | 83% |
| karakeep | 36% |

**Where the false positives came from** (both versions, 69 FPs among the 158 labelled rows):
- **API-NO-AUTH, 0 of 15:** changedetection puts `@login_optionally_required` on the line below the route. breakpoint doesn't know that decorator.
- **CONTRACT-MISSING-ROUTE, 0 of 13:** pocket-id registers routes through its own router (`r.With(...).POST`, `r.Group(...)`), which the parser doesn't follow. OpenSign's calls go to Parse Cloud functions and Parse's `/classes/` REST API, which parse-server serves without a route in the repo.
- **SECRET, 0 of 8:** seed-data passwords in karakeep's snapshot JSON, and fake keys in changedetection's tests.
- **JS-UNAWAITED, 0 of 6:** karakeep's components call `useTranslation()` from react-i18next, which is synchronous. The rule takes it for an async function of the same name.
- **GO-IGNORED-ERR, 4 of 10:** the discarded value is often a bool or a string, not an error (`strings.Cut`, `SplitFileName`).

**New rules in 1.0.7, all 8 repos:**
- **18 of 20 sampled findings were right** (90%, 95% CI 70–97%): GHA-UNPINNED-ACTION 10/10, ML-UNSAFE-LOAD 5/7, TEST-DEAD-ASSERT 2/2, GITLAB-UNPINNED-IMAGE 1/1.
- **The 2 FPs** pass `weights_only` through a parameter that defaults to True.
- **The rest haven't fired:** the Jenkins rules, the LLM rules, most test-code rules and the new Terraform rules found nothing on these 8 repos, so they have no real-code measurement yet.
- **Not version-blind:** this sample is 1.0.7-only by construction.

**Mutation recall:** 88/157 strict for both versions, the same 88 mutations:
- **Caught:** param-to-fstring 20/20, bare-except 20/20, unpin-dependency 17/20, rename-route 9/20, drop-timeout 7/20, frontend-method 6/20, debug-true 4/8, cors-wildcard 4/4, delete-user 1/4.
- **Missed:** remove-await 0/20, delete-auth 0/1.
- **Why no change:** the coverage round targets CI, ML, Terraform and test code, and the 12 mutators plant none of those.

**Verdict on 1.0.7:**
- **Precision and recall on new web repos:** no measurable change from 1.0.6.
- **The re-tier does what it was for.** HIGH findings fell from 140 to 55 and were right 40% of the time instead of 11%, so fewer wrong findings block a release by default.
- **The coverage rules** were right 18 of 20 times where they fired, but most of them haven't met held-out code yet.
- **1.0.6's expectation was wrong.** On these repos it scored about 50%, not the 69–73% of the earlier holdouts.
- **Released** as 1.0.7, with the owner's approval.

## 1.1.0 and historical set 2

**1.1.0 did not improve recall on new advisories.** Its rules were written to catch more real, published vulnerabilities. On 50 advisories nobody had looked at, 1.1.0 and 1.0.8 caught the same single one, and the new rules added nothing.

| Historical recall | 1.0.8 | 1.1.0 |
|---|---|---|
| **Set 2, blind: strict, in scope** | 1 of 13 (7.7%, 1.4–33.3) | **1 of 13 (7.7%, 1.4–33.3)** |
| Set 2, blind: lenient, in scope | 3 of 13 | 3 of 13 |
| Set 2, blind: strict, all advisories | 1 of 50 (2.0%, 0.4–10.5) | 1 of 50 (2.0%, 0.4–10.5) |
| Set 2, blind: lenient, all advisories | 3 of 50 | 3 of 50 |
| Original 51, **post-hoc**: strict | 4 of 51 (7.8%) | 11 of 51 (21.6%) |
| Original 51, **post-hoc**: lenient | 9 of 51 | 16 of 51 |

Ranges are 95% Wilson intervals. Strict and lenient mean the same as in every earlier section.

**The 11 of 51 is not a recall figure.** Those 51 advisories are the training set: the new rules were written while reading them. The published result for 1.0.3 was 3 of 51. The gap between 22% there and 8% on set 2 is what writing rules against known answers looks like. Set 2 is the number to quote.

**How set 2 was run:**
- **Sealed first:** 50 advisories from 20 repos, drawn with seed 42 from a pool of 533, at most 4 per repo. The list was committed before any 1.1.0 rule was written. It holds only advisory IDs, repos and fix commits.
- **Not read:** no advisory text, diff or code from set 2 was opened until both versions had run. The scripts printed only counts.
- **Frozen:** 1.1.0 was committed as `5ab30e8`, and its sha256 is in `env.json`. Each version then ran once. No rule has changed since.
- **What can't be checked from outside:** nothing was pushed during this work, because the brief forbade it. The order rests on local commits.

**What set 2 contains.** After the runs, each advisory was read once, only to sort it by type. An AI model (Claude) chose the types and no person has checked them. Scope comes from the same CWE table as the first 51.

| Type | Advisories | In scope | 1.0.8 strict / lenient | 1.1.0 strict / lenient |
|---|---|---|---|---|
| Authorization, including login and sessions | 23 | 5 | 0 / 0 | 0 / 0 |
| XSS | 4 | 4 | 0 / 0 | 0 / 0 |
| Code execution | 2 | 2 | 0 / 1 | 0 / 1 |
| Injection | 0 | 0 | – | – |
| Other (SSRF, path traversal, denial of service, TLS, CORS) | 21 | 2 | 1 / 2 | 1 / 2 |

- **The one catch** is AlistGo/alist GHSA-8jmm-3xwx-w974, TLS verification turned off. `GO-TLS-OFF` found it, a rule older than 1.1.0.
- **The new rules:** in all 13 in-scope advisories, 1.0.8 and 1.1.0 gave the same mapped findings in the files the fix changed.
- **What this says about the aim:** 1.1.0 targeted command wrappers, framework XSS sinks, AI code execution and missing guards. Set 2 has no injection advisory and only 2 about code execution, so it barely tests those rules. It does have 4 XSS and 5 in-scope authorization advisories, and 1.1.0 caught none of them.
- **13 is a small number.** The interval is wide enough to hide a modest gain. It doesn't show one.

**Precision of the new rules.** Candidates came from the 12 main benchmark repos and the 8 holdout-3 repos, up to 30 per rule. An AI made the labels, and no person has checked them.

| Rule | First version, 20 repos | Final version, 20 repos | Final version, training repos |
|---|---|---|---|
| `GO-CMD-WRAPPER` | no findings | no findings | 1 of 2 |
| `PY-CMD-WRAPPER` | no findings | no findings | no findings |
| `JS-CMD-WRAPPER` (LOW) | 0 of 6 | no findings | no findings |
| `JS-IFRAME-SANDBOX` | 0 of 2 | no findings | 3 of 4 |
| `JS-EMBED-URL` | 0 of 1 | no findings | 1 of 1 |
| `JS-MARKDOWN-RAW` | no findings | no findings | 1 of 1 |
| `GO-SQL-DYNAMIC` | 0 of 1 | no findings | 1 of 1 |
| `JS-REMOTE-EXEC` | no findings | no findings | 1 of 1 |
| `API-AUTH-INCONSISTENT` (LOW) | 0 of 1 | no findings | 3 of 6 |
| `WS-NO-AUTH` | no findings | no findings | 1 of 1 |
| `JS-XSS-TEMPLATE`, widened (LOW in files that sanitize) | 0 of 4 | no findings | 0 of 3 |
| `ML-LLM-OUTPUT-EXEC`, widened | no findings | no findings | no findings |
| `ML-LLM-DANGEROUS-FLAG`, widened | no findings | no findings | 3 of 3 |

- **The first version was wrong every time it fired:** 0 right out of 15. The causes were fixed, and `JS-CMD-WRAPPER`, `API-AUTH-INCONSISTENT` and the widened part of `JS-XSS-TEMPLATE` were lowered to LOW.
- **The final version reports nothing on the 20 repos.** Its precision on new code is therefore unknown. The fixes were made after seeing those 15 findings, so the silence is post-hoc too.
- **The last column doesn't count as evidence.** The rules were written from those repos.

**What went wrong:**
- **The historical harness had a bug in every earlier version of this report.** For large commits, GitHub's API leaves out the diff of most files (118 of 157 in one langflow commit). The harness treated those files as unchanged.
  - A finding on the exact fixed line could be scored as a miss. That happened with langflow GHSA-9fpm-3445-2vx4, which 1.0.8 flags.
  - Diffs now come from `git diff`. The scoring definitions and the 5-line window are the same.
  - On the old harness the post-hoc result is 3 → 10 of 51 strict. On the new one it is 4 → 11. The bug made no difference on set 2.
  - Earlier sections keep their published numbers. 1.0.3, 1.0.4 and 1.0.5 were not re-run.
- **Mapping:** the two `ML-LLM-*` rules from 1.0.7 had never been mapped to a CWE row. They are now, for both versions. The new rules were added to existing rows, so no advisory changed scope.
- **Two training advisories are flagged but still count as misses.** `GO-SQL-DYNAMIC` reports the code behind 1Panel GHSA-5grx-v727-qmq6, and `JS-REMOTE-EXEC` the code behind open-webui GHSA-cm35-v4vp-5xvx. Neither finding is in a file the fix commit changed. The scoring was not loosened for them.
- **Two near misses were left alone.** For 1Panel GHSA-p9xf-74xh-mhw5 and open-webui GHSA-8wvc-869r-xfqf, breakpoint flags the right sink, but the fix is more than 5 lines away. Moving the finding to the fix would be tuning to the score.
- **Slow files:** route extraction took 27 s on a hostile 120 KB file. 1.0.8 does the same. It is not fixed in 1.1.0.

**Verdict on 1.1.0:** the rules catch patterns seen in the training advisories, and there is no evidence yet that they catch more anywhere else. Any change made after reading set 2 belongs to a later version, and needs a third set to be measured.

Files: [historical2.json](historical2.json), [historical2_results.v108.json](historical2_results.v108.json), [historical2_results.v110.json](historical2_results.v110.json), [historical2_types.csv](historical2_types.csv), [historical_results.v108.json](historical_results.v108.json), [historical_results.v110.json](historical_results.v110.json), [newrules110_precision.json](newrules110_precision.json), [newrules110_labels.csv](newrules110_labels.csv).

## 1.1.1 and holdout 4

**1.1.1's fixes were right every time they fired, but on new repos they rarely fire.** 1.1.1 adds no rules. It removes false positives whose causes were known from the earlier labels. On 8 repos no version had scanned, it removed 13 of 1.1.0's 2,472 findings. All 13 were false positives, and it added none.

| Holdout 4, blind | 1.1.0 | 1.1.1 |
|---|---|---|
| **Findings removed (primary measure)** | | **13, all 13 false positives** (95% CI 77–100%) |
| Findings added | | 0 |
| Precision, population-weighted | 86.8% (62.7–100) | 85.9% (61.7–100) |
| Planted bugs caught, strict | 72 of 159 | 72 of 159, the same 72 |
| Labelled findings | 120 | 120 |

- **Overall precision did not change.** 13 findings are 0.5% of the total. The small drop is sampling noise: nothing real was removed.
- **Don't read 86% as better than holdout 3's 48%.** These are different repos, and two things inflate it. 361 of 1.1.1's findings are dependency CVEs, all right in the sample. Another 499 are loose `==` in one vendored copy of CodeMirror in statping-ng, which count as true because the condition is there.

**High-severity code findings are still mostly wrong.** Dependency CVEs hide this, so here they are apart (1.1.1's sample, unweighted):

| Sampled findings | Right |
|---|---|
| HIGH and CRITICAL, dependency CVEs | 42 of 42 |
| HIGH and CRITICAL, everything else | **3 of 19** |
| MEDIUM, without dependency CVEs | 14 of 25 |
| LOW | 22 of 28 |

This split was made after seeing the labels. It was not in the protocol. The 16 wrong ones:
- **`JS-XSS-SINK`, 8 of 8 wrong:** fixed icon markup, literal messages, generated SVG, and HTML from the app's own server. One is a comparison, `innerHTML ===`, which the rule reads as an assignment.
- **SQL rules, 4 of 4 wrong:** values escaped with `sequelize.escape`, and a variable that only ever holds one of two literals.
- **The rest:** throwaway databases in a devcontainer and an e2e file (2), a development config class (1), and an `exec` of a constant in a test (1).

`API-NO-AUTH` (MEDIUM) was wrong 9 times out of 9: auth applied to the whole app or a whole mounted router from another file, middleware listed on a later line, and routes that are public on purpose.

**On the 20 earlier repos (post-hoc, where the causes came from):**

| | 1.1.0 | 1.1.1 |
|---|---|---|
| Labelled false positives still reported | 111 | 56 |
| Labelled true positives still reported | 302 | 302 |
| Planted bugs, SEALED / holdout 2 / holdout 3 | 81 / 58 / 84 | 81 / 58 / 86 |

That halving did not carry over. The causes were real, but many belonged to a single repo: one translation hook in karakeep made 345 of the findings 1.1.1 removes, and CTFd and changedetection.io made most of the `API-NO-AUTH` ones. Holdout 4 has its own causes. Fixing the false positives of the last repos does not predict much about the next ones.

**What went wrong:**
- **A first version of one fix hid a real bug.** It skipped every `panic` in `main.go`. The demo caught it (96 of 97), and it was reverted before the freeze.
- **Some planted bugs that 1.0.7 caught are no longer caught.** On holdout 3, 1.0.7 caught 88, 1.1.0 caught 84 and 1.1.1 catches 86. The 4 lost are SQL built only from constants, which 1.0.8 stopped flagging. Holdout 3 was not re-run for 1.0.8 or 1.1.0 at the time, so this went unnoticed.
- **Labelling was only partly blind.** The sample didn't show the version, but the labeller, an AI model, also wrote the fixes and could recognise what they target. No person has checked the labels.
- **The order can't be checked from outside.** The repos, the planted bugs, the measurement and the freeze (`fd50abc`, sha256 in `env.json`) were committed in that order, but nothing was pushed.
- **Slow files:** a file with thousands of `func f(` still takes about 40 s, the same as 1.1.0. Thousands of route decorators now take 2 s instead of over 30 s.

**Verdict on 1.1.1:** safe, and better on the repos it was built from, with no measurable change on new ones. The next gain is in high-severity code findings: `JS-XSS-SINK`, the SQL rules and `API-NO-AUTH`. Holdout 4 is now used up, so that work needs a new holdout.

Files: [holdout4_repos.json](holdout4_repos.json), [holdout4_precision.json](holdout4_precision.json), [holdout4_labels.csv](holdout4_labels.csv), [holdout4_mutations.json](holdout4_mutations.json), and the `*_mutation_results.v110.json` and `.v111.json` files. `labelled.py` makes the post-hoc comparison.

## 1.1.2 and holdout 5

### Recorded before the freeze

Written on 2026-12-20, before any holdout-5 code was read or scanned. Everything here is post-hoc, on repos already used.

- **The gate as first written:** all tests pass on Python 3.11, 3.12 and 3.13; results on the original 51 advisories unchanged; no planted-bug loss beyond six known `rename-route` hits on holdout 4. Those six sites were never real catches: `API-NO-AUTH` happened to fire next to them.
- **1.1.2 failed it.** On the old repos, the new `text-to-html` mutator is caught 34 times out of 40, against 36 for 1.1.1. The two lost sites:
  - changedetection.io, `browser-steps.js:52`: a countdown. The file only sets it to 0 or 500 and subtracts 1.
  - rybbit, `SpinningGlobe.tsx:561`: `tooltipStyles`, a block of CSS written as a constant in the same file.
- **Neither value can be controlled by an attacker,** so putting it into `innerHTML` opens no hole. Not flagging values fixed in the file is what 1.1.2 set out to do.
- **The gate was then amended** to allow these two sites by name. The maintainer decided this before the unseen repos were read. Recall on this mutator stays recorded as 34 of 40.
- **The rest of the gate passed:** 56 of 56 tests on each Python; 0 of 51 advisory verdicts changed; `delete-guard` caught 21 of 40 by both versions; SEALED 93, holdout 2 76 and holdout 3 93 (near-rule count), the same as 1.1.1.
- **On the labels of the 28 earlier repos:** 1.1.1 still reports 89 labelled false positives and 342 labelled true positives; 1.1.2 reports 74 and 342.

Evidence: `evidence/v112_*.txt`.

### Holdout 5 results (measured once)

**1.1.2 blocks on fewer wrong findings, but the three groups it works on did not become accurate.** At MEDIUM and above, none of 1.1.2's 14 labelled findings in them was right. 8 repos no version had scanned, 1.1.1 against 1.1.2, labelled with the version hidden.

| Holdout 5, blind | 1.1.1 | 1.1.2 |
|---|---|---|
| Blocking findings (HIGH and CRITICAL, no dependency CVEs) | 111 | 93 |
| **Precision of blocking findings (primary), population-weighted** | 21.7% (14.4–28.9) | **27.1% (18.2–36.0)** |
| Blocking findings labelled right | 13 of 60 | 13 of 48 |
| `JS-XSS-SINK`, MEDIUM and above | 0 of 11 | 0 of 9 |
| SQL rules, MEDIUM and above | 0 of 1 | 0 of 1 |
| `API-NO-AUTH`, MEDIUM and above | 6 of 14 | 0 of 4 |
| `API-NO-AUTH`, any severity | 6 of 14 | 6 of 13 |
| Planted bugs caught, strict, original 12 types | 70 of 179 | 70 of 179, the same 70 |
| Planted bugs caught, strict, 2 new types | 16 of 28 | 13 of 28 |
| Planted bugs caught, strict, all | 86 of 207 (41.5%) | 83 of 207 (40.1%) |

- **The gain is not proven.** The two intervals overlap. Both versions found the same 13 right ones; 1.1.2 blocks on 18 fewer findings. The 12 of those that were sampled were all wrong.
- **No real finding was dropped, but six real ones were lowered.** In ChatDev no route checks who calls, so 1.1.2 reports its missing auth at LOW: without any guarded route in a file, it assumes the app is open on purpose. Six of those eight routes really do write or delete stored files. 1.1.1 had them at MEDIUM.
- **What 1.1.2 still reports at MEDIUM under `API-NO-AUTH` was wrong 4 times out of 4:** two routes guarded by a decorator the rule doesn't know, a signed Twilio webhook, and an Apple webhook that checks a shared secret in the body.
- **`JS-XSS-SINK`:** the 11 sampled are vendored Vue and DataTables code (10, one of them a choice between two fixed strings) and fixed markup in an extension (1). 1.1.2 drops the two fixed ones and lowers the rest to MEDIUM.

- **The three planted bugs only 1.1.1 catches** are `text-to-html` sites in ChatDev's `TutorialView.vue` (62, 68, 70). The value is a translated button label, `t('tutorial.copy')`. 1.1.2 skips translations on purpose, and an attacker can't control them.

| Planted bug | Sites | 1.1.1 | 1.1.2 |
|---|---|---|---|
| `param-to-fstring` | 20 | 20 | 20 |
| `bare-except` | 20 | 20 | 20 |
| `unpin-dependency` | 20 | 13 | 13 |
| `delete-guard` (new) | 20 | 8 | 8 |
| `text-to-html` (new) | 8 | 8 | 5 |
| `expose-db-port` | 6 | 6 | 6 |
| `cors-wildcard` | 3 | 3 | 3 |
| `remove-await` | 20 | 3 | 3 |
| `delete-user` | 9 | 2 | 2 |
| `frontend-method` | 20 | 2 | 2 |
| `rename-route` | 20 | 1 | 1 |
| `delete-auth`, `drop-timeout`, `debug-true` | 41 | 0 | 0 |

**`SECRET` is now the biggest source of wrong blocking findings.** It makes 64 of 1.1.2's 93, and 28 of the 31 sampled were wrong. 21 of those 28 come from one repo: semaphore's local QA scripts log in as `admin` / `admin123`. Without those 21, 13 of 27 blocking findings are right. This split was made after seeing the labels.

**Decided in advance, and triggered:** a group right less than half the time at MEDIUM and above, with at least 5 labelled, ships at LOW. `JS-XSS-SINK` is 0 of 9, so it does. The SQL rules (1 labelled) and `API-NO-AUTH` (4 labelled) have too few labels to trigger it.

**Changed after the measurement:** only that. The released 1.1.2 is the frozen build with `JS-XSS-SINK` at LOW (two lines), so it blocks on nothing from that rule. Because the holdout is used up, this build was not measured on new repos. What is blocked elsewhere is identical, so on these 8 repos the blocking numbers above stay the same: 1.1.2 had no `JS-XSS-SINK` finding above MEDIUM.

**What went wrong:**
- **Labelling was only partly blind.** The sheet hides version, pool and severity, but the labeller, an AI model, also wrote the fixes. No person has checked the labels.
- **One repo dominates.** 58 of 1.1.2's 93 blocking findings are in semaphore.
- **The SQL rules were barely tested:** 5 findings, 1 labelled.
- **The order can't be checked from outside** until the branch is pushed. The repos and planted bugs were sealed at `9fd5c34`, 1.1.2 was frozen at `2b7be37` (tag `holdout5-freeze`, sha256 in `env.json`), then scanned.
- **Disclosure:** 9 labelled rows are withheld in `holdout5_labels.csv`. They have not been reported to the maintainers yet.

Holdout 5 is used up. Files: [holdout5_repos.json](holdout5_repos.json), [holdout5_precision.json](holdout5_precision.json), [holdout5_labels.csv](holdout5_labels.csv), [holdout5_mutations.json](holdout5_mutations.json), `holdout5_mutation_results.v111.json` and `.v112.json`, [evidence/v112_holdout5_estimate.txt](evidence/v112_holdout5_estimate.txt).

## 1.1.3: agent-file rules and hardening

**Everything here is post-hoc.** 1.1.3 was built and tested on repos and inputs already used, and no unseen set was scanned. The numbers say what the release does on known material, not how it generalizes.

### The scanner as attack surface

A repo can attack the person who scans it. Before 1.1.3, every one of these worked, including on the published 1.0.8 (`evidence/v113_attacks_after.txt` has the after state):

- A planted `.git/config` (`core.fsmonitor`, a filter or textconv driver) ran a program of the repo's choosing when breakpoint called git.
- A symlink led the scan to read files outside the folder, and a FIFO hung it.
- Escape sequences in file names and findings could rewrite the terminal or forge CI annotations.
- The repo's own `.breakpoint.toml` and ignore comments could hide findings without the summary saying so.
- One crafted file could stall the scan: `use2.js` (`app.use(` repeated 20,000 times) took over 40 s in 1.1.1 (`evidence/v112_hostile.txt`) and a median of 180.31 s in 1.1.2 (`evidence/v113_use2.txt`).
- A wrong type in `package.json` or a lockfile aborted a whole pass of checks.

| Phase C finding | Root cause | Fix |
|---|---|---|
| `use2.js` over 40 s | `app.use\([^)]*...` tried from every `app.use(` to the end of the file | bounded; 0.68 s in 1.1.3 |
| In 1.1.2, 90 of 546 patterns over 100 ms on 100 KB of their own pieces | `(?m)^\s*` crossing blank lines; `[^x]*` from many starts; `\w*X\w*` with no left boundary; adjacent `\s*`; one exponential `(?:\\.\|.)*` | line-local indentation, bounds, left boundaries, possessive whitespace |
| Quadratic helpers (`close_paren`, HCL blocks, config settings, Go SQL pieces, `EXFIL`) | a scan to the end of the file per call | one-pass tables, bounds, prefilters |
| No time limit | — | 10 CPU seconds per file per pass; over it, `BREAKPOINT-TIMEOUT` (MEDIUM) |
| Crashes on wrong types | parsers assumed the types | type guards; a check that still fails is `BREAKPOINT-FILE-ERROR` (MEDIUM); other files are still checked |
| Git ran repo-chosen programs | repo config honoured | git runs with those settings overridden, including filters from included config files |
| Another folder's file names in findings | a `.git` file or `core.worktree` pointed git elsewhere | git's list used only when its work tree holds the scanned folder, and only for files that are here |
| Outside reads, FIFO hang | no file-type checks | only regular files inside the folder |
| Forged output | unescaped text | non-printing characters escaped |
| Silenced findings | repo config trusted | hidden counts in the summary; `--untrusted` |
| 17 of 33 agent-rule evasions | raw text read line by line; only megabyte or obfuscated scripts counted | text read as the agent reads it; small loaders that fetch and evaluate code; npm scripts; extension-less paths; user-level config paths |

### Gates

| Gate | Threshold | Measured | Result | Evidence |
|---|---|---|---|---|
| Tests | 100% on 3.11, 3.12, 3.13 | 82 of 82 on each | pass | `evidence/v113_tests.txt` |
| Self-scan | no CRITICAL or HIGH | CRITICAL 0, HIGH 0, MEDIUM 1 | pass | `evidence/v113_self_scan.txt` |
| AI Hulud repro, 7 MB loader | BLOCK, every trigger file CRITICAL or HIGH | BLOCK; setup.js HIGH, both settings.json, setup.mdc, tasks.json and AGENTS.md CRITICAL | pass | `evidence/v113_hulud.txt` |
| AI Hulud repro, 30-byte loader | still BLOCK | BLOCK (AGENTS.md CRITICAL, setup.mdc HIGH) | pass | same |
| Realistic agent-rule evasions | blocked or documented | 32 of 33 HIGH or CRITICAL; padding over 120 characters documented | pass | `evidence/v113_evasions.txt` |
| Hostile corpus, incl. `use2.js` | every file under 2 s, no hang, no crash | 307 files, slowest 1.75 s, 0 over 2 s, 0 crashes, 3 files reported as not fully checked (Python's own parser gives up on deep nesting); `use2.js` 0.68 s | pass | `hostile_v113.json`, `evidence/v113_hostile.txt` |
| 16 public agent-file repos | 0 false CRITICAL or HIGH | 0 CRITICAL or HIGH; 7 MEDIUM, 2 LOW | pass | `agent_rules_v113.json`, `evidence/v113_agent_rules.txt` |
| Hidden Unicode, full clones of ruff, django, fastapi, express, vscode | 0 false findings | 0 in 38,029 files | pass | `hidden_unicode_v113.json`, `evidence/v113_hidden_unicode.txt` |
| 28 older repos | non-agent findings identical to 1.1.2 | 12,619 identical, 0 removed, 0 added; 1 new agent finding (LOW, a CTFd test file) | pass | `regression_v113.json` |
| 51 advisories | no worse than frozen 1.1.2 | 11 strict, 16 lenient, as 1.1.2; 0 changed | pass | `historical_results.v113.json`, `evidence/v113_historical.txt` |
| Planted bugs, 4 old sets | no worse than frozen 1.1.2 | SEALED 93 of 178, holdout 2 76 of 140, holdout 3 93 of 157, holdout 4 73 of 159: identical to 1.1.2 | pass | `evidence/v113_planted_old_sets.txt` |
| Planted bugs, 2 newer types | no worse than frozen 1.1.2 | `text-to-html` 34 of 40, `delete-guard` 21 of 40, both versions | pass | `evidence/v113_new_mutators.txt` |
| Speed, django | wall and CPU within 10% of 1.1.2 | wall 8.4 to 7.9 s (-6.1%), CPU 40.1 to 38.9 s (-2.9%) | pass | `evidence/v113_speed_cpu_final.txt` |
| Speed, vscode | wall and CPU within 10% of 1.1.2 | wall 166.9 to 135.6 s (-18.7%), CPU 401.5 to 359.6 s (-10.4%) | pass | same |

Builds. The final scanner is commit 060a09b, `breakpoint_scan.py` sha256 `8368a445be64a26ce5c6f98ad5b0fa022a1e79e469d28868fc54b3180fcc72c0`; later commits change only docs and evidence. Tests, self-scan, the AI Hulud repro, evasions, the 16 public repos, hidden Unicode, the hostile corpus, pattern times and speed were measured on that build. Recall, the 28-repo regression and the advisories were measured on 3d80e03. They stand because the full findings (rule, file, line, severity, message, exit code) are identical from 3d80e03 to 00a88fa (4 scans, `evidence/v113_final_commit_diff.txt`) and from 00a88fa to 060a09b (all 28 repos plus the hostile repo with and without `--untrusted`, 30 of 30, `evidence/v113_listing_fix_findings_diff.txt`), and the planted-bug harness only ever edits one line of a tracked file in a git checkout (`mutators/run.py` lines 96-113, `evidence/new_mutators_v113.py` lines 24-33), so the listing change can't reach it.

### Speed: a slowdown found and fixed

The first timing run on 00a88fa put 1.1.3 at +29.5% (django) and +106.8% (vscode) wall time. Re-timed with CPU time, vscode was the machine (CPU +0.7%), but django was real: CPU +9.3%, wall +18.7%, every 1.1.3 run slower (`evidence/v113_speed_cpu.txt`). Phase timing put 1.61 s of a 1.79 s django gap in the new serial agent phase (`evidence/v113_phases_django.txt`): the indicator search (`KNOWN_IOC`) took 1.02 s, because one alternative starts with `\b` and gives the regex no literal to skip to, and computing relative paths took 0.26 s (`evidence/v113_profile_django.txt`). The fix: the regex runs only on text that contains one of its literal hints (a test checks one sample per alternative), and `rel()` cuts the root off the path string when it can. The faster `rel()` also speeds up work 1.1.2 already did, which is why 1.1.3 is now faster than 1.1.2.

**Known overhead: new security work on every file.** On django (00a88fa, `evidence/v113_profile_django.txt`, `evidence/v113_phases_django.txt`), about 0.4 s of wall time:

| Check | What it does | Cost on django |
|---|---|---|
| `check_hidden_unicode` | invisible and bidi characters in every text file | 0.63 s CPU, spread over the worker pool |
| `off_limits` | refuses links out of the folder, FIFOs and devices, before reading | 0.25 s, serial, during indexing (indexing 0.65 to 0.77 s) |
| per-file watchdog | 10 CPU s budget per file per pass | inside the +0.27 s pool difference (5.48 to 5.75 s) |

### Advisory evidence

Every version on PyPI, each in a fresh venv, against a folder whose `.git/config` names a program (`evidence/v113_advisory_repro.txt`, git 2.50.1, macOS): 1.0.0 to 1.0.4 and 1.0.6 to 1.0.8 ran it via `core.fsmonitor` in every scan (`git ls-files`) and via a filter or textconv driver with `--diff` (`git diff`); `diff.external` did not run. The final 1.1.3 ran nothing in any case. 1.0.5, 1.1.0 and 1.1.1 were never published. 1.1.2 was published by mistake on 2026-12-21 and behaves exactly like 1.0.x (`evidence/v113_advisory_repro_112.txt`).

## What breakpoint still misses or gets wrong

These come from the holdout labels:
- **HIGH findings were mostly wrong on holdouts 1 and 2 (7–13%):**
  - Contract checks don't understand Flask-RESTX class routes. CTFd's `@namespace.route("/<id>")` classes with `post()`/`patch()` methods led to "missing route" and "method mismatch" findings for routes that exist. Contract findings were 2 of 10 on holdout 2.
  - API-NO-AUTH misses decorators it doesn't know, such as CTFd's `@admins_only` (0/3).
  - On holdout 1, before 1.0.5: answer's route-group prefixes, and uptime-kuma's server-side calls to external APIs.
- **New on holdout 3:**
  - Auth decorators it doesn't know (`@login_optionally_required`), custom Go routers, and a route read from a docstring.
  - Same-name functions: a synchronous `useTranslation` taken for an async one.
  - Seed-data passwords in JSON snapshots.
  - `GO-PANIC` on startup invariants (0/2) and `GO-IGNORED-ERR` on values that aren't errors.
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

- **AI labels with no human check yet.** See the top. The labeller also wrote the 1.0.4 and 1.0.5 fixes and 1.0.7's rules, so the version hiding is partial: some findings give their version away, such as 1.0.3's dependency CVEs pointing at the wrong line.
- **The labeller was inconsistent once.** Index keys on static skeleton lists (`[...Array(n)].map((_, i) => <X key={i}/>)`) were labelled TP on SEALED and FP on holdout 1. 1.0.5 follows the later, stricter reading, which cost 2 SEALED TPs in its post-hoc check. Holdout 2 followed the stricter reading too.
- **Small samples.** 100 labels per version on each holdout, 20 for 1.0.7's new rules and 30 per competitor. The CIs are wide, especially per severity and per repo.
- **Some figures have no interval.** CRITICAL on every holdout was a census: every finding was labelled.
- **TP means the condition is present.** "TP" means the defect or condition the finding describes exists at that location. It doesn't mean the issue is exploitable or important; LOW rules such as TS-ANY are TP whenever `any` is there.
- **Mutations are synthetic.** They test whether a rule fires on its own bug class in real code, not whether the scanner finds the bugs that matter most. The strict score can't credit a detection that lands in a different file (see the correction).
- **Twenty web repos and four stacks** (Python, Go, Node/TS, Next.js), plus four infra repos measured for new rules only, are a small slice of real code.
- **Disclosure.** Security TPs on SEALED and holdout 3 fall under the disclosure rules in PROTOCOL.md.
  - **Withheld:** `holdout3_labels.csv` withholds 6 locations, with their reasons. 4 are TPs: TLS verification off toward remote servers, and a raw HTML sink fed by a user-supplied URL. The other 2 are FPs in the same file as one of them. The private reports to those maintainers have not been sent yet.
  - **Not withheld:** no holdout-1, holdout-2 or competitor TP needed withholding:
    - The holdout-2 TLS-off findings are local self-checks or a documented opt-in.
    - dashy's raw-HTML embed is its documented embed feature.
