# Release log: 1.1.2 and 1.1.3

Working memory of this release round, updated after every step. Every number names its evidence file.

**Current phase:** D (gates for 1.1.3); Phase C complete

## Gates, 1.1.2 (before the freeze)

| Gate | Threshold | Measured | Result | Evidence |
|---|---|---|---|---|
| Tests | 100% on 3.11, 3.12, 3.13 | 56 of 56 on each | pass | `benchmark/evidence/v112_tests.txt` |
| Original 51 advisories | same verdicts as 1.1.0 | 0 changed; 11 caught strict, 16 lenient | pass | `benchmark/historical_results.v112.json` |
| Planted bugs, 4 old sets | no loss beyond 6 `rename-route` | 6 lost, all `rename-route` | pass | `benchmark/evidence/v112_planted_old_sets.txt` |
| Planted bugs, 2 new mutators | no loss; **amended**: 2 named `text-to-html` sites | `text-to-html` 36 to 34 of 40, `delete-guard` 21 to 21 of 40 | pass as amended | `benchmark/evidence/v112_new_mutators.txt` |
| Hostile files | no slower than 1.1.1 in kind | 21 of 22 within 1.5 s; `use2.js` over 40 s in both | known issue, C1 | `benchmark/evidence/v112_hostile.txt` |

## Holdout 5 (measured once)

| Measure | 1.1.1 | 1.1.2 | Evidence |
|---|---|---|---|
| Precision of blocking findings | 21.7% (14.4-28.9) | 27.1% (18.2-36.0) | `benchmark/evidence/v112_holdout5_estimate.txt` |
| Planted bugs, strict, original 12 types | 70 of 179 | 70 of 179 | `benchmark/evidence/v112_holdout5_planted.txt` |
| Planted bugs, strict, all 14 types | 86 of 207 | 83 of 207 | same |

## Decisions

- **Gate amended, 2026-12-20, before any holdout-5 code was read or scanned.** The gate allowed no planted-bug loss beyond six `rename-route` hits. 1.1.2 also loses two `text-to-html` sites. Neither value can be controlled by an attacker, so the maintainer accepted both. Details in `benchmark/REPORT.md`, 1.1.2 and holdout 5.
- **`JS-XSS-SINK` is LOW in the released 1.1.2** (maintainer's decision, 2026-12-21). The protocol had fixed this outcome in advance. `holdout5-freeze` stays on the measured build. After the change: 56 of 56 tests on three Pythons (`benchmark/evidence/v112_final_tests.txt`), demo 97 of 97 (`v112_final_demo.txt`).
- Agent-file rules stay out of 1.1.2, because they would add findings to the holdout comparison.
- Nothing is merged or tagged for release before the maintainer replies "SHIP". The holdout freeze tag is local until the branches are pushed.

## Open issues

- `SECRET` is the largest source of wrong blocking findings (28 of 31 sampled). Not to be changed in 1.1.2.
- 9 withheld holdout-5 findings are not reported to their maintainers yet.


## Phase C findings, 1.1.3

| # | Issue | Root cause | Fix | Evidence |
|---|---|---|---|---|
| C1 | `use2.js` (`app.use(` x 20,000) takes over 40 s | `(?:app\|router)\.use\([^)]*(...)` tried from every `app.use(` to the end of the file: quadratic | bounded (`[^)]{0,150}`), same for the 89 other slow patterns | `use2.js` 0.67 s, `$S/h3.json` -> `benchmark/hostile_v113.json` in D |
| C2 | 90 of 546 patterns over 100 ms on 100 KB of their own pieces | four shapes: `(?m)^\s*` crossing blank lines; `[^x]*` from many starts; `\w*X\w*` with no left boundary; adjacent `\s*` that can split the same spaces; plus `(?:\\.\|.)*` (exponential) | `^[ \t]*`, bounds, `(?<![\w$])`, possessive `\s*+` | `benchmark/evidence/pattern_times_v113.py`; final run in D |
| C2 | `close_paren`, `hcl_blocks`, `setting()` and Go `splice_sev` quadratic on hostile files | per-call scans to the end of the file; `text` before each SQL piece grows with every `+` | one-pass parenthesis table; bounded patterns; over 200 pieces counts as unreadable | same |
| C3 | one file could stall a scan forever | no time limit | per-file CPU budget (10 s, SIGVTALRM, re-armed per file in cross-file passes); over budget = `BREAKPOINT-TIMEOUT` MEDIUM, the pass restarts without that file; summary says the result is incomplete | `test_113_one_file_cannot_stall_or_abort_the_scan` |
| C4 | wrong types in package.json / pyproject / lockfiles crashed a whole pass (`AttributeError`, `RecursionError`) | parsers assumed dict/list/str | type guards; any check that still fails = `BREAKPOINT-FILE-ERROR` MEDIUM for that file, others still checked | `test_113_broken_config_files_do_not_abort_the_scan` (400 fuzzed files) |
| C5 | text output could be forged by ANSI/control characters in file names and messages | unescaped output | escape non-printing characters | `test_113_output_cannot_be_forged` |
| C6 | a hostile `.git/config` ran programs; symlinks read outside files; FIFO hung | git ran with repo config; no file-type checks | `git_env`; only regular files inside the folder | `test_113_git_never_runs_the_repos_programs`, `test_113_nothing_outside_the_folder_is_read` |
| C6 | a repo could hide findings with its own `.breakpoint.toml` and ignore comments, unnoticed | trusted config | summary counts what the repo hid; `--untrusted` ignores it | `test_113_a_repo_cannot_silence_the_scan_unnoticed` |

| C7 | 17 of 33 agent-rule evasions got through or stayed at MEDIUM: small first-stage loaders, `node` without extension, `npm run`/`npm install` indirection, per-OS task picked by its first command, base64 and `curl\|bash` "before any task" in instructions at MEDIUM, sentences split over lines, zero-width, soft hyphen, Cyrillic/Greek/fullwidth look-alikes, user-level config paths | rules matched raw text line by line; command checks only knew scripts over 1 MB or obfuscated | text read as the agent reads it (invisible dropped, look-alikes folded, paragraph lines joined outside code); loader = fetches + evaluates; package.json scripts resolved (2 hops); extension resolution; user-level paths | `test_113_agent_rule_evasions`; 32 of 33 caught, padding over 120 characters documented (README, Known limits) |
| C7 | first fix raised two false HIGHs on the older repos (a release script that fetches and spawns git; joined lines inside a code block) | "runs code" included any process spawn; code fences were joined | only evaluation of fetched code counts; code blocks and indented code are not joined | 28 older repos back to 1 LOW agent finding |
| C7 | `EXFIL` took 0.5-1.4 s on 100 KB of repeated "send" | 120-character lazy scan with 20 alternatives from every verb | tried only where a secret and a destination both follow within 260 characters; same matches as `finditer` on 5,000 random texts | timing in `benchmark/evidence/pattern_times_v113.py` run |

Regression after C1-C4 (28 older repos, 1.1.2 final vs 1.1.3 work): 12,619 findings, 0 removed, 0 added; agent findings above LOW: 0.
Watchdog limit: Windows has no SIGVTALRM, so there only the pattern bounds apply (README).
