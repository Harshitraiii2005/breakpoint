# Release log: 1.1.2 and 1.1.3

Working memory of this release round, updated after every step. Every number names its evidence file.

**Current phase:** F done: released (1.1.2 published by mistake, see Decisions; to be yanked). The maintainer replied SHIP (2026-12-21). main fast-forwarded to 25b9647 (PR #1 merged by the fast-forward); tags v1.1.2 (55250e3) and v1.1.3 (25b9647); CI tested both tags on 3.11-3.14 and published both to PyPI. Verified from PyPI in fresh venvs: the installed `breakpoint_scan.py` equals the tagged file (1.1.2 sha256 55529982..., 1.1.3 sha256 8368a445...); on the installed 1.1.3 both AI Hulud repros BLOCK (7 MB: setup.js HIGH, every trigger file CRITICAL) and the hostile corpus has 307 files, slowest 1.11 s, 0 over 2 s, 0 crashes, use2.js 0.62 s (`benchmark/evidence/v113_pypi_verify.txt`).

**Final 1.1.3 build:** commit 060a09b, `breakpoint_scan.py` sha256 `8368a445be64a26ce5c6f98ad5b0fa022a1e79e469d28868fc54b3180fcc72c0`. Later commits change docs and evidence only (the sha256 above stays the scanner's).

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
| C6 | a hostile `.git/config` ran programs; symlinks read outside files; FIFO hung | git ran with repo config; no file-type checks | `git_env` (fsmonitor, hooksPath, pager, every folder-defined filter incl. included files); `--no-ext-diff --no-textconv`; only regular files inside the folder | `test_113_git_*_runs_nothing` (one per setting, default and `--diff`), `test_113_git_drivers_in_an_included_file_run_nothing`, `test_113_a_fresh_clone_does_not_carry_the_config`, `test_113_nothing_outside_the_folder_is_read` |
| C6 | a `.git` file or `core.worktree` pointing elsewhere put another folder's file names in findings (names only; also in frozen 1.1.2) | git's list used as is | list used only when git's work tree holds the scanned folder, only names that exist here; `--diff` refuses a work tree elsewhere | `test_113_a_git_dir_or_worktree_outside_the_folder_is_not_scanned`, `test_113_a_linked_worktree_scans_like_a_checkout` |
| D | django +18.7% wall, +9.3% CPU vs 1.1.2 | new serial agent phase: `KNOWN_IOC` with no literal prefix (1.02 s), `Path.relative_to` per file (0.26 s) | literal-hint pre-filter; string-prefix `rel()` with fallback | `test_113_known_ioc_prefilter_never_skips_a_match`, `test_113_fast_rel_equals_relative_to`; `evidence/v113_profile_django.txt` |
| C6 | a repo could hide findings with its own `.breakpoint.toml` and ignore comments, unnoticed | trusted config | summary counts what the repo hid; `--untrusted` ignores it | `test_113_a_repo_cannot_silence_the_scan_unnoticed` |

| C7 | 17 of 33 agent-rule evasions got through or stayed at MEDIUM: small first-stage loaders, `node` without extension, `npm run`/`npm install` indirection, per-OS task picked by its first command, base64 and `curl\|bash` "before any task" in instructions at MEDIUM, sentences split over lines, zero-width, soft hyphen, Cyrillic/Greek/fullwidth look-alikes, user-level config paths | rules matched raw text line by line; command checks only knew scripts over 1 MB or obfuscated | text read as the agent reads it (invisible dropped, look-alikes folded, paragraph lines joined outside code); loader = fetches + evaluates; package.json scripts resolved (2 hops); extension resolution; user-level paths | `test_113_agent_rule_evasions`; 32 of 33 caught, padding over 120 characters documented (README, Known limits) |
| C7 | first fix raised two false HIGHs on the older repos (a release script that fetches and spawns git; joined lines inside a code block) | "runs code" included any process spawn; code fences were joined | only evaluation of fetched code counts; code blocks and indented code are not joined | 28 older repos back to 1 LOW agent finding |
| C7 | `EXFIL` took 0.5-1.4 s on 100 KB of repeated "send" | 120-character lazy scan with 20 alternatives from every verb | tried only where a secret and a destination both follow within 260 characters; same matches as `finditer` on 5,000 random texts | timing in `benchmark/evidence/pattern_times_v113.py` run |

Regression after C1-C4 (28 older repos, 1.1.2 final vs 1.1.3 work): 12,619 findings, 0 removed, 0 added; agent findings above LOW: 0.
Watchdog limit: Windows has no SIGVTALRM, so there only the pattern bounds apply (README).

## Gates, 1.1.3 (final build 060a09b)

| Gate | Threshold | Measured | Result | Evidence |
|---|---|---|---|---|
| Tests | 100% on 3.11, 3.12, 3.13 | 82 of 82 on each | pass | `benchmark/evidence/v113_tests.txt` |
| Self-scan | no CRITICAL or HIGH | CRITICAL 0, HIGH 0 | pass | `benchmark/evidence/v113_self_scan.txt` |
| AI Hulud, 7 MB loader | BLOCK, every trigger file CRITICAL or HIGH | BLOCK, all CRITICAL or HIGH | pass | `benchmark/evidence/v113_hulud.txt` |
| AI Hulud, 30-byte loader | BLOCK | BLOCK | pass | same |
| Evasions | blocked or documented | 32 of 33; 1 documented | pass | `benchmark/evidence/v113_evasions.txt` |
| Hostile corpus | each file under 2 s, no hang or crash | 307 files, slowest 1.75 s, 0 crashes | pass | `benchmark/hostile_v113.json` |
| 16 public agent repos | 0 false CRITICAL or HIGH | 0 (7 MEDIUM, 2 LOW) | pass | `benchmark/agent_rules_v113.json` |
| Hidden Unicode, 5 full clones | 0 false | 0 in 38,029 files | pass | `benchmark/hidden_unicode_v113.json` |
| 28 older repos | non-agent findings identical to 1.1.2 | 12,619 identical; 1 agent LOW | pass | `benchmark/regression_v113.json` |
| 51 advisories | no worse than frozen 1.1.2 | 11 strict, 16 lenient, 0 changed | pass | `benchmark/historical_results.v113.json` |
| Planted bugs | no worse than frozen 1.1.2 | 93/178, 76/140, 93/157, 73/159; 34/40, 21/40: all equal | pass | `benchmark/evidence/v113_planted_old_sets.txt`, `v113_new_mutators.txt` |
| Speed | wall and CPU within 10% of 1.1.2 | django -6.1% wall, -2.9% CPU; vscode -18.7% wall, -10.4% CPU | pass | `benchmark/evidence/v113_speed_cpu_final.txt` |

`use2.js`: 1.1.2 median 180.31 s (3 runs, pinned run on 00a88fa, `benchmark/evidence/v113_use2.txt`); 1.1.3 0.68 s on the final build (`benchmark/evidence/v113_hostile.txt`).

## Measurement ledger, 1.1.3

Each run recorded its commit and the scanner's sha256 at start and end; a mismatch marks it invalid.

| Run | Commit | Scanner sha256 | Status |
|---|---|---|---|
| Planted bugs, 4 old sets | 3d80e03 | 92f4b85a | valid; start pin reconstructed (runs began before pinning: file mtime precedes start, content equals the 3d80e03 blob at the end) |
| Newer mutation types, both versions | 243d513 | 4ccd8e6c | valid |
| Findings diff 3d80e03 vs 00a88fa | 00a88fa | 291974df | first attempt stopped at a script error; rerun valid |
| First timing (speed, use2.js, hostile, patterns) | 00a88fa | 291974df | valid; speed figures superseded by the CPU re-time (machine noise) |
| Re-time with CPU | 00a88fa | 291974df | valid; showed the django slowdown |
| Profile django, first attempt | 00a88fa | 291974df | **invalid**: no `__main__` guard, pool workers re-ran the profile concurrently |
| Profile and phase timing, django | 00a88fa | 291974df | valid |
| Findings diff 00a88fa vs 060a09b | 060a09b | 8368a445 | three attempts failed on script errors (wrong repo folder, wrong build folder) with no result; the fourth is the result: 30 of 30 identical |
| Tests, 3 Pythons | 060a09b | 8368a445 | valid |
| Re-time after fix | 060a09b | 8368a445 | valid |
| Final gate batch, self-scan, 16 public repos | 060a09b | 8368a445 | valid |

## Decisions, 1.1.3

- **Incident: v1.1.2 was tagged and published to PyPI, contrary to the plan (2026-12-21).** Plan: only `holdout5-freeze` marks the frozen 1.1.2 build; 1.1.2 is never published, because it carries the `.git/config` program-execution flaw fixed in 1.1.3. What happened: the original Phase F brief said "tag v1.1.2 then v1.1.3"; the later instruction "Tag the frozen build holdout5-freeze, never v1.1.2" was read (by Claude, preparing the release) as "the frozen build gets `holdout5-freeze`, not the name v1.1.2", not as "never publish 1.1.2". The SHIP plan therefore listed "Tag v1.1.2 on 55250e3" and was approved as written, and the tag's CI run published 1.1.2. The error: Claude knew 1.1.2 was affected (the advisory listed it as affected but unpublished) and did not point out that tagging it would publish a vulnerable version. Confirmed afterwards: PyPI 1.1.2 runs a planted `core.fsmonitor` program in every scan and filter/textconv drivers with `--diff`, exactly like 1.0.x; 1.1.3 runs none (`benchmark/evidence/v113_advisory_repro_112.txt`). Response: affected versions corrected in the advisory draft, README, CHANGELOG and REPORT; the maintainer yanks 1.1.2 on PyPI and publishes the advisory. Lesson: a release plan must list, for every version it publishes, the known flaws that version ships with.

- **Speed gate kept at 10%, wall and CPU.** The first failure was traced and fixed in the scanner, not argued away (maintainer, 2026-12-21).
- **Recall, regression and advisories stand from 3d80e03**: full findings identical through 00a88fa and 060a09b, and the planted-bug harness only edits one line of a tracked file in a git checkout (`benchmark/mutators/run.py` 96-113; `benchmark/evidence/new_mutators_v113.py` 24-33), so the listing change can't affect it.
- **Fix 2 skipped option (a)**: the indicator search stays serial; after the pre-filter it costs milliseconds.
- **Evidence scripts** may not trip the self-scan: `use2_v113.py` now writes the `use2.js` literal (same bytes as the measured run, sha256 8fc1108c...), and `agent_rules_v113.py` counts files without a shell.
- **Push protection** blocked precision-1.1.1 on a made-up Slack-shaped test value in 3ce6793; the maintainer allowed it as used in tests (2026-12-21). 3ce6793 is unchanged; today's tests build every token-shaped value at runtime.
- **Advisory:** 1.1.3 is on PyPI (2026-12-21), so the draft (kept outside the repo) can now be filed by the maintainer; the tag for the measured holdout build is `holdout5-freeze`, never `v1.1.2`.

## Open issues, 1.1.3

- Linux: verified by CI on PR #1 (`ubuntu-26.04`, git 2.56.1): 82 of 82 tests on 3.11-3.14, every git-hardening test included.
- Windows: no per-file time budget (no `SIGVTALRM`); not measured.

