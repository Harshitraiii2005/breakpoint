# Quality log: recall 4 → 10, maintainability 5 → 10

Read this first when resuming. Every number names the commit, the scanner sha256 and the evidence file it came from.

**Current phase:** 1 (maintainability). Steps 0, 1 and 2 done (plus the B023 review and the format-only PR). Step 3: ADR 0001 accepted with three amendments (PR #12), scaffold done (`breakpoint/` is the source, `breakpoint_scan.py` is built from it). Moves 1 (report + cli), 2 (core) and 3 (engines) done, core and engines mypy-clean; legacy.py 7,156 lines. Next: the rule domains, smallest first. Phase 0 done: every release-safety gate passes, including the live tag test.

## Scoreboard

| Metric | Target | Measured | Commit | Evidence |
|---|---|---|---|---|
| A. Real-vulnerability recall (score) | 10/10 | not measured yet (4/10 is the starting estimate in the brief) | – | – |
| B. Maintainability (score) | 10/10 | **1/10** measured (one point per criterion met; only CI time passes). The brief's 5/10 was an estimate | 94c15e0 (scanner = main b5132b0) | `benchmark/evidence/q1_maintainability_baseline.txt` |
| Release check refuses an unplanned tag (unit) | fails | fails: v1.1.2 refused (not planned, wrong `__version__`) | 0632756 | `test_release_check_refuses_unplanned_tags`; `benchmark/evidence/q0_tests.txt` |
| Release check refuses an unplanned tag (live, in CI, before upload) | fails before any upload | **pass**: tag v0.0.0 → `release-check` failed (not `__version__`, not in RELEASES_PLANNED.md), `publish` skipped, 0 approval requests, 0 deployments to `pypi`; run https://github.com/Harshitraiii2005/breakpoint/actions/runs/50873138890 | 1d42773 | `benchmark/evidence/q0_release_gate_live.txt` |
| Release check on every PR (plan mode: `__version__`, RELEASES_PLANNED.md, CHANGELOG agree) | an unplanned version bump fails | **pass**: PR #8 bumped to 1.2.0 unplanned → release-check failed (not planned; CHANGELOG heading 1.1.3), closed unmerged; PR #7 (no bump) → plan agrees | PR #7 | `benchmark/evidence/q0_release_check_plan_mode.txt` |
| `pypi` environment | maintainer approval required; `v*` tags only | required reviewer Harshitraiii2005; deployment policy `v*` (tag) | settings, 2026-12-22 | `benchmark/evidence/q0_github_settings.txt` |
| Tests | 100% on 3.11, 3.12, 3.13 | 83 of 83 on each | b206c0b | `benchmark/evidence/q0_tests.txt` |
| Rulesets | main: PR + passing checks, no force-push or deletion, no reviewers; tags `v*`: no deletion or update | both active, no bypass actors | GitHub settings | `benchmark/evidence/q0_rulesets.json.txt` |
| Branches | main only; merged head branches deleted automatically | main only; historical-recall, precision-1.1.1, precision-1.1.2, agent-files, release-safety deleted after an ancestor check; `delete_branch_on_merge` on | 1d42773 | same |

## Phase 1: maintainability baseline

Measured by `benchmark/evidence/maintainability.sh` on commit 94c15e0, scanner sha256 8368a445… (the same as main b5132b0). Tools pinned: radon 6.0.1, mypy 2.5.0, ruff 0.17.8, coverage 7.18.0. Evidence: `benchmark/evidence/q1_maintainability_baseline.txt`.

| # | Criterion | Target | Measured | Met |
|---|---|---|---|---|
| 1 | Largest module | ≤ 600 lines | `breakpoint_scan.py`, 4,964 lines; 8,093 after formatting (same code) | no |
| 2 | Cyclomatic complexity (radon) | ≤ 15 per function, none > 25 | 210 functions: 53 over 15, 34 over 25; worst `Scanner.check_python` at 143 | no |
| 3 | mypy --strict | clean on core/ and engines/, rules/ typed | 1,035 errors (739 no-untyped-call, 206 no-untyped-def) | no |
| 4 | ruff, pinned config | clean | baseline: no config; 59 findings, from a stray config outside the repo. Since step 1, pinned (`pyproject.toml`: E W F I B UP SIM RUF, line length 120): 709 findings (CI run 50882380213, scoreboard job); the new tools add none. After the format PR: 108, no E501 left (`benchmark/evidence/q1_format.txt`) | no |
| 5 | Branch coverage | ≥ 90% overall, ≥ 95% core/ | 88.7% (CLI subprocesses and pool workers included); no core/ yet | no |
| 6 | mutmut score | ≥ 80% on rules/ and engines/ | not measured: those packages don't exist yet | no |
| 7 | Rules with positive and negative fixtures | 100% | 0 of 196 | no |
| 8 | Adding a rule touches ≤ 2 files | proven via CONTRIBUTING.md | no registry and no CONTRIBUTING.md | no |
| 9 | CI time | < 10 min | 82–93 s (last 5 main runs) | **yes** |
| 10 | CONTRIBUTING.md, ARCHITECTURE.md with a diagram, ADRs | present | none present | no |

**Refactor baseline:** `benchmark/baseline_113/` (see `PIN.txt` and `SHA256SUMS`). Full JSON findings for the 28 regression repos, the hostile corpus (default and `--untrusted`) and both AI Hulud repros, plus each scan's time. Pinned to scanner sha256 8368a445…; produced by `benchmark/evidence/baseline_v113.py`. Every refactor step must reproduce these findings exactly, with scan times within 5%.

**Current baseline:** the folder `benchmark/BASELINE` names. After each approved findings change a new one is pinned as `benchmark/baseline_main_<sha>/` (`PIN.txt`, `SHA256SUMS`, and `CHANGES.md` listing every approved delta and its PR), and later PRs are diffed against it. `baseline_113` stays as the 1.1.3 release reference. First: `baseline_main_da9a499` (the #26 and #27 changes; 182,904 findings).

| Step | Change | Findings vs baseline_113 | Scanner sha256 | Evidence |
|---|---|---|---|---|
| 1 | pinned ruff config, pinned dev tools, scoreboard CI job | identical (32 scans, 182,890 findings) | 8368a445…, unchanged | `benchmark/evidence/q1_step1.txt`; scoreboard in CI run 50882380213 (1/10) |
| format | ruff format and line-length fixes only; AST identical except docstring whitespace | identical (32 scans, 182,890 findings) | 8368a445… → **abeaeab8…**: formatting only | `benchmark/evidence/q1_format.txt` |
| 2 | rule registry (196 rules: severity, CWE, description, fix), generated `docs/rules.md` with a staleness test; `noqa: B023` with reasons | identical (32 scans, 182,890 findings) | abeaeab8… → **c2491167…**: registry and comments only | `benchmark/evidence/q1_step2.txt` |
| 3 scaffold | `breakpoint/` package (`__init__`, `legacy`, `__main__`); `tools/build_single_file.py` builds `breakpoint_scan.py`; tests run against both; `test_legacy_shrinks` (ceiling 8,934) | identical for main, built file and package, 3 rounds each (32 scans, 182,890 findings); time median +1.6% built, −2.7% package | c2491167… → **803064d9…**: GENERATED header, section markers, one import sorted | `benchmark/evidence/q1_step3_scaffold.txt` |
| move 1 | report + cli → `breakpoint/report.py`, `breakpoint/cli.py`; colour styles in one dict cleared in place; rule fixtures start (`tests/rules/`, 1 of 196) | identical for main, built file and package, 3 rounds; time +1.3% built, −2.6% package | 803064d9… → **3e767f0a…** | `benchmark/evidence/q1_move1_report_cli.txt` |
| move 2 | core → `breakpoint/core/` (mypy --strict clean); `Settings` injected instead of module globals; deterministic build; stricter mypy row | identical for main, built file and package, 3 rounds; time +0.1% built, −5.5% package | 3e767f0a… → **c22d9fcc…** | `benchmark/evidence/q1_move2_core.txt` |
| move 3 | engines → `breakpoint/engines/` (mypy --strict clean) | identical for main, built file and package, 3 rounds; time +1.4% built, −5.0% package | c22d9fcc… → **a3e4aae5…** | `benchmark/evidence/q1_move3_engines.txt` |
| move 4.0 | rules base → `breakpoint/rules/base.py` (`ScanBase`, mypy --strict clean) | identical for main, built file and package, 3 rounds; time −13.6% built, −32.9% package (noise: rounds 104–157 s) | a3e4aae5… → **49cdf6fb…** | `benchmark/evidence/q1_move4_rules_base.txt` |
| move 4.1 | rule domain `ai_review` → `breakpoint/rules/ai_review.py` + `breakpoint/engines/ai.py`; `AI` fixtures (recorded API answer) | identical for main, built file and package, 3 rounds; time +2.8% built, −11.1% package | 49cdf6fb… → **def8d377…** | `benchmark/evidence/q1_move4_1_ai_review.txt` |
| move 4.2 | rule domain `deps` → `breakpoint/rules/deps.py` + OSV code in `breakpoint/engines/manifests.py`; `DEP-VULN` fixtures (recorded OSV answers) | identical for main, built file and package, 3 rounds; time −0.8% built, −5.2% package | def8d377… → **22e24e42…** | `benchmark/evidence/q1_move4_2_deps.txt` |
| safety net | stalled worker pool → `BREAKPOINT-TIMEOUT`, scan ends, exit 1 (`--allow-incomplete` opts out); `core/pool.py`; hang explained (sleep) | identical for main, built file and package, 3 rounds; time +1.2% built, −4.5% package | 22e24e42… → **6fe6dc11…** | `benchmark/evidence/q1_safety_net.txt` |
| pool reap + flake job | 3.11 fork left a worker after a stall: `pool_map` kills workers until the executor's manager thread ends; CI `flake` job runs the 8 `FLAKE_PRONE` tests 20× per Python and target, guarded by `test_flake_list_is_complete` | identical for main, built file and package, 3 rounds; time −2.7% built, −4.7% package | 6fe6dc11… → **ac945c12…** | `benchmark/evidence/q1_pool_reap.txt`, `benchmark/evidence/hang/ci_child_diag.txt` |
| untrusted incomplete | `--untrusted`: `BREAKPOINT-FILE-ERROR`, per-file `BREAKPOINT-TIMEOUT` or a stopped scan exits 1 (behaviour change, approved; `--allow-incomplete` opts out) | identical incl. exit codes for main, built file and package, 3 rounds; baseline's one `--untrusted` scan already exits 1; time −1.5% built, −6.0% package | ac945c12… → **ad732442…** | `benchmark/evidence/q1_untrusted_incomplete.txt` |
| read_manifest split | one reader per lockfile format from a `READERS` table; radon `read_manifest` 40 → 6, highest in `engines/manifests.py` 12 | identical incl. exit codes for main, built file and package, 3 rounds; time +1.2% built, −3.9% package (rerun; first run had sleep, failed) | ad732442… → **e938db6d…** | `benchmark/evidence/q1_read_manifest.txt` |
| untrusted skipped | `--untrusted`: a source-extension file skipped by the code checks (over 1 MB, minified bundle, binary content) exits 1 (behaviour change, approved; `--allow-incomplete` opts out); skip decision moved to `ScanBase.skipped`; legacy.py 6683 → 6672 | identical incl. exit codes for main, built file and package, 3 rounds; baseline's `--untrusted` scan has 3 such files, already exits 1; time −1.3% built, −4.1% package | e938db6d… → **308f90b9…** | `benchmark/evidence/q1_untrusted_skipped.txt` |
| move 4.3 probe | `rules/probe.py`: `ProbeChecks`, `RULES_PROBE` (14 `DYN-*`, `BREAKPOINT-PROBE-CAPPED`); `probe()` split, highest radon 14; fixtures for all 15 (`server.json` recorded apps); legacy.py 6672 → 6481 | identical incl. exit codes for main, built file and package, 3 rounds; time +1.2% built, −1.8% package | 308f90b9… → **6f196732…** | `benchmark/evidence/q1_move4_3_probe.txt` |
| untrusted coverage | `--untrusted`: agent and config files skipped for size or binary, and long-line skips (CODE_EXT line-rule languages; Python only when it did not parse) exit 1; generated markers ignored; every mode: hook scripts read whole to 1 MB for obfuscation, linear run patterns (behaviour changes, approved); legacy.py 6481 → 6466 | identical incl. exit codes for main, built file and package, 3 rounds; baseline's `--untrusted` scan already exits 1; time −1.3% built, −4.1% package | 6f196732… → **00899d0e…** | `benchmark/evidence/q1_untrusted_coverage.txt` |
| breakpoint capped | `BREAKPOINT-CAPPED` (INFO; incomplete under `--untrusted`) when a check stops at its match cap; `ScanBase.first` at all 11 cap sites (behaviour change, approved) | main identical; built and package: the hostile corpus (default and `--untrusted`) gains the same 7 INFO findings in all 6 runs, none removed, exit codes unchanged; the 30 other scans identical; time +1.4% built, −4.0% package | (#26) → **8fb0cbb4…** | `benchmark/evidence/q1_breakpoint_capped.txt` |

## Phase 0: release safety

| Item | State |
|---|---|
| PyPI Trusted Publishing | in use since 1.0.x (`id-token: write`, no stored token); unchanged |
| Attestations | `attestations: true` on the PyPI upload (PEP 740) |
| Protected `pypi` environment | required reviewer: the maintainer; only `v*` tags may deploy (set 2026-12-22; before that it had no protection rules, which is how 1.1.2 published unapproved) |
| Publishing only from tags on main | `tools/check_release.py` refuses a tagged commit not on `origin/main` |
| Tag must equal `__version__` and be listed in `RELEASES_PLANNED.md` | `tools/check_release.py`, CI job `release-check`, before build or upload; `publish` needs it |
| SECURITY.md | private reporting (enabled on GitHub), scope, response times, supported versions |

## Decisions

- **The release check runs as its own job, outside the `pypi` environment,** so a refused tag fails before anyone is asked to approve and before anything is built.
- **`RELEASES_PLANNED.md` keeps released rows** and leaves 1.1.2 out on purpose; adding a row in a commit on main is the written approval for one release.
- **Self-review allowed on `pypi`**: the maintainer is the only reviewer, so `prevent_self_review` would block every release.
- **SECURITY.md response times** (7 days to acknowledge, 30 days to fix CRITICAL/HIGH) confirmed by the maintainer; advisory published when a fix ships or after 90 days, whichever comes first.
- **`v0.0.0` is a permanent test tag**, approved by the maintainer, never a release; it proves the gate live.
- **release-check runs on every push and PR in plan mode** (`tools/check_release.py --plan`); the tag checks stay tag-only. This closes the gap where a skipped required check counted as passing on PRs.
- **ruff config (step 1):** rules E, W, F, I, B, UP, SIM and RUF; line length 120; target py311. Chosen as a common, moderate standard, not to fit today's code (709 findings). The maintainer can change it; any change is recorded here.
- **The scoreboard is `tools/scoreboard.py`** (stdlib, portable), run by the CI job `scoreboard`, which reports to the job summary and never fails the build. `benchmark/evidence/maintainability.sh` stays as the record of how the baseline was measured. Scoring: one point per criterion met.
- **B023 (16 findings): none is a real late-binding bug** (`benchmark/evidence/q1_b023_review.md`). Each inner function runs only in the loop iteration that defines it. They stay in the ruff count until the refactor moves the helpers.
- **Formatting is proven by the syntax tree:** `benchmark/evidence/ast_same.py` (old vs new: identical, or identical except docstring whitespace, as in black's safety check), plus the rule-ID set, the tests and the findings diff.
- **Rule for all work: never change a working tree while tests or measurements run on it;** runs get their own `git worktree`.
- **Registry severity is the highest a rule reports;** context can lower it. `test_rule_registry` fails if the code gives a rule a literal severity above the declared one, if the IDs differ from `rule_ids()`, or if `docs/rules.md` is stale (all proven to fail in `q1_step2.txt`).
- **CWE is `None` for 36 rules** (tool status, code health, test quality) rather than a forced mapping. CWEs are stored as numbers: `rule_ids()` reads quoted dash-shaped strings from the source, so a `"CWE-89"` string would become a rule ID.
- **Findings check per step:** `benchmark/evidence/findings_diff.py benchmark/$(cat benchmark/BASELINE) NEW` (`baseline_113` until #28) compares every scan's exit code, stats and full findings, but not scan time.
- **Rulesets have no bypass actors**: the maintainer's own pushes to main go through pull requests too.
- **ADR 0001 accepted with three amendments (maintainer, 2026-12-22):** the built `breakpoint_scan.py` carries a GENERATED header and the build check names the package file to edit; rule modules register their own rules, with ADR 0002 (rule functions taking a context object) as the follow-up for criterion 8; tests run against the package and the built file, module-global test overrides become injected settings in the core step, and `legacy.py` must shrink in every move PR (`test_legacy_shrinks`) and is deleted when the split is done.
- **The scoreboard measures `breakpoint/`, not the generated file,** once the package exists: size, complexity and ruff on `breakpoint/` + `tools/`; coverage from package-mode tests; mypy on `breakpoint/` until `core/` exists.
- **Scan-time gate:** total of per-scan `perf_counter` seconds over the 32 baseline scans, median of 3 alternating rounds against main, with `caffeinate -i` so the Mac can't sleep mid-run.
- **A timing round needs AC power throughout (2026-12-23).** g20, the gate for #30, had its timing voided: two rounds slept (lid closed) and were rerun, and the Mac switched to battery at 22:16:45, during the reruns of `package_2` and `main_3`. The kept `main_3` took 157 s at 410 s user CPU, against about 82 s and 250 s for the others. Since then `tools/gates/gates.sh` refuses to start on battery and records the power source at each round's start and end. A round that wasn't on AC at both ends, or whose window has a battery entry or a sleep or wake event in the power log, is run once more. If that run is invalid too, the gate fails.
- **Scan time is gated in CI (2026-12-25, #32).** The `timing` job (`tools/gates/ci_timing.py`) runs main's built file, the PR's built file and its package over the same pinned corpus on one GitHub runner, 5 rounds in rotating order, judged by paired ratios to main in the same round: fails if the median is over 1.05 in wall or CPU time, if findings differ from `benchmark/BASELINE`, or as NOISY if the ratios spread over 0.10. Proofs: PR == main passed (built +0.1% wall, package −1.1%, spreads ≤ 0.007; `benchmark/evidence/ci_timing_proof_pr32.txt`); a 25% CPU burn after `main()` failed (built +24.1% wall, package +22.3%; `benchmark/evidence/ci_timing_proof_pr33.txt`). No steady offset between identical files on the runner. The Mac gate (`tools/gates/gates.sh`) stays as a second opinion. `timing` is a required check on main since 2026-12-25, after 4 green runs: #32 (run 51766721059), #30 (51773801619), #34 (51778009820) and #35 (51779207967). #31's run (51784240335) was green too. The required checks are now test (3.11–3.14), release-check, the 8 flake jobs, `complexity` and `timing`.
- **Timing skips PRs that can't change scan time (2026-12-26).** The `timing` job first diffs the PR against its base (`ci_timing.py --scope`). If no changed file is under `SCANNER_PATHS` (the package, the built file, its builder, `pyproject.toml`, the timing harness and corpus pins, `benchmark/evidence/`, the baseline folders, `holdout5_repos.json`, the workflows), it records SKIPPED in `timing.txt` and the job summary and passes; an empty or failed diff, and every manual run, measure as before. A change to the scope list itself is under `tools/gates/ci_`, so it is always measured. Reason: docs and test-only PRs (ADRs, CONTRIBUTING, the advisory test) cost about 50 minutes each and can't change scan time or findings.
- **Timing runs 3 rounds, not 5 (2026-12-26).** Replaying the saved rounds of five CI runs through the gate's own `judge()` on their first 3 rounds gives the same verdict as on 5 for every one: #32 (PR == main), #30, #37 and #40 pass, and #33 (25% CPU burn) fails with every ratio of every variant at 1.098 or more (`benchmark/evidence/ci_timing_replay3.txt`). The largest paired-ratio spread in those runs is 0.033 (#30, 5 rounds), against the 0.10 NOISY limit. The cost is precision: on #30 the 3-round medians sit 0.3 to 1.6 points above the 5-round ones (package CPU +1.9% vs +0.3%), so a PR near the 5% line is likelier to land on either side of it. With 3 rounds, each variant runs once in each position of the rotation. The judge is unchanged (median ≤ 1.05, spread ≤ 0.10, findings identical in every run); the self-test now covers 3-round pass and fail cases. This PR's own run is the first 3-round run.
- **Mutation testing of core/ reports in CI (2026-12-26).** `.github/workflows/mutation.yml` runs mutmut 3.10.0 (`requirements-mutation.txt`, exact pins) on `breakpoint/core/` only, covered lines only, with the whole suite against the package. It runs on demand, weekly, and on PRs that change core/; it reports the score and the 10 functions with the most survivors (`tools/mutation_report.py`) and is not a required check. Eight tests are deselected in that run only: two read source text (the rule registry, the build check) and six assert absolute time limits, which mutmut's trampolines break. The normal jobs run all of them. A target is proposed after the first full score.
- **`complexity` is a required check on main (2026-12-25, after #30 merged).** The ruleset requires test (3.11–3.14), release-check, the 8 flake jobs and `complexity` (`tools/complexity_check.py`: the counts of functions over 15 and over 25 may not exceed the PR's base). #30's run: 49 over 15 (base 50), 31 over 25 (base 31).

## Line-level suppressions in breakpoint/ (cap 20, each with a code and a reason)

15 today, all pre-existing in `breakpoint/legacy.py`: 11 `B023` (reviewed, `q1_b023_review.md`) and 4 `E731` (lambdas). The 2 `BLE001` were removed in the ruff cleanup (BLE isn't in the selected rules, so they suppressed nothing); their reasons stay as plain comments. Each is fixed or given a one-line reason when its code moves; the list is updated per PR.

## `Any` in breakpoint/ outside legacy.py (JSON/TOML parse boundaries only)

- `engines/manifests.py`: `OsvJson = dict[str, Any]`, an OSV advisory as the API sends it; read only by `osv_severity` and `osv_fixed`.

## Open issues

- **Intermittent test hang: explained (2026-12-22).** No deadlock: all three sightings were the Mac in clamshell sleep (power-log times match to the second), and a 300-run stress per mode under full-core load never hung. A no-progress limit on the worker pool now ends a stuck scan with `BREAKPOINT-TIMEOUT` instead of hanging. Evidence: `benchmark/evidence/hang/README.md`.

- Mutation testing (criterion 6) can't run until `rules/` and `engines/` exist: one suite run takes about 80 s, so mutating the 5,000-line file whole isn't practical.

- **Follow-up (logged 2026-12-23, maintainer):** check lines over 5,000 characters in overlapping chunks instead of skipping them, which removes the blind spot in every mode. This changes findings, so it is a stop-and-explain PR.

- 1.1.2 is not yanked on PyPI and the GHSA advisory is not published (checked 2026-12-22): both are the maintainer's actions.
