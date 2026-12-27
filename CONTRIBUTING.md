# Contributing to breakpoint

This covers running the tests, the gates every pull request must pass, how to add a rule today, rule fixtures,
pinning a new findings baseline, and how a release happens. `ARCHITECTURE.md` explains the code layout, and
`docs/adr/` holds the decisions behind it.

## Ground rules

- **Runtime:** the scanner uses only the Python standard library, on Python 3.11 or later. Dev tools (ruff, mypy,
  radon, coverage) run in CI and locally only; they are listed in `requirements-dev.txt`.
- **One file:** users run, and PyPI ships, the single file `breakpoint_scan.py`. It is built from the package
  `breakpoint/`. Edit the package, never the built file.
- **Git:** one logical change per commit and per pull request. No force-pushes, no history rewrites, no deleted tags.
  To bring a branch up to date, merge `main` into it.
- **Numbers:** every number in a commit, pull request or log comes from a command run for that change. Save the raw
  output under `benchmark/evidence/`, and name the commit and the scanner's sha256 it was measured on.
- **Gates:** never weaken a test or a gate to make it pass. If a gate looks wrong, argue it in the pull request with
  evidence.

## Building and testing

```sh
python tools/build_single_file.py           # rebuild breakpoint_scan.py from breakpoint/
python tools/build_single_file.py --check   # fails if breakpoint_scan.py is stale, naming the package file to edit
python tools/rules_doc.py                   # regenerate docs/rules.md from the rule registry
python tools/rules_doc.py --check

python test_breakpoint.py                            # the suite, against the built file
BREAKPOINT_TARGET=package python test_breakpoint.py  # the same suite, against the package
```

- **Both modes:** the suite must pass in both, on every supported Python (CI runs 3.11, 3.12, 3.13 and 3.14).
- **Runs whole:** `python test_breakpoint.py` always runs the whole suite. Command-line arguments don't filter it.
- **Running one test:** `python -c "import test_breakpoint as t; t.test_rule_fixtures()"` runs a single test function.
- **Local suites:** `tools/gates/suites.sh REPO OUT` runs the suite on 3.11, 3.12 and 3.13 and writes one line per
  Python to OUT. Prefix it with `BREAKPOINT_TARGET=package` for the package.
- **Dev tools:**

  ```sh
  python -m venv .dev && .dev/bin/pip install -r requirements-dev.txt
  .dev/bin/ruff check breakpoint && .dev/bin/mypy --strict breakpoint/core breakpoint/engines
  .dev/bin/python tools/scoreboard.py           # the 10 maintainability criteria of QUALITY_LOG.md
  .dev/bin/python tools/complexity_check.py origin/main
  ```

## The gates every pull request passes

The pull request merges only when CI is green. Main's ruleset requires these checks:

| Check | What it proves |
|---|---|
| `test (3.11)` … `test (3.14)` | The suite passes against the built file and against the package. |
| `flake (…)`, 8 jobs | Tests that use processes, threads, signals or time limits (`FLAKE_PRONE` in `test_breakpoint.py`) pass 20 times in a row per Python and per mode. |
| `release-check` | `__version__`, `RELEASES_PLANNED.md` and `CHANGELOG.md` agree. The wheel holds only `breakpoint_scan.py`, and its demo scan reports `PY-CMD-INJECTION`. |
| `complexity` | The counts of functions with complexity over 15 and over 25 (radon) don't exceed those of the pull request's base. A function that crosses 15 is split in the next pull request. |
| `timing` | Findings are identical and scan time is within 5% (see below). |

### The `timing` job: findings and scan time

`tools/gates/ci_timing.py` checks out main and the pull request on one GitHub runner. It fetches the pinned corpus
(`tools/gates/ci_corpus.py`: the 28 regression repos at exact commits) and runs the baseline harness
(`benchmark/evidence/baseline_v113.py`) 5 times. Each run is called a round and scans with three variants: main's
built file, the pull request's built file and the pull request's package. The order of the variants rotates from
round to round.

- **Findings:** the pull request's built file and package must produce findings identical to the baseline that
  `benchmark/BASELINE` names, in every round.
- **Time:** in each round, each variant's wall time and CPU time are divided by main's from the same round. The
  median of these ratios must be at most 1.05.
- **Noise:** if the ratios spread over 0.10, the job fails as NOISY. Rerun it; a noisy run proves nothing either
  way.
- **Records:** the job's artifact holds `timing.txt` (the verdict), `integrity.txt` (the commits and runner) and
  every run's log. Cite its URL and `commits:` line in the pull request.
- **Any branch:** to time a branch without a pull request, start the CI workflow by hand (`workflow_dispatch`).

### The local gate runner (a second opinion)

`tools/gates/gates.sh PR_CHECKOUT MAIN_CHECKOUT OUT` runs the same gates on a Mac: the tests in both modes, findings
against the baseline, scan time (3 alternating rounds), the wheel and the scoreboard. Use a separate git worktree for
each checkout, and leave every tree it measures untouched until it finishes.

- **Environment:** `BREAKPOINT_WORK` (the corpus clones, required), `GATES_PYTHON` (a Python with the dev tools) and
  `GATES_STATE` (where the last test count is kept).
- **Refusals:** it refuses to start on battery (exit 3) or with uncommitted changes in the pull request, main or the
  runner's own checkout (exit 2).
- **Timing rounds:** a round counts only if the Mac was on AC power at its start and end, with no switch to battery
  and no sleep in between. An invalid round is run once more; if that is invalid too, the gate fails.
- **Test floor:** the test count may not drop below `tools/gates/min_tests` or below the last passing run.
- **Records:** `OUT/integrity.txt` starts with the runner, pull request and main commits.
- **Dry run:** `GATES_DRY_RUN=1` stops after writing that `commits:` line.

## Adding a rule

Rules are registered functions (ADR 0002). A new rule is one module in `breakpoint/rules/` and one fixture folder;
nothing else is edited by hand. `rules/__init__.py` imports every module there, so there is no list to update.

1. Create `breakpoint/rules/<name>.py`. Declare the rule's metadata and register the check:

   ```python
   from breakpoint.core.context import FileContext
   from breakpoint.core.model import Rule
   from breakpoint.rules.registry import declare, file_check

   declare({"EXAMPLE-RULE": Rule("LOW", None, "One-line description.", "The fix.")})


   @file_check("code", {"EXAMPLE-RULE"})
   def check_example(ctx: FileContext) -> None:
       for i, line in enumerate(ctx.lines(), 1):
           if "pattern" in line:
               ctx.add("LOW", "EXAMPLE-RULE", i, "What is wrong here")
   ```

   - `@file_check(kind, emits)` runs once per file of that kind. Worker kinds: `any`, `python`, `code`, `js`, `go`.
     Deploy kinds: `workflow`, `jenkins`, `gitlab`, `ci-other`, `dockerfile`, `compose`, `terraform`, `k8s`, `env`,
     `requirements`, `package-json`, `pyproject` (`rules/registry.py`).
   - `@project_check(phase, emits)` runs once per scan, in phase `cross-file`, `api`, `deploy` or `agents`, with a
     `ProjectContext`.
   - `ctx.add` refuses a rule ID that isn't in `emits`. A worker-phase check sees only its file: `ctx.project` raises.
   - The ID must be new (`declare` refuses one declared twice). Keep each function at complexity 15 or less, and
     type it: `mypy --strict` covers `breakpoint/rules/`.
2. Add `tests/rules/<RULE-ID>/positive/` and `negative/` (see below).
3. Run `python tools/build_single_file.py` and `python tools/rules_doc.py`, and commit the regenerated
   `breakpoint_scan.py` and `docs/rules.md` with your change.

So a rule touches two hand-edited places (its module and its fixture folder) plus two generated files.
`test_adding_a_rule_is_one_module_and_one_fixture` proves it on every run: in a copy of the repo it does exactly these
steps with a sample rule, runs the registry and fixture tests in both modes, and checks that `git status` shows those
paths only. Scoreboard criterion 8 is met when that test passes.

Many existing rules are still `Scanner` methods, reached through wrappers in `breakpoint/rules/legacy_passes.py`; a
change to one of those goes in its method until its domain is converted.

**What a rule has to meet before it merges:**
- **General pattern:** it describes a general pattern. It names no project, path, function or string taken from a
  specific advisory, and it catches at least two unrelated real cases in the dev set. CI enforces the identifier
  part: `test_rules_carry_no_advisory_identifiers` fails if `breakpoint/` contains a GHSA ID, CVE ID, fix-commit
  SHA (or a prefix of 7+ characters) or owner/repo slug from any advisory list in `ADVISORY_LISTS`. It prints only
  the file, line and identifier type. A new holdout list joins `ADVISORY_LISTS` only after it is frozen and scanned;
  the test fails while an unlisted `holdout*_repos.json` exists. Function names and strings still need review.
- **Precision:** it keeps CRITICAL/HIGH precision at 80% or more on the noise corpus (`benchmark/PROTOCOL.md`).
- **Findings:** it changes findings on the baseline corpus, so it needs the maintainer's approval and a new pinned
  baseline (see below).

## Rule fixtures

Each rule has a folder `tests/rules/<RULE-ID>/` holding two subfolders: `positive/` and `negative/`.
`test_rule_fixtures` scans each subfolder as its own repository.

- **`positive/`** must report the rule at its registry severity.
- **`negative/`** is a near miss, the smallest change that makes the rule stay quiet (`privileged: false`, a pinned
  tag, a private CIDR). It must not report the rule, and it must contain at least one file with a dot in its name.
- **Extra setup:** rules that need command-line arguments or recorded network answers get an entry in
  `FIXTURE_SETUP` in `test_breakpoint.py`.
- **Diff mode:** a fixture with `base/` and `head/` folders is committed as `base`, then scanned with `--diff HEAD`
  after `head` is added.
- **Real fixtures only:** a fixture is real code or config that the rule fires on, not a file written to match the
  regex. Check the positive at the rule's severity, and change exactly one thing for the negative.

## Findings changes and baseline pinning

`benchmark/BASELINE` names the current baseline, a folder of full JSON findings for the 32 baseline scans. The
`timing` job and the local gate runner compare against it. `benchmark/baseline_113/` stays as the 1.1.3 release
reference.

A pull request that changes findings, on purpose and with the maintainer's approval, pins a new baseline after it
merges, in its own small pull request:

1. Run `benchmark/evidence/baseline_v113.py` with main's merged `breakpoint_scan.py` over the corpus. Run it alone,
   on AC power.
2. Commit the output as `benchmark/baseline_main_<sha>/`, holding:
   - the gzipped findings;
   - `SHA256SUMS`;
   - `PIN.txt`: the commit, the scanner's sha256 and the command;
   - `CHANGES.md`: every approved change since the previous baseline, with its pull request.
3. Point `benchmark/BASELINE` at the new folder.

Later pull requests are then diffed against it.

## Releases

Nothing is tagged without the maintainer's written approval.

1. The maintainer adds the version to `RELEASES_PLANNED.md`, in its own commit on main. That row is the approval.
2. `__version__` and `CHANGELOG.md` are updated to match; `release-check` verifies all three agree on every push.
3. The tag `v<version>` is pushed on a commit that is on main. On the tag, `tools/check_release.py` refuses it before
   anything is built or uploaded if it isn't `__version__`, isn't listed in `RELEASES_PLANNED.md`, or isn't on main.
4. `publish` runs only after `test`, `flake` and `release-check` pass. It uses the protected `pypi` environment, so
   the maintainer must approve the deployment, and only `v*` tags may deploy. It uploads with PyPI Trusted Publishing
   (no stored token) and PEP 740 attestations.

`RELEASE_LOG.md` records each release round, and `QUALITY_LOG.md` records the maintainability work and its decisions.
