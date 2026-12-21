# ADR 0001: Split breakpoint_scan.py into a package, keep shipping one file

- Status: accepted 2026-12-22, with three amendments from the maintainer (marked **Amendment 1-3** below)
- Date: 2026-12-22
- Phase 1, step 3

## Context

`breakpoint_scan.py` is one 8,957-line module. Its `Scanner` class alone is 4,798 lines, and 53 functions are over
complexity 15. The maintainability targets (QUALITY_LOG.md) need modules of at most 600 lines, typed core and
engines, per-rule fixtures, and a rule that can be added by touching at most two files.

Three things must not change for users:

1. `python breakpoint_scan.py scan .` runs the scanner from a checkout or a downloaded copy of the file (the README
   documents it).
2. `import breakpoint_scan` works, with `__version__`, `main`, `Scanner`, `Finding`, `RULES` and `rule_ids`.
3. `pip install breakpoint-scan` installs one module, `breakpoint_scan.py`, and the command `breakpoint`
   (`breakpoint_scan:main`).

The runtime stays stdlib-only and Python 3.11+.

## Decision

### Layout

The source moves to a package, `breakpoint/`. The file users run and PyPI ships stays `breakpoint_scan.py` at the
repository root. `tools/build_single_file.py` assembles it from the package, and it is committed.

```
breakpoint/
  __init__.py        __version__
  core/              data model, files, time budget, config, diff/baseline, HTTP, the scanner skeleton
  engines/           language analysis the rules share: text views, Python AST, JS, Go, routes, config formats,
                     manifests and OSV, the AI client
  rules/             one module per rule domain: its pattern tables, its check methods, its registry entries
  report/            text and SARIF output
  scanner.py         class Scanner, composed from the core skeleton and every rule domain
  cli.py             main()
  __main__.py        python -m breakpoint
tools/build_single_file.py   assembles breakpoint_scan.py
breakpoint_scan.py           generated, committed: what users run and what PyPI ships
tests/rules/<RULE-ID>/{positive,negative}/   one small project per case
```

The brief named `dist/breakpoint_scan.py` as the build output. This ADR keeps the root path instead: the README's
`python breakpoint_scan.py`, raw downloads of the file, `pyproject.toml` (`py-modules = ["breakpoint_scan"]`) and the
release check (`__version__` read from the root file) all use it. Building into `dist/` would need a second copy or
would break all four.

Dependencies point one way: `core` ← `engines` ← `rules` ← `scanner` ← `report` ← `cli`. No module imports a
higher layer.

### How the scanner class splits

Each rule domain becomes a mixin class holding its `check_*` methods unchanged (`self.add`, `self.text`,
`self.routes` keep working). `core/scanner.py` holds the skeleton: `__init__`, `rel`, `add`, `is_test`, `push`,
`phase`, `gave_up`, `guarded`, `run_static`. `breakpoint/scanner.py` composes
`class Scanner(<rule mixins>, ScannerBase)`. Moving a method changes where it is defined, not what it does.
Splitting the oversized methods (`check_python` is 584 lines) into functions happens in the PR that moves them, with
the same gates.

**Amendment 2.** Mixins are an interim step. Each rule module registers its own rules: their metadata and the checks
that report them (see "The registry" below), so `RULES` is assembled from the modules, not maintained by hand in one
place. Follow-up: [ADR 0002](0002-rule-functions.md), after the split, converts the mixin methods into rule functions
that take a context object. That is what genuinely meets criterion 8 (adding a rule touches at most two files).

### Module map

Every function, class and `Scanner` method has one home. Each module sits at or under 600 lines. A module the
estimate puts over 600 is split in its PR, and the map is updated there. Measured on today's code (functions and
methods only, constants not counted), the largest are `rules/python.py` at 598 lines, `rules/auth.py` at 363,
`engines/javascript.py` at 325 and `rules/python_ml.py` at 315. `rules/python.py` will pass 600 with its constants,
so its PR splits `check_python` (584 lines on its own). Constants (about 250 regexes and tables)
move with their only user. A constant used by several modules goes to the lowest layer that uses it.

| Module | Contents |
|---|---|
| `core/model.py` | `SEVERITIES`, `RANK`, `Finding`, `Route`, `Rule` |
| `core/files.py` | `SKIP_DIRS`, `BINARY_EXT`, `LOCK_NAMES`, extension sets, test/generated markers, `is_test`, `is_generated`, `git_env`, `git_out`, `git_tree_holds`, `off_limits`, `real_dir`, `list_files`, `read_source`, size limits |
| `core/budget.py` | `FILE_BUDGET`, `PASS_BUDGET`, `WATCHED`, `OverBudget`, `out_of_time`, `arm`, `watch`, `Sources`, `scan_one` |
| `core/config.py` | `CONFIG_KEYS`, `rule_ids`, `load_config` |
| `core/diff.py` | `changed_lines`, `in_diff`, `write_baseline`, `load_baseline` |
| `core/net.py` | `http` |
| `core/scanner.py` | `ScannerBase`: `__init__`, `rel`, `add`, `is_test`, `push`, `phase`, `gave_up`, `guarded`, `run_static` |
| `engines/text.py` | `views`, `brackets`, `first`, `closes`, `split_args`, `parens`, `close_paren`, `snip`, `decode_tags`, `compile_rules`, `TOKEN_RX` |
| `engines/python.py` | `dotted`, `import_aliases`, `qualified`, `py_reads`, `py_assigned`, `py_constant`, `grow`, `sanitized_vars`, `sanitized_sink` |
| `engines/javascript.py` | `js_functions`, `js_inputs`, `js_locals`, `js_rhs`, `js_template`, `js_refs`, `js_bindings`, `js_origin`, `js_name_origin`, `js_pieces`, `js_taint_index`, `js_tainted`, `html_clean_names`, `rel_in_tag`, `floating_then` |
| `engines/go.py` | `go_functions`, `go_inputs`, `go_pieces`, `go_bound_sql`, `go_drop_numeric_args`, `go_top_level`, `go_dynamic`, `go_call_args`, `go_consts`, `go_const_sql`, `splice_sev`, `admin_sql` |
| `engines/routes.py` | `norm_path`, `route_match`, `nseg`, and the route and call extraction now in `Scanner.extract_routes` and `Scanner.extract_calls` (as a mixin) |
| `engines/formats.py` | `load_jsonc`, `as_dict`, `as_list`, `hcl_blocks`, `compose_services`, `exposed_ports` |
| `engines/manifests.py` | `MANIFESTS`, `BAD_MANIFEST`, `parse_manifest`, `read_manifest`, `dep_norm`, `DEP_INDEX`, `dep_index`, `dep_line`, `vkey`, OSV cache (`osv_cache_path`, `osv_cache_load`, `osv_cache_save`, `osv_detail`) |
| `engines/ai.py` | `AI_SYSTEM`, `AI_SCHEMA`, `ai_request`, `ai_review`, `parse_ai_items` |
| `rules/__init__.py` | `RULES`, merged from every domain's entries |
| `rules/secrets.py` | `SECRET_RX`, `PLACEHOLDER`, `looks_random`, `api_key`, `check_secrets` |
| `rules/lines.py` | `JS_RULES`, `GO_RULES`, `RS_RULES`, `ANY_RULES` and the other line tables, `check_lines` |
| `rules/python.py` | `check_python`, `narrowing_assert` |
| `rules/python_tests.py` | `check_python_tests`, `MOCK_NOOP`, `UNITTEST_REMOVED`, `SAME_ASSERTS` |
| `rules/python_ml.py` | `check_python_ml`, `check_llm_output` |
| `rules/javascript.py` | `check_js_multiline`, `check_js_unawaited`, `imported_elsewhere` |
| `rules/js_web.py` | `check_js_html`, `check_js_express`, `check_js_remote_exec` |
| `rules/js_tests.py` | `check_js_tests` |
| `rules/go.py` | `check_go_multiline`, `check_go_clauses`, `check_go_sql_vars`, `drop_go_non_errors` |
| `rules/wrappers.py` | `check_cmd_wrappers`, `wrapper_found`, `py_wrappers`, `go_wrappers`, `js_wrappers` |
| `rules/auth.py` | `auth_elsewhere`, `js_module`, `check_auth_consistency`, `py_handlers`, `ws_finding`, `go_handlers`, `express_handlers`, `js_socket_handlers`, `express_major`, `class_verbs`, `check_py_auth`, `file_level_auth`, `py_some_auth` |
| `rules/api.py` | `check_api` (frontend/backend contract) |
| `rules/deploy.py` | `check_deploy`, `check_pyproject`, `check_package_json` |
| `rules/docker.py` | `check_dockerfile`, `check_compose`, `compose_health_targets` |
| `rules/infra.py` | `K8S_RULES`, `check_k8s`, `check_terraform` |
| `rules/ci.py` | `check_workflow`, `ci_curl_pipe`, `check_jenkins`, `check_gitlab` |
| `rules/agents.py` | `check_agents`, `agent_sev`, `assess_command`, `is_agent_file`, `check_hidden_unicode`, `agent_hidden_text`, and the agent text helpers (`agent_reading`, `joined`, `commands_in`, `routine_command`, `script_target`, `unpinned_launch`, `exfil_matches`) |
| `rules/agent_text.py` | `check_agent_instructions` |
| `rules/agent_config.py` | `check_agent_config` |
| `rules/deps.py` | `check_deps` |
| `rules/probe.py` | `probe` (the `DYN-*` rules) |
| `rules/ai_review.py` | `llm_pass` (the `AI` rule) |
| `report/text.py` | `COLOR`, `RESET` and the colour codes, `disable_color`, `BANNER`, `UNPRINTABLE`, `plain`, `report_text` |
| `report/sarif.py` | `to_sarif` |
| `cli.py` | `main` |

The registry (**Amendment 2**): each rule module declares its rules' metadata as `RULES_<DOMAIN>` next to its check
mixin, `<Domain>Checks`. `rules/__init__.py` holds only the list of domains and builds both `RULES` and the mixin list
`Scanner` is composed from. During the split, a domain's entries leave the central table in `legacy.py` together with
its checks, so that table shrinks to nothing. A new rule in an existing domain then touches its domain module and its
`tests/rules/<RULE-ID>/` folder, and nothing else (`docs/rules.md` is generated).

`rule_ids()` today reads quoted rule-ID strings from its own file. That gives the wrong answer from a package module,
so it becomes `set(RULES)` when `core/config.py` moves. That is the same set: `test_rule_registry` proves it today.
The registry test then checks every rule ID the code passes to `add()` against `RULES`.

### Order of moves, one module or one rule domain per PR

0. **Scaffold.** `breakpoint/` holds the current code verbatim as `breakpoint/legacy.py`. The user-facing docstring and
   `__version__` go to `breakpoint/__init__.py`, and `breakpoint/__main__.py` runs `main`.
   `tools/build_single_file.py` assembles `breakpoint_scan.py` from the package, and a test fails CI when the committed
   file differs from a fresh build. The tests run against both. No code changes. RUF021 is fixed when code reaches its
   final module, not in this verbatim copy.
1. **report and cli** (`report/text.py`, `report/sarif.py`, `cli.py`). They move together because `main()` is
   report's only caller: moving report alone would make `legacy` import from a higher layer.
2. **core**, one module per PR: `model`, `config` (with `rule_ids` = `set(RULES)`), `diff`, `net`, `files`, `budget`,
   `scanner` (`ScannerBase`).
3. **engines**, one module per PR: `text`, `formats`, `python`, `go`, `javascript`, `manifests`, `ai`, `routes`.
4. **rules by domain, smallest first, largest last:** `ai_review`, `deps`, `probe`, `ci`, `infra`, `docker`,
   `deploy`, `api`, `js_tests`, `secrets`, `go`, `wrappers`, `js_web`, `javascript`, `python_tests`, `lines`, `auth`,
   `python_ml`, `agent_config`, `agent_text`, `agents`, `python`. When the last one moves, `legacy.py` is gone and
   `scanner.py` holds only the composition.

`legacy.py` imports only from layers already moved below it. Modules that moved import from lower layers and from
`legacy`. Nothing imports upward, so there is no import cycle at any step.

### The single-file build

`tools/build_single_file.py`, stdlib only:

- Orders the modules topologically by their imports from `breakpoint.*`. A cycle is an error.
- Writes the shebang, then the header (**Amendment 1**) `# GENERATED by tools/build_single_file.py. Edit breakpoint/
  instead.`, then the package docstring, every standard-library import (deduplicated and sorted),
  `__version__`, then each module's body in that order under a `# --- breakpoint/<path> ---` marker, then
  `if __name__ == "__main__": sys.exit(main())`.
- Removes the `from breakpoint.<path> import name, ...` lines, because every name ends up in one namespace.
- Fails the build when:
  - a top-level name is defined in two modules;
  - a module imports the package in any other form (`import breakpoint.x`, aliases or relative imports), since
    removing those lines would then be unsafe;
  - the output imports anything outside the standard library.
- With `--check`, compares a fresh build with the committed file. On a difference, the failure message names the
  package file to edit: the module whose `# --- breakpoint/<path> ---` section holds the first differing line
  (**Amendment 1**). `test_single_file_is_built_from_the_package` runs this in the test suite.

### Gates for every move PR

1. Tests on Python 3.11 to 3.14 (CI), run twice (**Amendment 3**):
   - against the built `breakpoint_scan.py`, the artifact users get;
   - against the package (`BREAKPOINT_TARGET=package`: the tests import the package, and the CLI runs as
     `python -m breakpoint`).

   Today some tests override module globals (`FILE_BUDGET`, `PASS_BUDGET`, `http`, `ai_request`), which only works
   while the code is one module. The core step replaces those overrides with injected settings: a settings object
   given to `Scanner` and the functions that need it. Then coverage and mutation testing measure `breakpoint/` itself.
2. Findings identical against `benchmark/baseline_113`, checked with `benchmark/evidence/findings_diff.py`:
   - once for the built file;
   - once for the package (`python -m breakpoint`).

   That second run is the "single-file build findings identical" gate.
3. Scan time within 5%:
   - the 32 baseline scans with the built file, total wall time;
   - three runs alternating the PR's base and the PR, alone on the machine, comparing medians.
4. A positive and a negative fixture for every rule in a moved rule domain, in `tests/rules/<RULE-ID>/`.
   - A test scans each folder and checks the rule fires on `positive/` and not on `negative/`.
   - Rules that need a live target or the network (`DYN-*`, `DEP-VULN`, `AI`) use a local stub server or recorded
     responses. That PR documents how.
5. RUF021 fixed in the moved code only.
6. `test_compatibility_contract` and `test_rule_registry` pass, the committed `breakpoint_scan.py` matches a fresh
   build, and the CI wheel check passes.
7. `legacy.py` shrinks in every move PR (**Amendment 3**). `test_legacy_shrinks` fails when `breakpoint/legacy.py` has
   more lines than `LEGACY_CEILING`; each move PR lowers the ceiling to the new size, so the file can't grow back.
   When the split is complete, `legacy.py` is deleted, and the test then checks that it no longer exists.

### Compatibility, locked before any code moves

`test_compatibility_contract` (in this PR):

- `python breakpoint_scan.py scan DIR --json` exits 1 on a HIGH finding and reports it.
- `python breakpoint_scan.py --version` prints `breakpoint <__version__>`.
- `import breakpoint_scan` exposes `__version__`, `main`, `Scanner`, `Finding`, `RULES`, `rule_ids`, and
  `Scanner(path).run_static()` finds the same rule.
- The file imports only the standard library.
- `pyproject.toml` still ships one module with `breakpoint = breakpoint_scan:main`.

The CI job `release-check` also builds the wheel on every PR. It checks that the only code in it is
`breakpoint_scan.py`, installs it in a fresh venv, and runs `breakpoint --version` and `breakpoint scan`.

## Consequences

- Contributors edit `breakpoint/`, never `breakpoint_scan.py`. CI says so when they forget.
- `breakpoint_scan.py` diffs in PRs are generated noise. Reviewers read the package diff.
- About 30 PRs. Each one keeps every gate, so main is releasable after any of them.
- A release (1.2.0) waits until the last move, with no behaviour change.

## Alternatives considered

- **Ship the package on PyPI.** Breaks "installs as one file" and the README's single-file use.
- **Root `breakpoint_scan.py` as a shim importing the package.** Same break: the file alone no longer runs.
- **Build to `dist/`.** Needs a second committed copy for the README and pyproject, or breaks them.
- **Rewrite the checks as plugin objects instead of mixins.** A behaviour risk in every move. Mixins keep each method's
  body unchanged; a plugin interface can come later, from measured need.
