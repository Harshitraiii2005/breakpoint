# Architecture

breakpoint is a rules-only, stdlib-only static scanner and release gate for Python 3.11+. It ships as one file,
`breakpoint_scan.py`.

This document describes the **target layout** of Phase 1 ([ADR 0001](docs/adr/0001-module-split.md)). The code
lives in the package `breakpoint/`; `breakpoint_scan.py` is generated from it by `tools/build_single_file.py` and
must not be edited by hand. Until the moves are done, most code sits in `breakpoint/legacy.py`. Each move PR
updates the "Status" section.

## Layout

```
breakpoint/                 the source (the package)
  __init__.py               __version__
  core/                     data model, file listing, time budget, config, diff/baseline, HTTP, scanner skeleton
  engines/                  shared analysis: text views, Python AST, JS, Go, routes, config formats, manifests, AI
  rules/                    one module per rule domain: pattern tables, check methods, registry entries
  report/                   text and SARIF output
  scanner.py                class Scanner = the core skeleton + every rule domain (mixins)
  cli.py                    main(): the `breakpoint` command
  __main__.py               python -m breakpoint
tools/build_single_file.py  assembles breakpoint_scan.py from the package
breakpoint_scan.py          generated and committed: what users run and what PyPI ships
tests/rules/<RULE-ID>/      a positive and a negative fixture project per rule
docs/rules.md               generated from the rule registry (tools/rules_doc.py)
```

## Dependencies

Each layer imports only from the layers below it.

```mermaid
flowchart BT
    core["core/<br/>model, files, budget, config, diff, net, ScannerBase"]
    engines["engines/<br/>text, python, javascript, go, routes, formats, manifests, ai"]
    rules["rules/<br/>one module per domain + RULES registry"]
    scanner["scanner.py<br/>Scanner = rule mixins + ScannerBase"]
    report["report/<br/>text, SARIF"]
    cli["cli.py<br/>main()"]
    single["breakpoint_scan.py<br/>(generated single file)"]
    engines --> core
    rules --> engines
    rules --> core
    scanner --> rules
    report --> core
    cli --> scanner
    cli --> report
    single -. "tools/build_single_file.py" .- cli
```

## How a scan runs

1. `cli.main()` parses arguments and loads `.breakpoint.toml` (`core/config.py`).
2. `Scanner.run_static()` (`core/scanner.py`) lists the files: `git ls-files` when the folder is the work tree, with
   the folder's program-running git settings overridden (`core/files.py`). It reads each file once.
3. Per-file checks run in a process pool. Each file gets its own CPU-time budget (`core/budget.py`), so a pathological
   file is reported and left out rather than stalling the scan.
4. Whole-project checks run next: routes and the frontend/backend contract, auth, deployment, CI, agent files and
   dependencies.
5. Every finding goes through `Scanner.add()`, which drops duplicates, honours inline `breakpoint-ignore` comments
   (not with `--untrusted`) and fingerprints the finding. The CLI then applies the config: `disable`, `severity`
   overrides, `min_severity` and the baseline.
6. `report/` prints text or SARIF, or the CLI writes JSON. The exit code is the release gate: 0 pass, 1 a finding at
   or above `--fail-on` (default HIGH), 2 a usage or config error.

## Rules

Every rule has one entry in the registry: ID, highest severity, CWE, description and fix. `docs/rules.md` is
generated from it, and `test_rule_registry` keeps the registry, the code and the doc in step. After the split, each
rule module registers its own rules (metadata and checks), and `RULES` is assembled from the modules. Rule checks are
becoming registered functions taking a context object ([ADR 0002](docs/adr/0002-rule-functions.md), accepted):
`ci`, `infra` and `docker` are converted; the rest are still mixin methods on `Scanner`, run through
`rules/legacy_passes.py`.

## Compatibility

Locked by `test_compatibility_contract` and the wheel check in CI (ADR 0001):

- `python breakpoint_scan.py scan .`
- `import breakpoint_scan` (`__version__`, `main`, `Scanner`, `Finding`, `RULES`, `rule_ids`)
- `pip install breakpoint-scan` installs one module and the `breakpoint` command.

## Status

| Layer | State |
|---|---|
| package, single-file build | done: `breakpoint/__init__.py` (docstring, `__version__`), `breakpoint/__main__.py` (`python -m breakpoint`), `tools/build_single_file.py`; tests run against both the built file and the package |
| report, cli | moved: `breakpoint/report.py` (text report, SARIF), `breakpoint/cli.py` (`main`) |
| core | moved: `breakpoint/core/` — `model` (severities, styles, `Finding`, `Route`, `Rule`, `plain`), `settings` (`Settings`: budgets and the HTTP function, injected instead of module globals), `budget`, `git`, `files`, `config` (config, `--diff` filter, baseline), `net`; `mypy --strict` clean |
| engines | moved: `breakpoint/engines/` — `text` (blanking, brackets, arguments), `python` (ast helpers), `go`, `javascript` (text-level analysis), `formats` (JSONC, HCL, compose), `manifests` (lockfiles), `routes`; imports only core; `mypy --strict` clean |
| worker pool | `breakpoint/core/pool.py`: `pool_map`, per-file work in processes with a no-progress limit (`Settings.worker_timeout`); a stalled pool ends the scan with `BREAKPOINT-TIMEOUT` |
| rules base | `breakpoint/rules/base.py`: `ScanBase` (a scan's state, `add`, `push`, `rel`, `gave_up`, `guarded`) and `is_test`; typed for `mypy --strict`. Domains not yet converted subclass it as mixins; `Scanner` combines them |
| `ai_review` | `breakpoint/rules/ai_review.py`: `AiReviewChecks.llm_pass` and `RULES_AI_REVIEW` (the `AI` rule); its request and answer parsing in `breakpoint/engines/ai.py` |
| `deps` | `breakpoint/rules/deps.py`: `DepsChecks.check_deps` and `RULES_DEPS` (`DEP-VULN`); the OSV cache and advisory reading in `breakpoint/engines/manifests.py` |
| `probe` | `breakpoint/rules/probe.py`: `ProbeChecks.probe` (`--url`, `--fuzz`) and `RULES_PROBE` (the `DYN-*` rules and `BREAKPOINT-PROBE-CAPPED`) |
| `ci` | `breakpoint/rules/ci.py`: registered file checks (ADR 0002) `check_workflow`, `check_jenkins`, `check_gitlab`, `ci_curl_pipe` for the deploy kinds `workflow`, `jenkins`, `gitlab`, `ci-other`, and `RULES_CI` (the `GHA-*`, `JENKINS-*`, `GITLAB-*` rules and `CI-CURL-PIPE`) |
| `infra` | `breakpoint/rules/infra.py`: registered file checks `check_k8s`, `check_terraform` (kinds `k8s`, `terraform`) and `RULES_INFRA` (the `K8S-*` and `TF-*` rules) |
| `docker` | `breakpoint/rules/docker.py`: registered file checks `check_dockerfile`, `check_compose` (kinds `dockerfile`, `compose`), the fact `compose_health`, and `RULES_DOCKER` (the `DOCKER-*` and `COMPOSE-*` rules) |
| rule domains | the rest still in `breakpoint/legacy.py` (5,528 lines; `test_legacy_shrinks` holds the ceiling). `RULES` there is its own table merged with each moved domain's `RULES_<DOMAIN>` |
| rule fixtures | `tests/rules/<RULE>/{positive,negative}/`, run by `test_rule_fixtures`; a `base/` + `head/` pair is scanned with `--diff HEAD`; for live-probe rules a `server.json` records how the app at `--url` answers |
