# ADR 0002: Rules as registered functions taking a context

- **Status:** accepted, 2026-12-25, with the maintainer's three decisions and five amendments (see "Decisions" at
  the end). It was recorded as a follow-up to ADR 0001 by amendment 2 (2026-12-22), and was brought forward because
  every domain moved as a mixin would otherwise have to be converted a second time.
- **Scope:** the shape every rule takes from now on, the engine that runs rules, and how the domains already moved as
  mixins convert. No code changes until this ADR is accepted.

## Context

These figures were measured on branch `move-docker` (99de24e): main plus the open infra and docker moves.

- **Registry:** 197 rules. 62 now live in their domain modules, and 135 are still in `breakpoint/legacy.py` (5,528
  lines, 47 `Scanner` methods).
- **Mixins:** the moved domains are mixin classes on `Scanner`. Their sizes and the scanner state each reads:

  | Module | Lines | What it reads from `self` besides `add` |
  |---|---|---|
  | `rules/ci.py` | 380 | nothing |
  | `rules/infra.py` | 383 | nothing |
  | `rules/docker.py` | 339 | `text` (get, budgeted), `root`, `rel`, `is_test`, `compose_health` |
  | `rules/deps.py` | 142 | `settings`, `stats`, `phase`, `files` |
  | `rules/probe.py` | 222 | `settings`, `stats`, `phase`, `routes` |
  | `rules/ai_review.py` | 55 | `settings`, `text`, `rel`, `is_test`, `phase` |

- **Phases:** a scan runs in fixed phases, in `legacy.py`'s `Scanner.run`:
  1. **Index:** list and read the files; secrets checks on files too big for code checks.
  2. **Per-file:** `scan_one`, in worker processes. It runs the secrets and hidden-Unicode checks, then the Python,
     line, JavaScript-multiline and Go-multiline checks, chosen by file suffix.
  3. **Project passes, in this order:**
     - `check_js_unawaited`;
     - `drop_go_non_errors`, a filter that removes findings;
     - `check_cmd_wrappers`;
     - `extract_routes`, which computes facts other checks read;
     - `check_auth_consistency`;
     - `extract_calls`, which also computes facts;
     - `check_api`;
     - `check_deploy`: an if/elif chain on the file name sends each file to at most one of the CI, docker, infra and
       env checks;
     - `check_agents`.
  4. **Opt-in passes** started by the CLI: `probe` (`--url`), `check_deps` (`--deps`), `llm_pass` (`--llm`).
- **Order matters:** `findings_diff.py`, which backs the "findings identical" gate, compares each scan's findings as
  an ordered list. The CLI's sort by severity, file and line is stable, so findings that tie keep the order they were
  emitted in. Emission order is therefore part of the output, and any conversion must keep it.
- **Criterion 8 isn't met:** a new rule edits its domain module and its fixture folder, which is the target. But a
  new domain also edits `legacy.py` in three places (an import, the `Scanner` bases and the `RULES` union) and the
  dispatch chain.

## Decision

### 1. A rule module declares metadata and checks, nothing else

Each module in `breakpoint/rules/` holds:
- `RULES_<DOMAIN>`, the metadata exactly as today (`Rule(severity, cwe, description, fix)`);
- check functions, each registered with a decorator that names the rule IDs it may emit;
- plain helper functions.

There are no classes and no access to scanner internals.

```python
from breakpoint.rules.registry import file_check, project_check

@file_check(kind="terraform", emits={"TF-OPEN-INGRESS", "TF-PUBLIC-BUCKET", ...})
def check_terraform(ctx: FileContext) -> None:
    code = strip_comments(ctx.src)
    for line, exposed in aws_ingress(code):
        ctx.add("MEDIUM", "TF-OPEN-INGRESS", line, f"Ingress from the whole internet to {exposed}", "...")
```

### 2. Five kinds of registered function

| Kind | Signature | Runs | Today's equivalent |
|---|---|---|---|
| `file_check(kind=…)` | `(ctx: FileContext) -> None` | once per file of that kind: in the worker phase (`kind` from the suffix: `python`, `code`, `js`, `go`, `any`; no project access) or in the deploy phase (`kind` from the deploy classifier; project access through `ctx.project`) | `check_python`, `check_lines`, `check_terraform`, … |
| `project_check(phase=…, needs=…)` | `(ctx: ProjectContext) -> None` | once per scan, in its phase | `check_auth_consistency`, `check_api`, `check_agents`, … |
| `fact(name)` | `(ctx: ProjectContext) -> T` | once, before the first check that `needs` it; the value is cached | `extract_routes`, `extract_calls`, `compose_health_targets`, `workspace_pkgs` |
| `finding_filter(phase=…)` | `(ctx: ProjectContext, findings) -> findings` | between phases | `drop_go_non_errors` |
| `project_check(…, when=flag)` | as `project_check` | only when its CLI flag is set | `probe`, `check_deps`, `llm_pass` |

### 3. Two contexts, read-only views of the scan

The scanner keeps its state, and checks see it only through these views.

- **`FileContext`:**
  - attributes `path`, `rel`, `src`, `settings`;
  - `lines()`, `is_test()` and `generated()`;
  - `add(severity, rule_id, line, message, fix="")`;
  - `project`: the scan's `ProjectContext`, in the deploy phase only.
- **`ProjectContext`:**
  - `root`, `files`, `settings`;
  - `names`: the base names of every file the index listed, including those it doesn't read (off-limits, binary,
    lockfiles). Deploy checks use it to ask whether the repository has a file such as `.gitlab-ci.yml` or a
    `Jenkinsfile`;
  - `text`, a read-only `Sources` with `get` and `budgeted`;
  - `fact(name)`, `rel(p)`, `is_test(p)` and `phase(label)`;
  - `add(severity, rule_id, path, line, message, fix="")`.

**One context per file.** The engine builds one `FileContext` per file and passes that same object to every check
of the file's kind. `lines()` is computed once and shared.

**Project access by phase:**
- **Worker phase:** file checks run in worker processes and have no project access. There `ctx.project` raises, and
  a test asserts it. They see only the file and the settings, as `scan_one` does today.
- **Deploy phase:** file checks run in the main process after the project phases before them. There `ctx.project`
  is the scan's `ProjectContext`. Docker reads `ctx.project.fact("compose_health")` and finds the compose base file
  with `ctx.project.text.get(...)`. A fact a deploy check uses is computed before the first deploy file is
  dispatched, as `check_deploy` computes `compose_health` today.

`add` also refuses a rule ID that the registering check didn't declare in `emits` (a test catches that in CI), and
the existing check that a rule's severity is at least as high as any the code gives it stays.

### 4. Registration and discovery need no edit outside the module

Registration happens when the module is imported.
- **Package mode:** `breakpoint/rules/__init__.py` imports every module in the folder, sorted by name (`pkgutil`).
- **Built file:** `tools/build_single_file.py` already includes every module. It will put the rule modules in the
  same sorted order.

`RULES` becomes the union of every module's `RULES_<DOMAIN>`, built by the registry, not written out by hand.

### 5. File kinds come from one classifier

The deploy phase's if/elif chain moves to `core/files.py` as `deploy_kind(rel, name, src)`: the same tests in the
same order, first match wins. It returns one kind per file, so a Dockerfile is never also checked as Kubernetes.

- **A new rule for an existing kind** needs no classifier change.
- **A new file kind** (a new domain) adds one branch there. That is the one case where a second non-rule file
  changes, and it is a new domain, not a new rule.

### 6. Order is kept by the walk, not by numbers

The engine runs:
1. the index phase;
2. the per-file phase;
3. the filters;
4. the project phases in today's order (`js`, `go-filter`, `wrappers`, `routes`, `auth`, `calls`, `api`, `deploy`,
   `agents`);
5. the opt-in passes.

- **File checks:** they keep today's order because the engine walks files in today's order. Each file is dispatched
  to the checks of its one kind: a suffix kind in the worker phase, or the single `deploy_kind` in the deploy phase.
  Within a kind, checks run in declaration order.
- **Project checks:** they run in phase order.
- **No `order=` parameter:** an explicit order is added only where a test proves one is needed.

**The index phase's oversized-file check.** A file over `CODE_LIMIT` (1 MB) gets only the secrets check today, run
by the scanner during indexing, in the main process and under the file budget. That stays in the engine's index
phase. The secrets module's file check is registered with `oversized=True`, the only check with that flag, and the
index phase runs the flagged checks on oversized files exactly where it runs `check_secrets` today. Those files are
then dropped from the text, as now.

### 7. Scanner becomes the engine

`Scanner.run` keeps indexing, budgets, worker processes, timeouts and `BREAKPOINT-*` reporting. It drives the
registry instead of calling methods by name.
- **Workers:** a worker process imports the rule modules, which rebuilds the registry there. Check functions are
  module-level, so nothing new has to be pickled. The engine pull request is therefore tested in both modes: the
  built file, where every module sits in one namespace, and the package, where the worker imports
  `breakpoint.rules.*`. Its tests include a scan with worker processes (`-j 2`) in each.
- **Legacy code:** while code is still in `legacy.py`, its passes register as project checks or file checks that call
  the old methods. Behaviour doesn't change, and each remaining domain moves once, straight into the new shape.

## Criterion 8 under this ADR

A new rule is a new function in an existing rule module (or a new module) plus its `tests/rules/<RULE-ID>/` folder.
Nothing else is hand-edited.

Two generated files still change: `docs/rules.md` and `breakpoint_scan.py`. Both are committed today, and CI checks
that both are current. The maintainer chose (A) (see "Decisions"):

- **(A) Count hand-edited files only.** Keep committing both generated files; the proof test asserts that only the
  module, the fixture folder and the two generated files changed.
- **(B) Stop committing them.** CI and packaging would build them instead. This would change the `timing` job (it
  times main's committed built file), the release build and what users see in the repository.

**Proof for the scoreboard, under either choice:** a test copies the repository to a temporary folder and adds a
sample rule: one module with one registered check, and one fixture folder. It then rebuilds, runs `test_rule_fixtures`
in both modes and checks `git status` for exactly the expected paths. Row 8 flips when that test is in CI.

## How the domains already moved convert

Each conversion is one pull request with the usual gates:
- findings identical to `benchmark/BASELINE`, in order;
- `timing` within 5%;
- `complexity` not above main;
- a positive and a negative fixture for every rule;
- an old-against-new differential on the corpus plus mutated inputs, like `infra_differential.py` and
  `docker_differential.py`.

| Domain | What changes | Main risk | Estimate |
|---|---|---|---|
| engine (first) | `core/context.py` (the two contexts), `rules/registry.py` (decorators, registry, `emits` check), `deploy_kind` in `core/files.py`, `Scanner.run` driving the registry with every remaining legacy pass wrapped and no rule logic changed, build-tool ordering, the criterion-8 proof test | Order and scan time: the per-file classifier is computed once per file, and registry iteration is small next to the regexes | the largest PR: about 400–600 lines plus tests |
| `ci` | 4 entry methods become `file_check`s for kinds `workflow`, `jenkins`, `gitlab` and `ci-other`. The 7 helper methods become functions taking `ctx`. Reads no state besides `add`. | Low: the method bodies are already at complexity 8 or less. A differential script needs writing, as none exists for ci. | about 380 lines touched, mostly `self.` → `ctx.`; about an hour of work plus CI |
| `infra` | `check_k8s` and `check_terraform` become `file_check`s; the 5 Terraform helper methods take `ctx`. Reads no state besides `add`. | Low; the differential exists | about 380 lines touched; under an hour plus CI |
| `docker` | `check_dockerfile` and `check_compose` become deploy-phase `file_check`s. `compose_health_targets` becomes `fact("compose_health")`. `rel` and `is_test` come from the `FileContext`, and `text`, `root` and the fact from `ctx.project`. | Medium: the fact must be computed before the first Dockerfile, as `check_deploy` does today. The compose base-file lookup reads `ctx.text`. | about 340 lines touched; one to two hours plus CI |
| `deps`, `probe`, `ai_review` | Opt-in `project_check`s; probe reads `fact("routes")` | Low to medium: they need `phase` and `stats` on the context | about 420 lines together; one pull request each |

These are my estimates of the work, not measurements. Each pull request also waits for CI, whose `timing` job has
taken 33–56 minutes per run so far. The 135 rules still in `legacy.py` then move once, straight into this shape, so no
domain is converted twice.

## Consequences

- **Domain moves pause** after the docker move. The engine pull request comes next, then the conversions.
- **Isolated tests:** a check can be tested alone with a small `FileContext` or `ProjectContext`, which also helps
  mutation testing (criterion 6).
- **Mixins go away:** the three new mixins (ci, infra, docker) and the three older ones (deps, probe, ai_review)
  disappear. ADR 0001's module list stays; only the shape inside each module changes.

## Decisions (maintainer, 2026-12-25)

1. **Criterion 8: option (A).** `breakpoint_scan.py` and `docs/rules.md` stay committed. The proof test allows exactly
   the rule module, the fixture folder and those two generated files.
2. **Engine pull request with the legacy passes wrapped: approved**, on condition that it changes no rule logic.
   Whole-scan findings must be identical to `benchmark/BASELINE` in order, in both modes, and `timing` within 5%.
3. **Findings stay compared in order.** There is no `order=` parameter: file checks keep today's order by walking
   files in today's order and dispatching by the single kind, and project checks are ordered by phase. An explicit
   order is added only where a test proves it's needed.

Amendments made before acceptance:
- **Project state for deploy-phase file checks:** they reach it through `FileContext.project` (section 3). Worker-phase
  file checks have no project access.
- **`names`:** defined in `ProjectContext`.
- **The oversized-file secrets check:** it stays in the index phase (section 6).
- **Contexts:** one context object per file, shared by its checks (section 3).
- **Testing the engine:** the engine pull request is tested in both modes, with worker processes (section 7).

**Pull request order:** #37 (infra), then the docker move, then the ruff cleanup, then this ADR, then the engine.
After that come the ci, infra and docker conversions, then deps, probe and ai_review. The CI test that checks rules
against the advisory corpus (non-negotiable 4) is a separate small pull request.
