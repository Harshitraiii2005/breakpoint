# Quality log: recall 4 → 10, maintainability 5 → 10

Read this first when resuming. Every number names the commit, the scanner sha256 and the evidence file it came from.

**Current phase:** 1 (maintainability), measuring the baseline; no code changes yet. Phase 0 done: every release-safety gate passes, including the live tag test.

## Scoreboard

| Metric | Target | Measured | Commit | Evidence |
|---|---|---|---|---|
| A. Real-vulnerability recall (score) | 10/10 | not measured yet (4/10 is the starting estimate in the brief) | – | – |
| B. Maintainability (score) | 10/10 | not measured yet (5/10 is the starting estimate in the brief) | – | – |
| Release check refuses an unplanned tag (unit) | fails | fails: v1.1.2 refused (not planned, wrong `__version__`) | 0632756 | `test_release_check_refuses_unplanned_tags`; `benchmark/evidence/q0_tests.txt` |
| Release check refuses an unplanned tag (live, in CI, before upload) | fails before any upload | **pass**: tag v0.0.0 → `release-check` failed (not `__version__`, not in RELEASES_PLANNED.md), `publish` skipped, 0 approval requests, 0 deployments to `pypi`; run https://github.com/Harshitraiii2005/breakpoint/actions/runs/50873138890 | 1d42773 | `benchmark/evidence/q0_release_gate_live.txt` |
| `pypi` environment | maintainer approval required; `v*` tags only | required reviewer Harshitraiii2005; deployment policy `v*` (tag) | settings, 2026-12-22 | `benchmark/evidence/q0_github_settings.txt` |
| Tests | 100% on 3.11, 3.12, 3.13 | 83 of 83 on each | b206c0b | `benchmark/evidence/q0_tests.txt` |
| Rulesets | main: PR + passing checks, no force-push or deletion, no reviewers; tags `v*`: no deletion or update | both active, no bypass actors | GitHub settings | `benchmark/evidence/q0_rulesets.json.txt` |
| Branches | main only; merged head branches deleted automatically | main only; historical-recall, precision-1.1.1, precision-1.1.2, agent-files, release-safety deleted after an ancestor check; `delete_branch_on_merge` on | 1d42773 | same |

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
- **Rulesets have no bypass actors**: the maintainer's own pushes to main go through pull requests too.

## Open issues

- `release-check` runs only on tags; as a required check on pull requests it is skipped, which GitHub counts as passing. It guards tags, not PRs.
- 1.1.2 is not yanked on PyPI and the GHSA advisory is not published (checked 2026-12-22): both are the maintainer's actions.
