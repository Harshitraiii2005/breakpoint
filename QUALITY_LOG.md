# Quality log: recall 4 → 10, maintainability 5 → 10

Read this first when resuming. Every number names the commit, the scanner sha256 and the evidence file it came from.

**Current phase:** 0 (release safety). Built on branch `release-safety`; the live-tag gate test waits for the maintainer's approval to push a test tag. Phases 1 and 2 not started.

## Scoreboard

| Metric | Target | Measured | Commit | Evidence |
|---|---|---|---|---|
| A. Real-vulnerability recall (score) | 10/10 | not measured yet (4/10 is the starting estimate in the brief) | – | – |
| B. Maintainability (score) | 10/10 | not measured yet (5/10 is the starting estimate in the brief) | – | – |
| Release check refuses an unplanned tag (unit) | fails | fails: v1.1.2 refused (not planned, wrong `__version__`) | 0632756 | `test_release_check_refuses_unplanned_tags`; `benchmark/evidence/q0_tests.txt` |
| Release check refuses an unplanned tag (live, in CI, before upload) | fails before any upload | not run: needs a test tag, which needs the maintainer's written approval | – | – |
| `pypi` environment | maintainer approval required; `v*` tags only | required reviewer Harshitraiii2005; deployment policy `v*` (tag) | settings, 2026-12-22 | `benchmark/evidence/q0_github_settings.txt` |
| Tests | 100% on 3.11, 3.12, 3.13 | 83 of 83 on each | b206c0b | `benchmark/evidence/q0_tests.txt` |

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
- **SECURITY.md response times (7 days to acknowledge, 30 days to fix CRITICAL/HIGH) are proposed defaults**: they commit the maintainer, who must confirm them.

## Open issues

- The live gate ("a test tag not in RELEASES_PLANNED.md fails CI before any upload") needs a pushed test tag. Tags need written approval, and tags are never deleted, so the test tag would stay in the repository.
- `main` has no branch protection; anyone with push access can change `RELEASES_PLANNED.md` and the workflow. With a single maintainer this is the maintainer's own control; adding protection is a maintainer decision.
