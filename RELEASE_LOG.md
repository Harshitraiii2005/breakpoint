# Release log: 1.1.2 and 1.1.3

Working memory of this release round, updated after every step. Every number names its evidence file.

**Current phase:** B (build 1.1.3)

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

- C1: `use2.js` takes over 40 s (1.1.1 and 1.1.2). To be fixed in 1.1.3.
