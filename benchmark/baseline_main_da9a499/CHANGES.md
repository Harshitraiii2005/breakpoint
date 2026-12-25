# Changes since baseline_113

Every findings or exit-code delta between `baseline_113` (1.1.3) and this baseline, with the PR that approved it.
Measured with `benchmark/evidence/findings_diff.py benchmark/baseline_113 benchmark/baseline_main_da9a499`: 30 of
32 scans are identical, and 2 differ.

| PR | Scan | Exit | Findings | Delta |
|---|---|---|---|---|
| #26 (`--untrusted` coverage) | all 32 | unchanged | unchanged | none. `hostile_untrusted` was already exit 1 (7,716 CRITICAL/HIGH findings). Its newly counted incomplete files (156 long-line notes, `306/AGENTS.md`) change the incomplete set, not the findings or the exit code. |
| #27 (`BREAKPOINT-CAPPED`) | `hostile_default` | 1 → 1 | 85,123 → 85,130 | +7 `BREAKPOINT-CAPPED` INFO, 0 removed, stats unchanged |
| #27 (`BREAKPOINT-CAPPED`) | `hostile_untrusted` | 1 → 1 | 85,123 → 85,130 | the same +7, 0 removed, stats unchanged |

The 7 added findings, in both hostile scans:

| File | Cap |
|---|---|
| `011/use.js` | 500 |
| `012/use2.js` | 500 |
| `013/routes.js` | 500 |
| `022/j0.js` | 500 |
| `078/j28.js` | 500 |
| `080/j29.js` | 500 |
| `296/a.vue` | 3000 |

Each one says "a check stopped after its first N matches in this file", with line 0. Totals: 182,890 → 182,904 findings.
