# B023 review (ruff: function definition does not bind loop variable), read-only

16 findings in 6 inner functions, on main ae35b75 (scanner sha256 8368a445…; line numbers are from that version).
Late binding is a bug only if the inner function runs after its loop has moved on: stored, returned, or called
lazily later. For each function, every reference was listed with `ast` (call site, enclosing loop, inside a lambda or
generator) and read.

| Inner function (def line) | Findings (variable) | Where it is called | Verdict |
|---|---|---|---|
| `reply` (2312), in `check_llm_output` | 2314 `tainted` | 2323, 2340: the same iteration of the per-scope loop | not a bug. It reads `tainted` live on purpose: the set grows as taint spreads within the scope |
| `visit` (2879), in `py_wrappers` | 2892 `here`, `names`; 2898 `p` | 2901 (and recursively 2882, 2887, 2900): the same iteration of the per-file loop | not a bug |
| `last_fixed` (3003), in `js_wrappers` | 3004 `strs`, `scope` ×2, `m` | 3008, inside `constant`, which `all()` consumes at once | not a bug |
| `constant` (3007), in `js_wrappers` | 3008 `params`, `local`, `top` | 3011 inside `any()`, and recursively at 3009; consumed in the same iteration of the per-match loop | not a bug |
| `prefix` (3229), in `extract_routes` | 3230, 3232 `parent`; 3235 `prefix` | 3240: the same iteration of the per-file loop (Go branch); `parent` is rebuilt for each file before the def | not a bug |
| `setting` (3604), in `check_deploy` | 3605 `no_comments`; 3606 `code` | 3607, 3609, 3612, 3615: the same iteration of the per-file loop | not a bug |

**Result: 0 of 16 are real late-binding bugs; no reproducing test, no fix PR.**

Smell, not a bug: in `extract_routes` the name `prefix` is also a string variable in the Python (FastAPI) and Express
branches of the same loop. Only one branch runs per file, and each binds `prefix` before using it. Rename it when
`extract_routes` moves in Phase 1.

B023 stays in the ruff count (16) until the refactor binds these values explicitly or moves the helpers out of the
loops. Silencing it now would hide the warning without changing anything.
