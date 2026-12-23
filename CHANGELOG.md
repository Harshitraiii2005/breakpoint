# Changelog

## Unreleased

### Changed

- A scan that stops early because its worker processes stopped responding (no file finished for 900 s) now reports `BREAKPOINT-TIMEOUT` with the number of files not analyzed, says the result is incomplete, and **exits 1 regardless of `--fail-on`**. `--allow-incomplete` opts out: the exit code then follows the findings alone. Before, a stuck worker could hang the scan.
- With `--untrusted`, a scan **exits 1 if any file was not fully checked** (`BREAKPOINT-FILE-ERROR`, a per-file `BREAKPOINT-TIMEOUT`, or the scan stopping early), regardless of `--fail-on` and of any config: a hostile repo could otherwise crash or stall a check to get past the gate. `--allow-incomplete` opts out. Default mode is unchanged.
- With `--untrusted`, a **source file the code checks skipped also counts as not fully checked (exit 1)**: a file with a source-code extension that is over the 1 MB limit, a minified bundle (`*.min.js`) over it, or a source file with binary content (`BREAKPOINT-SKIPPED`). Images, fonts, archives and other non-source files don't count, nor do links out of the repo. Without this, padding a file past 1 MB hid its code from every check but secrets. `--allow-incomplete` opts out; default mode is unchanged.
- With `--untrusted`, **more skipped files count as not fully checked (exit 1)**: an agent file (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, MCP and agent settings, whatever its extension) or a config file (CI workflows, Dockerfile, compose, Kubernetes YAML, Terraform) skipped for size or binary content, and lines over 5,000 characters skipped by the line rules in JS/TS, Go, Rust, Java, Ruby and PHP (in Python only when the file did not parse, since its AST checks cover the rest). `--allow-incomplete` opts out; default mode is unchanged.
- With `--untrusted`, a "generated, do not edit" header or a generated-code file name no longer turns off the code rules: the scanned repo could put one on any file. Default mode is unchanged.
- The obfuscation check on a script that an agent hook or task runs now reads the whole script up to 1 MB, not its first 256 KB, in every mode (over 1 MB was already CRITICAL). Its long-run patterns now start only at the beginning of a run, so a worst-case 1 MB script takes about 1 s to check.
- New `BREAKPOINT-CAPPED` (INFO): a check stopped at its match limit in a file (500 routes or sinks, 20 socket handlers, 3,000 assignments in the JS sanitizer pass, and a few others). Before, the matches past the limit were dropped without a word. With `--untrusted` it counts as not fully checked (exit 1); `--allow-incomplete` opts out.

## 1.1.3 (2026-12-21)

Checks for the files AI coding agents load on their own, and a scanner that a hostile repo will find much harder to turn against you. Every number below comes from `benchmark/REPORT.md` (1.1.3 section) and the evidence files it names. All of it is post-hoc: no unseen repos were scanned for this release.

**Security fix for 1.0.x and 1.1.2 (every version on PyPI before 1.1.3: 1.0.0–1.0.4, 1.0.6–1.0.8, 1.1.2).** When the scanned folder arrives with its own `.git` directory (a zip or tarball of a repository, a copied or shared folder, a CI artifact, a container image) and its `.git/config` names a program, breakpoint's git calls ran it: `core.fsmonitor` in every scan, a filter or textconv driver with `--diff` (each version tested, `benchmark/evidence/v113_advisory_repro.txt` and `v113_advisory_repro_112.txt`). A fresh `git clone` is not affected, because cloning never copies `.git/config`. 1.1.3 runs git with every program-running setting overridden, including filters pulled in by `include.path`. Until you upgrade, scan a fresh clone or delete the received `.git` first. 1.0.5, 1.1.0 and 1.1.1 were never published; 1.1.2 was published on 2026-12-21 by mistake and is affected.
Also fixed (low): a `.git` file or `core.worktree` pointing at another folder made git list that folder's files, and their names (never their content) appeared in findings; git's file list is now used only for files that are in the scanned folder.

- New: checks for the files AI coding agents load on their own (Claude Code, Codex, Gemini CLI, Cursor, Copilot, Windsurf, Cline and others): `AGENTS.md`, `CLAUDE.md` and `GEMINI.md` at any depth, `.cursor/rules`, `.cursorrules`, Copilot instruction and prompt files, agent skills and commands, `.claude`/`.gemini` settings, `.vscode/tasks.json` and `settings.json`, MCP configs, `.codex/config.toml`, and user-level configs in dotfiles repos (`.claude.json`, `.config/Code/User/`, `.codeium/windsurf/`). JSON with comments and trailing commas is read.
  - **AI Hulud** (AIR Security, 10 Dec 2026): `AGENT-HOOK-EXEC`, `AGENT-AUTORUN-TASK` and `AGENT-INSTRUCTION-EXEC` are CRITICAL when a hook, folder-open task or instruction runs a script over 1 MB or downloads code and runs it, and HIGH when the script is obfuscated, is a small loader that fetches code and evaluates it, or the hook reaches the network. This holds through `npm run`/`npm install` scripts, `node file` without an extension, chained commands and per-OS task commands. `AGENT-LOADER-SUSPECT` (HIGH): a 1 MB+ script in `.github/`. `AGENT-KNOWN-IOC` (CRITICAL): the campaign's published indicators.
  - **Hidden text** (`AGENT-HIDDEN-TEXT`): invisible Unicode tag characters (CRITICAL, decoded into the finding), variation-selector smuggling and bidi controls (HIGH), zero-width characters, HTML comments that ask for a command, and CSS-hidden HTML (MEDIUM). Hiding an instruction in an HTML comment raises it one level.
  - **Instructions:** `AGENT-SELF-REPLICATION` (CRITICAL), `AGENT-PROMPT-INJECTION` (HIGH), `AGENT-EXFILTRATION` (HIGH), `AGENT-INSTRUCTION-EXEC` (HIGH: a script, `curl | sh` or base64 piped to a shell, before every task; MEDIUM: other download-and-run), `AGENT-SAFETY-OFF` (MEDIUM). Text is read as the agent reads it: zero-width characters and soft hyphens dropped, Cyrillic, Greek and fullwidth look-alikes read as Latin, a sentence split over lines kept whole.
  - **Settings and MCP:** `AGENT-AUTO-APPROVE`, `AGENT-MCP-EXEC`, `AGENT-MCP-UNPINNED`, `AGENT-MCP-INSECURE`. Plain SessionStart hooks and folder-open tasks are MEDIUM, other hooks LOW, formatter hooks not reported.
  - **`--diff`:** `AGENT-CONFIG-CHANGED` (MEDIUM) lists every added or edited agent file.
- New: `SRC-HIDDEN-UNICODE` (HIGH, LOW in tests) in any text file: tag-character text and bidi controls in code (Trojan Source).
- Hardening against the repo being scanned:
  - Only regular files inside the folder are read. Symlinks out of it, FIFOs and devices are skipped.
  - Control characters in file names and findings are escaped in text output.
  - The summary counts what the repo's own `.breakpoint.toml`, ignore comments and `.gitignore` hide. The verdict says how many findings would block without the repo's config. `--untrusted` ignores all three.
  - No single file can stall or abort a scan. In 1.1.2, 90 of 546 patterns took over 100 ms on 100 KB of crafted text; in 1.1.3 the slowest of 557 takes 405 ms and 4 are over 100 ms. A file over 10 CPU seconds in a pass is `BREAKPOINT-TIMEOUT`, and a check that crashes on a file is `BREAKPOINT-FILE-ERROR` (both MEDIUM). The other files are still checked, and the summary says the result is incomplete. Wrong types in `package.json`, `pyproject.toml` and lockfiles no longer crash a pass. On Windows there is no per-file time budget (no `SIGVTALRM`); only the pattern bounds apply.
- Measured on the final build:
  - 16 public repos with agent files: no CRITICAL or HIGH agent findings; 9 MEDIUM or LOW.
  - `SRC-HIDDEN-UNICODE` and `AGENT-HIDDEN-TEXT` on full clones of ruff, django, fastapi, express and vscode: no findings in 38,029 files.
  - The 28 older benchmark repos: all 12,619 earlier findings unchanged, and one new agent finding (LOW).
  - The 51 advisories: same verdicts as 1.1.2 (11 caught strict, 16 lenient).
  - Planted bugs, the same as frozen 1.1.2 on every set: SEALED 93 of 178, holdout 2 76 of 140, holdout 3 93 of 157, holdout 4 73 of 159; `text-to-html` 34 of 40 and `delete-guard` 21 of 40.
  - Crafted agent-rule evasions: 32 of 33 caught; the remaining one is listed under Known limits in the README.
  - Crafted hostile files: 307, the slowest 1.75 s, none over 2 s, no crashes. `use2.js` (`app.use(` 20,000 times): 180.31 s in 1.1.2, 0.68 s in 1.1.3.
  - Speed, median of 3 alternating runs: django 8.4 s in 1.1.2, 7.9 s in 1.1.3 (CPU 40.1 s, 38.9 s); vscode 166.9 s, 135.6 s (CPU 401.5 s, 359.6 s).

## 1.1.2 (2026-12-17)

Fewer wrong findings from the XSS, SQL and missing-auth rules. No new rules. On the repos used to find these fixes, labelled false positives fell from 89 to 74 and no labelled true positive was lost; that result is post-hoc. On 8 new repos, 27% of the frozen build's blocking findings were right (13 of 48 labelled), against 22% for 1.1.1 (13 of 60); the difference is within the margin of error. Planted-bug recall there: 70 of 179 for both versions on the original bug types, and 83 against 86 of 207 with two new types. See `benchmark/REPORT.md`.

- `JS-XSS-SINK` is now LOW, so it no longer blocks a release by default. On 8 unseen repos none of its 9 labelled findings at MEDIUM and above was right, and the benchmark protocol had fixed this outcome in advance. To get it back: `JS-XSS-SINK = "HIGH"` under `[severity]`.
- `JS-XSS-SINK` follows the value through the file. Markup fixed in the file is not flagged: literals, constants, icon files, counts, the page's own origin, an element's own HTML, escaped values. The message says whether the value comes from outside (the URL, a response, a message, storage) or the file doesn't show where it comes from. A comparison (`innerHTML === x`) is no longer taken for an assignment.
- `JS-XSS-REACT` skips fixed values, translations, and JSON with `<` escaped.
- `JS-SQLI`, `GO-SQLI` and `PY-SQLI` look at where the spliced piece sits. Request input, or anything unknown where a value goes, is CRITICAL. An unknown table, column or clause is MEDIUM. Constants, numbers, quoted or escaped values and `?` lists are not flagged.
- `JS-SQLI` now sees `"... = '" + x + "'"`. The quote inside the string used to hide it.
- `API-NO-AUTH` looks for the check in other files: an auth middleware on the FastAPI or Flask app, `include_router(..., dependencies=[...])`, a controller base class that injects the user, an Express router mounted behind a guard. It reads all middleware of an Express route, not just the first line, and the handler's own body.
- `API-NO-AUTH` is MEDIUM when another route in the file has a guard, LOW when none has. Invitation, set-up and new-password routes are treated as public, and test files are skipped.

## 1.1.1 (2026-12-17)

Fewer false alarms. No new rules. On the 20 repos used to find these fixes, 55 of 111 labelled false positives are gone and no labelled true positive was lost; that result is post-hoc. On 8 new repos it removed 13 findings, all false, and changed neither overall precision nor planted-bug recall. See `benchmark/REPORT.md`.

- `API-NO-AUTH` reads the decorators around a Flask or FastAPI route (`@admins_only`, `@login_optional`, `@staff_member`) and a blueprint's `before_request` check. A route shown in a docstring is no longer taken for code.
- `CONTRACT-*` reads more routers, so fewer existing routes are reported as missing:
  - Go: chained calls (`r.With(mw).POST(...)`, `r.Optional().Group(...)`), chi and fiber sub-routers (`r.Route("/x", func(r chi.Router) {...})`), mounted routers, and a project's own router type.
  - Flask: Flask-RESTX `Resource` classes under a namespace, and `add_resource`.
  - Frontend: a query string glued to a path (`/posts${query}`).
  - A call whose only match was a wildcard against a wildcard is now reported.
- `JS-UNAWAITED` follows the import. A synchronous `useX` from a package is no longer mistaken for an async `useX` defined elsewhere in the repo.
- `GO-IGNORED-ERR` skips values that aren't errors: `strings.Cut`, type assertions, a context's `Get`, and project functions whose last result isn't an `error`.
- `SECRET` skips obviously fake keys in test files, passwords in seed and snapshot data files, and Rust `#[cfg(test)]` modules. A realistic key in a test is still reported.
- `JS-EVAL` no longer fires on another object's `.eval()` (Redis, Angular). `PY-UNSAFE-DESERIALIZE` skips tests. `GO-PANIC` skips `Must*` helpers. `e2e_tests/` and `integration_tests/` count as test folders.
- Faster on a file with thousands of route decorators: 2 s instead of over 30 s.

## 1.1.0 (2026-12-16)

New rules written from 51 published advisories. They start at MEDIUM or LOW, so none of them blocks the default gate. On the 20 benchmark repos the final rules report nothing, so their precision on new code is unknown. They did not raise recall on 50 advisories held out from the rule work: 1 of 13 in scope, the same as 1.0.8. See `benchmark/REPORT.md`.

- `GO-CMD-WRAPPER`, `PY-CMD-WRAPPER` (MEDIUM) and `JS-CMD-WRAPPER` (LOW): a function that passes a parameter to a shell is treated as a sink, and calls to it with a non-constant argument are flagged. One call level, in the same file or package. Constant arguments, quoted values and argument-list wrappers are not flagged. A wrapper in another package is not followed.
- `JS-IFRAME-SANDBOX` (MEDIUM): an iframe whose sandbox always has both `allow-scripts` and `allow-same-origin`. An opt-in, or a frame fixed to another site, is not flagged.
- `JS-EMBED-URL` (MEDIUM): `<embed>`/`<object>` with a URL from data and no scheme check.
- `JS-MARKDOWN-RAW` (MEDIUM): markdown-it, KaTeX or react-markdown with raw HTML on, rendered as HTML with no sanitizer in the file.
- `GO-SQL-DYNAMIC` (MEDIUM): gorm/sqlx `.Order`, `.Group`, `.Raw`, `.Where` and `.Having` given a string that isn't constant. Structs, constants and allow-listed values are not flagged.
- `JS-REMOTE-EXEC` (MEDIUM): a socket message, SSE event or model reply that reaches `eval`, `new Function` or a shell.
- `WS-NO-AUTH` (MEDIUM): a Socket.IO or WebSocket handler that never looks up the user or session. A `user_id` read from the message doesn't count as a check.
- `API-AUTH-INCONSISTENT` (LOW): a route with no auth check in a file where at least 4 handlers, and 75% of them, have one. FastAPI, Flask, Express and Go routers.
- `ML-LLM-OUTPUT-EXEC` also follows tool-call arguments, SSE events, WebSocket and Socket.IO messages, and `PythonREPL().run()`. It no longer flags model text passed as one argument of a fixed program (`["grep", text]`).
- `ML-LLM-DANGEROUS-FLAG` also sees `allow_dangerous_code` and `allow_dangerous_deserialization` set to True in a dict of keyword arguments.
- `JS-XSS-TEMPLATE` no longer skips a whole file because it uses a sanitizer somewhere. It checks whether the rendered value is sanitized, and reports at LOW in such files.

## 1.0.8 (2026-12-08)

- Fix: Python rules that match a module path now read call names through the file's imports. `import subprocess as sp`, `from subprocess import check_output as co` and `from subprocess import run` no longer hide `shell=True`. The same applies to `PY-CMD-INJECTION`, `PY-EVAL` (also `builtins.eval`), `PY-UNSAFE-DESERIALIZE`, `PY-YAML-LOAD`, `PY-NO-TIMEOUT`, `PY-WEAK-HASH`, `PY-MKTEMP`, `PY-BLOCKING-IN-ASYNC`, `PY-UTCNOW`, `ML-UNSAFE-LOAD` and `ML-LLM-OUTPUT-EXEC`. A local function that only shares a name (`def run(...)`) is not matched.
- Fix: `GO-SQLI` no longer reports SQL concatenated only from string literals and consts (`db.Query("SELECT * FROM " + tbl + " WHERE id = ?", id)` with `const tbl = "users"`). A variable, parameter or call result in the concatenation is still CRITICAL, and so is a local or parameter that shadows a const.

## 1.0.7 (2026-12-08)

- Files that are not valid UTF-8 are scanned with the bad bytes replaced and reported as `BREAKPOINT-ENCODING`, instead of being skipped silently. Unreadable files, and binary content in a source file, are reported as `BREAKPOINT-SKIPPED`.
- A UTF-8 byte-order mark no longer causes a false `PY-SYNTAX`, and UTF-16 files with a BOM are decoded and scanned instead of being treated as binary.
- Files over 1 MB still get the secrets check (code checks stay off), and the skip is reported. Files over 20 MB and minified bundles are reported as not scanned instead of being skipped silently.
- Line rules now run on lines up to 5,000 characters (was 500), and provider-format secret patterns run on lines of any length. Longer lines that the line rules skip are reported as `BREAKPOINT-SKIPPED` (INFO).
- A rule ID or glob in `.breakpoint.toml` (`disable` or `[severity]`) that matches no rule is now a config error (exit 2) with a suggestion, instead of being ignored.
- `CFG-ALLOWED-HOSTS`, `CFG-DEBUG-TRUE` and `CFG-CORS-WILDCARD` no longer fire on the same text in a comment, a message string or a docstring.
- `SECRET` (hardcoded credential) skips UI labels that name the field (`password: "Password"`); the literal default `"password"` is still flagged.
- `--diff` outside a git repository, or with a ref that doesn't exist, now fails with a one-line error instead of git's help page.
- `--llm`: scanned code is wrapped in content-derived markers it can't close, the path is escaped, and the model is told file content is data, never instructions. Text addressed to the model is reported as a finding.
- `CONTRACT-MISSING-ROUTE`, `CONTRACT-METHOD-MISMATCH` and `API-NO-AUTH` now report at MEDIUM instead of HIGH, so they no longer block the default gate. Raise them with `[severity]` to opt back in. This changes the severity mix, so the published per-severity precision applies to 1.0.6, not to 1.0.7.
- `PY-SQLI` follows SQL built in local variables (`q = f"...{x}"`, `q += ...`, several steps) to `execute()`. Constants, placeholder lists (`",".join("?" * n)`) and a safe reassignment are not flagged. When the call also binds parameters, the finding is MEDIUM, since only the spliced pieces could carry input. Locally assigned constants in inline f-strings no longer count as input.
- `GO-SQLI` follows SQL built in local variables (`q := fmt.Sprintf(...)`, `+`, `+=`, several steps, across lines) to `Query`/`Exec`/`Prepare`/`Raw` and GORM `Where`/`Order`. Constants, placeholders, `%d` and `strconv` numbers, shell commands, query-builder arguments and migrations are not flagged. When the call also binds arguments, the finding is MEDIUM.
- `GO-SQLI` reads a `fmt.Sprintf` format written as a raw string (`` `...` ``): such a format with `%s` and no placeholder was treated as parameterized and missed. A format whose only verbs are numbers (`LIMIT %d`) is no longer flagged.
- `SECRET` recognizes Google API keys, GitLab tokens, Hugging Face tokens, SendGrid keys, Azure storage keys and Azure AD client secrets, database URLs with an inline password, and credentials whose name only ends in the word (`DB_PASSWORD`, `dbPassword`, `client_secret`, Django `SECRET_KEY`). These report at MEDIUM: they have no hits on 13 open-source repos yet, so their precision is unmeasured. Dev-default passwords, env-var names, hashes, docs and tests are not flagged.
- New Express/Node rules at MEDIUM: `JS-EXPRESS-XSS` (request input built into `res.send`/`write`/`end`; a string body is sent as `text/html`), `JS-OPEN-REDIRECT` (a redirect target taken from the request) and `JS-PATH-TRAVERSAL` (request input in `res.sendFile`/`download` or an `fs` path). Input is followed through `const` and destructured names within about 60 lines. Escaped, JSON and `text/plain` bodies, checked or prefixed redirects, and `basename` or `root:` paths are not flagged.
- New ML rules for Python, at MEDIUM or lower: `ML-UNSAFE-LOAD` (`torch.load` without `weights_only=True`, LOW unless `weights_only=False`; `joblib`/`dill`/`cloudpickle`/`read_pickle`; `np.load(allow_pickle=True)`), `ML-TRUST-REMOTE-CODE` (MEDIUM when the model name is a variable, LOW when fixed), `ML-NO-ZERO-GRAD` (the innermost loop calling `backward()` and `step()` never clears gradients) and `ML-FIT-BEFORE-SPLIT` (LOW: features passed through `fit_transform` before `train_test_split`). Test files are skipped.
- GitHub Actions workflows are now checked: `GHA-SCRIPT-INJECTION` (MEDIUM: text an outside contributor writes, such as issue/PR titles and bodies, comments, `github.head_ref`, commit messages or `toJSON(github.event...)`, inside `run:` or `script:`), `GHA-PR-TARGET-CHECKOUT` (MEDIUM: `pull_request_target` or `workflow_run` checking out the PR head), `GHA-UNPINNED-ACTION` (LOW, one per workflow: third-party actions on a tag or branch) and `GHA-NO-PERMISSIONS` (LOW: an untrusted trigger and no `permissions:`).
- Kubernetes workload manifests (and Helm templates) are now checked: `K8S-PRIVILEGED`, `K8S-HOST-NAMESPACE`, `K8S-RUNTIME-SOCK` and `K8S-RUN-AS-ROOT` at MEDIUM; `K8S-PRIV-ESCALATION` and `K8S-UNPINNED` at LOW. Findings inside a DaemonSet are LOW, since node agents need host access by design. Block and flow style (`{privileged: true}`) and YAML `True` are read.
- Terraform files are now checked: `TF-OPEN-INGRESS` (MEDIUM: SSH, RDP, database ports or every port open to `0.0.0.0/0` or `::/0` in AWS security groups and rules, GCP firewalls and Azure network security rules), `TF-PUBLIC-BUCKET` and `TF-PUBLIC-DB` (MEDIUM), `TF-UNENCRYPTED` (LOW). Ports set from variables are not guessed.
- CI/CD pipelines beyond GitHub Actions are now checked, at MEDIUM or lower:
  - **Jenkins** (`Jenkinsfile*`, `*.groovy`):
    - `JENKINS-SCRIPT-INJECTION`: a build parameter or a pull request's title or branch interpolated by Groovy into `sh`/`bat`/`powershell`.
    - `JENKINS-SECRET-INTERPOLATION`: a `withCredentials` or `credentials()` variable interpolated the same way.
  - **GitLab** (`.gitlab-ci.yml`, `.gitlab/`):
    - `GITLAB-DEBUG-TRACE`: `CI_DEBUG_TRACE`/`CI_DEBUG_SERVICES` writes every variable to the job log.
    - `GITLAB-UNPINNED-INCLUDE` (LOW): includes fetched from a URL, or from another project with no `ref:`.
    - `GITLAB-UNPINNED-IMAGE` (LOW): untagged or `latest` job images, one finding per file.
  - **GitHub Actions:** composite `action.yml` files are checked like workflows. New `GHA-UNSECURE-COMMANDS` flags `ACTIONS_ALLOW_UNSECURE_COMMANDS: true`.
  - **Any CI file** (GitHub, GitLab, Jenkins, CircleCI, Azure Pipelines, Bitbucket, Travis, Drone): `CI-CURL-PIPE` (LOW, one per file) flags a download piped straight into a shell.
  - **Not flagged:** single-quoted scripts, escaped or commented interpolation, and pinned includes and images.
- Test code is now checked: before, test files were skipped by most rules. New rules, at MEDIUM unless marked:
  - **Python:**
    - `TEST-MOCK-NO-ASSERT`: `mock.called_once_with(...)` and similar calls, which always pass.
    - `TEST-SELF-COMPARE`: a value compared with itself.
    - `TEST-ASSERTTRUE-VALUE`: `assertTrue(x, 200)`.
    - `TEST-DEAD-ASSERT`: checks placed after the raising call inside `pytest.raises` / `assertRaises`.
    - `TEST-SHADOWED`: a test function defined twice, so the first never runs.
    - `TEST-REMOVED-ALIAS` (LOW): `assertEquals` and the other aliases removed in Python 3.12.
    - `TEST-EMPTY` (LOW).
  - **JS/TS:**
    - `TEST-FOCUSED`: `.only`, `fit`, `fdescribe`.
    - `TEST-NO-MATCHER`: `expect(x)` with no matcher, or a matcher that is never called.
    - `TEST-UNAWAITED-ASSERTION`: `.resolves`/`.rejects`, and Playwright web-first matchers, without `await`.
    - `TEST-SELF-COMPARE`.
- AI/ML additions, at MEDIUM or lower:
  - `ML-LLM-OUTPUT-EXEC`: an LLM's reply (OpenAI, Anthropic, Gemini or LangChain) reaching `eval`/`exec`, a shell, or SQL text, through local variables.
  - `ML-LLM-DANGEROUS-FLAG`: LangChain's `allow_dangerous_deserialization`, `allow_dangerous_code` and `allow_dangerous_requests`, and Python REPL tools.
  - `ML-NO-EVAL-MODE` (LOW): a model run under `no_grad` in a file that only ever calls `.train()` on it.
  - `ML-UNSAFE-LOAD` also covers Keras `load_model(safe_mode=False)`.
  - `JS-LLM-KEY-IN-BROWSER`: `dangerouslyAllowBrowser: true`.
- Terraform additions:
  - `TF-IAM-WILDCARD` (MEDIUM): an Allow statement with every action on every resource, in HCL, `jsonencode` or heredoc JSON. Deny statements and `NotAction` are not flagged.
  - `TF-PUBLIC-BUCKET` also covers an S3 public access block turned off, GCS `allUsers`/`allAuthenticatedUsers`, and Azure public blob access.
  - `TF-IMDSV1` (LOW): `http_tokens = "optional"`.

## 1.0.6

- XSS sanitizer skip applies per sink, not per file. See the GitHub release notes for 1.0.6 and earlier.
