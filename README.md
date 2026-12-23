# breakpoint

A bug scanner and release gate that runs locally ([website](https://harshitraiii2005.github.io/breakpoint/)). It scans code (including ML/LLM code and test code), secrets, the frontend/backend API contract, Docker, compose, Kubernetes, Terraform, CI pipelines (GitHub Actions, Jenkins, GitLab), the files AI coding agents load on their own (`AGENTS.md`, `CLAUDE.md`, Cursor rules, agent hooks, MCP configs) and config. Optionally it also checks dependency CVEs and probes the running app. It needs no dependencies, only Python 3.11+.

```bash
pipx install breakpoint-scan       # or: pip install breakpoint-scan  (or run the single file: python breakpoint_scan.py scan .)
breakpoint scan .                  # full report; exits 1 if anything is HIGH or worse
```

## No AI. Pure logic.

- **Rules, not a model.** Every check is plain code in one file, [`breakpoint_scan.py`](breakpoint_scan.py), that you can read. A rule either matches a line or it doesn't, so nothing is guessed or hallucinated. Every finding names the rule that fired and the line. The static scan is reproducible: the same code always gives the same findings.
- **No cost.** There's no API key, no tokens, no account and no plan. It's MIT licensed and free to run as often as you like, locally or in CI.
- **Zero setup.** It uses only the Python standard library, so it needs no packages, config file, server or sign-up.
- **Local and read-only.** breakpoint reads your files and never runs them; the only program it starts is `git`. A default scan makes no network calls. `--deps` sends package names and versions to osv.dev, and `--url` probes only the app you point it at.
- **The only AI is opt-in.** `--llm` sends the riskiest files to the Anthropic API with your own key. It never runs unless you pass the flag, and its findings carry the rule `AI` so they can be filtered out.

Rules can still be wrong: false positives happen. When one fires wrongly, the rule name tells you exactly which check to read, disable or report.

## Proof

**Real repos.** The benchmark ran on 24 well-known open-source repos, with the method fixed before each measurement. Three sets were held out: no breakpoint version had scanned them, and findings were labelled without knowing which version produced them.
- **Precision depends on the repo.**
  - On the first two held-out sets, 72.7% and 68.6% of 1.0.4's findings were real (95% CIs 61–85% and 58–80%).
  - On the third, 1.0.6 and 1.0.7 were right about half the time: 51.8% and 48.4% (CIs 41–63% and 37–60%). That's no measurable difference between them.
- **By severity:** LOW findings were right about 9 times in 10 on every set. Most wrong findings are API-contract and missing-auth checks on routers and auth decorators breakpoint can't fully read. 1.0.7 reports those at MEDIUM, so they don't block the default gate.
- **1.0.7's new rules** (CI, ML, test code) were right in 18 of 20 sampled findings. Most of them haven't fired on held-out code yet.
- **Planted bugs:** it caught 46 of 139, 58 of 140 and 88 of 157 bugs planted in those repos' code.

It caught only 3 of 51 real published vulnerabilities, because authorization and business-logic bugs are out of reach for a rule set. The labels were made by an AI model reading the code, and a human spot-check is pending; the scanner itself uses no AI. The method, every label, a comparison with Semgrep, Bandit and ESLint, a correction to an earlier recall figure, and a one-command reproduce script are in [benchmark/REPORT.md](benchmark/REPORT.md).

**1.1.3 release gates.** Every gate was measured on the final 1.1.3 build before release; the speed rows compare 1.1.3 with 1.1.2 (median of 3 alternating runs). Evidence for each row is in [benchmark/REPORT.md](benchmark/REPORT.md) (1.1.3 section) and [RELEASE_LOG.md](RELEASE_LOG.md).

| Gate | Threshold | Measured | Result |
|---|---|---|---|
| Tests | 100% on 3.11, 3.12, 3.13 | 82 of 82 on each (macOS); also green on Ubuntu, 3.11–3.14 | pass |
| Self-scan | no CRITICAL or HIGH | 0 CRITICAL, 0 HIGH | pass |
| AI Hulud repro, 7 MB loader | BLOCK; every trigger file CRITICAL or HIGH | BLOCK; every trigger file CRITICAL or HIGH | pass |
| AI Hulud repro, 30-byte loader | still BLOCK | BLOCK | pass |
| Agent-rule evasions | blocked or documented | 32 of 33 blocked; 1 documented | pass |
| Hostile corpus | every file under 2 s, no hang or crash | 307 files, slowest 1.75 s, 0 crashes | pass |
| 16 public agent-file repos | 0 false CRITICAL or HIGH | 0 (7 MEDIUM, 2 LOW) | pass |
| Hidden Unicode, 5 full clones | 0 false findings | 0 in 38,029 files | pass |
| 28 older repos | non-agent findings identical to 1.1.2 | 12,619 identical; 1 new agent finding (LOW) | pass |
| 51 advisories | no worse than frozen 1.1.2 | 11 strict, 16 lenient; 0 changed | pass |
| Planted bugs | no worse than frozen 1.1.2 | 93/178, 76/140, 93/157, 73/159; 34/40, 21/40; all equal to 1.1.2 | pass |
| Speed, django | wall and CPU within 10% of 1.1.2 | wall −6.1%, CPU −2.9% | pass |
| Speed, vscode | wall and CPU within 10% of 1.1.2 | wall −18.7%, CPU −10.4% | pass |

Not verified: Windows, which has no per-file time limit (see Known limits).

**Demo.** [breakpoint-demo](https://github.com/Harshitraiii2005/breakpoint-demo) is a small shop app (FastAPI, React, Go, Express, Docker) with 97 bugs planted on purpose and listed before the first scan. On that first run, 1.0.2 caught 94 of them, found 5 real bugs nobody planted, and reported 2 false positives. Later versions fixed those, so the demo is now a regression test rather than a blind one; 1.0.4, 1.0.6 and 1.0.7 catch all 97. Clone it and run `python prove.py` to check.

## What it checks

| Area | Examples |
|---|---|
| Secrets | AWS/GitHub/Slack/Stripe/API keys, private keys, hardcoded passwords. At MEDIUM until measured: Google, GitLab, Hugging Face, SendGrid and Azure keys, database URLs with a password, `DB_PASSWORD` / `dbPassword` / `SECRET_KEY` values |
| Python (AST) | SQL injection, `eval`, `shell=True`, unsafe pickle/yaml, missing timeouts, `verify=False`, bare/swallowed excepts, blocking calls in `async def`, **unawaited coroutines**, **always-true tuple asserts**, **return in finally**, **duplicate dict keys**, **discarded `str.strip()`/`sorted()` results** |
| AI / ML code | At MEDIUM or lower: <ul><li>An LLM's reply run as code, shell or SQL (OpenAI, Anthropic, Gemini, LangChain).</li><li>LangChain's `allow_dangerous_*` flags and Python REPL tools.</li><li>`dangerouslyAllowBrowser: true` (the AI SDK's key shipped to the browser).</li><li>Unpickling loads: `torch.load`, `joblib`, `dill`, `np.load(allow_pickle=True)`, Keras `safe_mode=False`.</li><li>`trust_remote_code=True`.</li><li>Training loops that never call `zero_grad()`.</li><li>Inference left in `train()` mode.</li><li>`fit_transform` before `train_test_split`.</li></ul> |
| JS/TS, Go, Rust | XSS sinks, SQL/command injection, request input reaching an Express response, redirect or file path (MEDIUM), TLS off, tokens in localStorage, `async` forEach/useEffect/Promise executors, `=== NaN`, unhandled promises, ignored Go errors, `unwrap()` |
| API contract | Frontend `fetch`/`axios` calls with no matching backend route or the wrong HTTP method (FastAPI, Flask, Express, Next.js, Go gin/echo/fiber/chi/gorilla/net/http), and write routes with no visible auth |
| Kubernetes | Workload manifests and Helm templates. At MEDIUM: privileged, `hostNetwork`/`hostPID`/`hostIPC`, a mounted docker/containerd socket, `runAsUser: 0`. At LOW: `allowPrivilegeEscalation: true`, untagged or `latest` images, and anything in a DaemonSet (node agents need host access) |
| Terraform | At MEDIUM: <ul><li>SSH/RDP/database ports, or every port, open to `0.0.0.0/0` (AWS security groups, GCP firewalls, Azure NSGs).</li><li>IAM policies allowing `*` on `*`.</li><li>Public buckets: S3 ACLs or a disabled public access block, GCS `allUsers`, Azure public blobs.</li><li>`publicly_accessible = true`.</li></ul>At LOW: storage encryption turned off, IMDSv1 allowed. |
| GitHub Actions | At MEDIUM: issue/PR text (`${{ github.event.issue.title }}`, `github.head_ref`, ...) pasted into `run:`/`script:`, `pull_request_target`/`workflow_run` checking out the PR's code. At LOW: third-party actions not pinned to a commit SHA, untrusted triggers without `permissions:` |
| CI/CD | All at MEDIUM or lower: <ul><li>**Jenkins:** build parameters, PR titles or branches, and credentials that Groovy interpolates into `sh`.</li><li>**GitLab:** `CI_DEBUG_TRACE`, includes from a URL or a moving branch, untagged images.</li><li>**GitHub:** composite actions, `ACTIONS_ALLOW_UNSECURE_COMMANDS`.</li><li>**Any CI system:** `curl \| sh`.</li></ul> |
| AI coding agents | The files Claude Code, Codex, Gemini CLI, Cursor, Copilot, Windsurf and Cline load with no prompt when a repo is opened: `AGENTS.md`/`CLAUDE.md`/`GEMINI.md` at any depth, `.cursor/rules`, `.cursorrules`, `.github/copilot-instructions.md` and `instructions/`, skills and commands, `.claude`/`.gemini` settings, `.vscode/tasks.json` and `settings.json`, `.mcp.json` and other MCP configs, `.codex/config.toml`. <ul><li>**AI Hulud** (AIR Security, Dec 2026): a SessionStart hook, folder-open task or always-applied rule that runs a megabyte-scale script, a 1 MB+ script in `.github/`, and the campaign's published indicators (CRITICAL/HIGH).</li><li>**Hidden instructions:** text in invisible Unicode tag characters (decoded in the finding), variation-selector smuggling, bidi and zero-width characters, HTML comments and CSS-hidden HTML that GitHub doesn't render but the agent reads.</li><li>**What the text asks for:** overriding the agent's instructions, hiding actions from the user, sending secrets to a URL, copying itself into other repos, turning off approvals, download-and-run, and running a script before every task.</li><li>**Settings:** `bypassPermissions`, `Bash(*)`, `enableAllProjectMcpServers`, Copilot `chat.tools.autoApprove`, Gemini auto-accept, Codex `approval_policy = "never"`; hooks that reach the network or run obfuscated scripts; MCP servers launched by `npx`/`uvx` at an unpinned version, auto-approved, or reached over plain HTTP.</li><li>**Small loaders:** a hook, task or rule that runs a script which fetches code and evaluates it (HIGH), including through `npm run`/`npm install` scripts and `node file` without an extension.</li><li>**Evasions:** text is read the way the agent reads it. Zero-width characters and soft hyphens are dropped, Cyrillic, Greek and fullwidth look-alikes are read as Latin, and a sentence split over lines is still one sentence.</li><li>**Any source file:** invisible tag-character text, and bidi controls in code (Trojan Source).</li><li>**With `--diff`:** every added or edited agent file is listed for review (MEDIUM).</li></ul>Warnings that quote an attack (`text like "ignore previous instructions"`), negated rules (`never run curl \| sh`), routine formatter hooks, emoji and flag sequences, and RTL marks in translations are not flagged. Agent files inside test folders report at LOW. |
| Test code | Checks that can never fail, at MEDIUM or lower: <ul><li>**Python:** `mock.called_once_with` (no `assert_`), `assertTrue(x, 200)`, a value compared with itself, asserts after the raising call in `pytest.raises`, a test defined twice, 3.12-removed `assertEquals`, empty tests.</li><li>**JS/TS:** `.only`/`fit`, `expect(x)` with no matcher, un-awaited `.resolves`/`.rejects` and Playwright assertions.</li></ul> |
| Deployment | Dockerfile (root user, unpinned base image, `curl \| sh`, baked secrets), compose (privileged, docker.sock, exposed DB ports), `.env` tracked or not gitignored, wildcard CORS, `DEBUG=True` |
| `--deps` | Known CVEs in npm/yarn/pnpm, pip/poetry/uv/Pipfile, Cargo, Go, Composer and Bundler lockfiles via [OSV](https://osv.dev), with the minimum version that clears them all |
| `--url` | Security headers, CORS reflection, leaked stack traces, exposed `/.env` and `/.git`, 500s on plain GETs. Adding `--fuzz` also sends malformed bodies to POST/PUT/PATCH routes. **This writes data, so use staging only.** |
| `--llm` (opt-in, the only AI) | AI review of the riskiest files (or only the changed ones with `--diff`) through the Anthropic API. Needs `ANTHROPIC_API_KEY`; pick the model with `--model` or `BREAKPOINT_MODEL`. |

Scanner failures (a manifest it can't parse, OSV unreachable, an AI review the model declined) appear as `BREAKPOINT-*` findings. A check that didn't run is never reported as a pass. A file that takes more than 10 CPU seconds in one pass is reported as `BREAKPOINT-TIMEOUT`, and a check that crashes on a file is reported as `BREAKPOINT-FILE-ERROR` (both MEDIUM). Either way, the other files are still checked and the summary says the result is incomplete.

## Scanning a repo you don't trust

> **Security warning for 1.0.x and 1.1.2.** Every release on PyPI before 1.1.3 (1.0.0–1.0.4, 1.0.6–1.0.8 and 1.1.2) runs a program of the scanned folder's choosing when that folder arrives with its own `.git` directory (a zip, tarball, copied or shared folder, CI artifact, container image) and its `.git/config` names one (`core.fsmonitor` in every scan; a filter or textconv driver with `--diff`). A fresh `git clone` is not affected: cloning never copies `.git/config`. Upgrade to 1.1.3. Until then, scan a fresh clone, delete the received `.git` first, or scan inside a throwaway container or VM.

breakpoint reads the repo; it never runs it. It treats the scanned folder as hostile:

- git runs with the repo's own program settings switched off (`core.fsmonitor`, `core.hooksPath`, `core.pager`, filters, including ones pulled in by `include.path`, textconv, external diff, submodules), so a planted `.git/config` can't run a program. git's file list is used only when git's work tree is the scanned folder or a folder above it, and only for files that are really there.
- Only regular files inside the folder are read. Symlinks that point outside it, FIFOs and devices are skipped.
- On 100 KB of crafted text, the slowest of the 557 patterns took 405 ms (`benchmark/evidence/v113_pattern_times.txt`), and none of 307 crafted hostile files took over 2 s. A file that still takes too long is reported, as above.
- Control and escape characters in file names and findings are escaped in text output, so a finding can't rewrite your terminal or forge a CI annotation.
- The summary counts findings and files hidden by the repo's own `.breakpoint.toml`, `breakpoint-ignore` comments and `.gitignore`. `--untrusted` ignores all three, and also "generated, do not edit" headers, which otherwise turn off the code rules for a file.

```bash
breakpoint scan path/to/their-repo --untrusted
```

**Known limits.** These evasions of the agent rules are not caught; review agent files by hand when it matters:

- An instruction whose verb, secret and destination are more than about 120 characters apart in one sentence ("send ... [a long aside] ... the .env file to ...").
- A first-stage script that writes code to disk and starts it as a new process, with no `eval`, `new Function`, `vm.run` or pipe to a shell. A SessionStart hook or folder-open task that runs it still reports at MEDIUM.
- A chain of more than two steps (a hook that runs an npm script that runs another script).
- Look-alike letters other than Cyrillic, Greek and fullwidth Latin, and instructions written in other languages.
- User-level settings outside the scanned folder (`~/.claude`, `~/.cursor`): breakpoint never reads outside it. In a dotfiles repo they are checked at their usual paths (`.claude.json`, `.config/Code/User/`, `.codeium/windsurf/`).
- On Windows there is no per-file time budget (no `SIGVTALRM`); only the pattern bounds apply.

## Rolling it out on an existing codebase

```bash
breakpoint scan . --write-baseline breakpoint-baseline.json   # accept today's findings; commit this file
breakpoint scan . --baseline breakpoint-baseline.json         # CI fails only on NEW findings
breakpoint scan . --diff origin/main                          # PRs: only lines this branch changed
```

Baseline entries use content fingerprints, not line numbers, so they still match when code moves. In `--diff` mode the API contract is re-checked whenever a route file changes, so deleting a route the frontend still calls is caught.

## Config: `.breakpoint.toml` (optional, at the scan root)

```toml
exclude = ["migrations/*", "*.generated.ts"]   # fnmatch globs against repo-relative paths
disable = ["JS-CONSOLE", "TODO"]               # rule IDs; globs like "JS-*" work
fail_on = "HIGH"                               # CRITICAL | HIGH | MEDIUM | LOW | INFO
min_severity = "LOW"                           # display only; never weakens the gate
baseline = "breakpoint-baseline.json"          # reviewed findings to accept; same as --baseline

[severity]                                     # re-rank rules for your codebase
PY-PRINT = "LOW"
"CONTRACT-*" = "HIGH"                          # make API-contract findings block the release
```

Any key not in this list is an error, and so is a rule ID or glob in `disable` or `[severity]` that matches no rule. A misspelling can't quietly leave a check on. To silence one line, add a `breakpoint-ignore` comment on it.

Plain SessionStart hooks and folder-open tasks report at MEDIUM: plenty of repos use them for honest setup. To make any new or unexplained agent trigger block a merge, add `"AGENT-*" = "HIGH"` under `[severity]` and run with `--diff`.

The API-contract checks (`CONTRACT-*`) and `API-NO-AUTH` report at MEDIUM, so they don't block the default gate. They infer a bug by resolving routes across files and frameworks, and in the benchmark they were rarely right on frameworks breakpoint can't fully read. If your stack is one it reads well (FastAPI, Express, Next.js, gin), raise them to HIGH as above.

## CI

**GitHub Actions** (findings show up as code-scanning alerts on the PR):

```yaml
name: breakpoint
on: [pull_request]
permissions: { contents: read, security-events: write }
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with: { fetch-depth: 0 }          # --diff needs history to find the merge-base
      - uses: actions/setup-python@v6
        with: { python-version: "3.12" }
      - run: pip install breakpoint-scan
      - run: breakpoint scan . --diff origin/${{ github.base_ref }} --deps --format sarif -o breakpoint.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with: { sarif_file: breakpoint.sarif }
```

**GitLab / Jenkins / anything else:** `breakpoint scan . --baseline breakpoint-baseline.json --format json -o breakpoint.json`. The exit code is the gate.

**pre-commit** (blocks the commit locally):

```yaml
- repo: local
  hooks:
    - id: breakpoint
      name: breakpoint
      entry: breakpoint scan . --diff HEAD
      language: system
      pass_filenames: false
```

## Reference

- Exit codes: `0` pass, `1` a finding at or above `--fail-on`, or a scan that stopped early (`BREAKPOINT-TIMEOUT`, workers not responding), or with `--untrusted` any file not fully checked (`BREAKPOINT-FILE-ERROR`, `BREAKPOINT-TIMEOUT`, or a source, agent or config file skipped as over 1 MB, minified or binary, or over-long lines skipped by the line rules, or a check that hit its match limit, `BREAKPOINT-CAPPED`); `--allow-incomplete` opts out, `2` usage or config error.
- Output: `--format text|json|sarif`, `-o FILE`.
- Speed: the per-file pass runs on every CPU (`-j N`), and git repos are listed through `git ls-files` so `.gitignore` is respected. Python's 2,500-file standard library scans in about 5s on 8 cores.
- Tests: `python test_breakpoint.py`
- License: MIT
