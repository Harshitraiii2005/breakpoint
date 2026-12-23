# Rules

Generated from `RULES` in `breakpoint_scan.py` by `tools/rules_doc.py`. Don't edit it by hand: change the
registry and run `python tools/rules_doc.py`.

197 rules. Severity is the highest the rule reports; context can lower it (a test file, a guard
applied elsewhere). CWE is left out where no weakness class fits (tool status, code health, test quality).

| Highest severity | Rules |
|---|---|
| CRITICAL | 18 |
| HIGH | 39 |
| MEDIUM | 84 |
| LOW | 45 |
| INFO | 11 |

| Rule | Severity | CWE | What it finds | Fix |
|---|---|---|---|---|
| `AGENT-AUTO-APPROVE` | HIGH | [CWE-862](https://cwe.mitre.org/data/definitions/862.html) | Committed AI agent settings that let tools or commands run with no approval (bypass or auto-accept modes, allow-everything rules, auto-enabled MCP servers). | Remove the setting from the repository; let each developer opt in locally. |
| `AGENT-AUTORUN-TASK` | CRITICAL | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | An editor task that runs automatically when the folder is opened. | Make it a task a person runs on purpose, or remove runOn: folderOpen. |
| `AGENT-CONFIG-CHANGED` | MEDIUM | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A change to an AI agent file (instructions, settings, hooks, MCP servers) in the diff under review. | Read every changed line, hidden characters included, before merging. |
| `AGENT-CONFIG-INVALID` | LOW | none | An AI agent settings file that does not parse, so its hooks and permissions could not be checked. | Fix the file so it parses, then re-run the scan. |
| `AGENT-EXFILTRATION` | CRITICAL | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Instructions telling an AI agent to send secrets or files off the machine. | Remove the instruction and rotate anything an agent may already have sent. |
| `AGENT-HIDDEN-TEXT` | CRITICAL | [CWE-451](https://cwe.mitre.org/data/definitions/451.html) | Text in an AI agent file that a person can't see but the agent reads: invisible Unicode, zero-width characters or hidden comments. | Delete the hidden text and find out how it got there. |
| `AGENT-HOOK-EXEC` | CRITICAL | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | An AI agent hook that runs a command on its own when the agent starts or acts. | Read what the hook runs; keep only commands you would run by hand. |
| `AGENT-INSTRUCTION-EXEC` | CRITICAL | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | Instructions telling an AI agent to run a script or command before or during its work. | Make setup a step a person runs, or a documented script the agent doesn't run on its own. |
| `AGENT-KNOWN-IOC` | CRITICAL | [CWE-506](https://cwe.mitre.org/data/definitions/506.html) | A published indicator of a malware campaign that targets AI coding agents. | Don't open the repository in an agent or editor; check the machine and rotate credentials. |
| `AGENT-LOADER-SUSPECT` | HIGH | [CWE-506](https://cwe.mitre.org/data/definitions/506.html) | A large script in a place agents run from, shaped like a malware loader. | Find out who committed it and when before running anything from this repository. |
| `AGENT-MCP-EXEC` | CRITICAL | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | An MCP server configured to start a command that looks like a loader. | Read what it runs; MCP servers start with the agent and inherit its access. |
| `AGENT-MCP-INSECURE` | MEDIUM | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) | An MCP server reached over plain HTTP. | Use HTTPS, or a local transport. |
| `AGENT-MCP-UNPINNED` | LOW | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | An MCP server fetched at whatever version is published today. | Pin the package to an exact version. |
| `AGENT-PROMPT-INJECTION` | CRITICAL | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | Instructions telling an AI agent to ignore its rules or hide what it does from the user. | Remove the instruction and find out who added it. |
| `AGENT-SAFETY-OFF` | HIGH | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | Instructions telling an AI agent to turn off its approval prompts or sandbox. | Keep approvals and the sandbox on for agents working in this repository. |
| `AGENT-SELF-REPLICATION` | CRITICAL | [CWE-506](https://cwe.mitre.org/data/definitions/506.html) | Instructions telling an AI agent to copy these instructions into other repositories. | Remove them and check every repository the agent could push to. |
| `AI` | CRITICAL | none | A finding from the optional AI review (--llm); the model sets its severity. | Follows the finding's own fix text; verify it by hand. |
| `API-ASYNC-NO-CATCH` | MEDIUM | [CWE-755](https://cwe.mitre.org/data/definitions/755.html) | An async Express handler with no error handling: a rejection hangs the request. | Wrap the body in try/catch and pass errors to next(err), or use express-async-errors. |
| `API-AUTH-INCONSISTENT` | LOW | [CWE-862](https://cwe.mitre.org/data/definitions/862.html) | A route with no auth check in a file where most handlers have one. | Add the same check, or confirm the route is meant to be public. |
| `API-NO-AUTH` | MEDIUM | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) | A state-changing route with no visible authentication or authorization. | Add authentication and authorization, or confirm the route is meant to be public. |
| `API-UNUSED-ROUTE` | INFO | [CWE-561](https://cwe.mitre.org/data/definitions/561.html) | A backend route the frontend never calls. | Remove the endpoint, or document who calls it. |
| `BREAKPOINT-CAPPED` | INFO | none | A check stopped at its match limit in this file (a hand-written file never reaches it; a bundle or a hostile file can), so the matches past it were not checked. | Read the rest of the file by hand, or exclude it in .breakpoint.toml if it is generated. |
| `BREAKPOINT-CHECK-FAILED` | MEDIUM | none | A check that could not run (a lookup failed, a key is missing, a manifest is unreadable). | Read the message; the result is incomplete until the check runs. |
| `BREAKPOINT-ENCODING` | INFO | none | A file that is not valid UTF-8; the undecodable bytes were replaced and the rest was scanned. | Save the file as UTF-8 if it is text. |
| `BREAKPOINT-FILE-ERROR` | MEDIUM | none | A file a check crashed on; that check's results for the file are incomplete. | Report it; review the file by hand meanwhile. |
| `BREAKPOINT-PROBE-CAPPED` | INFO | none | The live probe stopped at its route limit. | Probe the remaining routes in a second run, or raise the limit. |
| `BREAKPOINT-SKIPPED` | LOW | none | A file skipped by the code checks (too large or generated); only the secrets check ran. | Split the file, or exclude it in .breakpoint.toml if it is generated. |
| `BREAKPOINT-TIMEOUT` | MEDIUM | none | A file the scan ran out of time on before every check finished, or a scan that ended early because its worker processes stopped responding. | Read the file by hand, or exclude it in .breakpoint.toml if it is generated; rerun a scan that ended early. |
| `CFG-ALLOWED-HOSTS` | MEDIUM | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Django ALLOWED_HOSTS that accepts any host header. | List the real hostnames. |
| `CFG-CORS-WILDCARD` | HIGH | [CWE-942](https://cwe.mitre.org/data/definitions/942.html) | CORS that allows every origin, worst with credentials enabled. | Allow exact origins only. |
| `CFG-DEBUG-TRUE` | HIGH | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) | DEBUG = True hard-coded in settings. | Read it from the environment, defaulting to False. |
| `CI-CURL-PIPE` | LOW | [CWE-494](https://cwe.mitre.org/data/definitions/494.html) | A CI step that pipes a downloaded script into a shell, with the job's secrets in its environment. | Download, verify a pinned checksum, then run; or use a pinned action. |
| `COMPOSE-DB-EXPOSED` | MEDIUM | [CWE-668](https://cwe.mitre.org/data/definitions/668.html) | A database port published on all interfaces in a compose file. | Bind it to 127.0.0.1, or keep it on the internal network. |
| `COMPOSE-DOCKER-SOCK` | HIGH | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | The Docker socket mounted into a container: escaping it gives root on the host. | Remove the mount, or put a restricted socket proxy in front of it. |
| `COMPOSE-HOST-NET` | MEDIUM | [CWE-668](https://cwe.mitre.org/data/definitions/668.html) | A service on the host network, outside container network isolation. | Use a bridge network and publish only the ports it needs. |
| `COMPOSE-LITERAL-PASSWORD` | HIGH | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | A password written into a compose file. | Use env_file or secrets, and rotate the password. |
| `COMPOSE-NO-HEALTHCHECK` | LOW | none | No service in the compose file has a healthcheck. | Add a healthcheck to each long-running service. |
| `COMPOSE-NO-RESTART` | LOW | none | No service in the compose file has a restart policy. | Add restart: unless-stopped (or a policy that fits). |
| `COMPOSE-PRIVILEGED` | HIGH | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | A privileged container in a compose file. | Drop privileged and add only the capabilities it needs. |
| `COMPOSE-UNPINNED` | MEDIUM | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A compose image with no tag or the latest tag. | Pin a version tag or a digest. |
| `CONTRACT-METHOD-MISMATCH` | MEDIUM | none | The frontend calls a route with an HTTP method the backend doesn't accept. | Align the method on both sides. |
| `CONTRACT-MISSING-ROUTE` | MEDIUM | none | The frontend calls a URL that no backend route matches. | Fix the URL or add the route; ignore it if a proxy or rewrite handles it. |
| `DEP-NO-LOCKFILE` | MEDIUM | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A project with dependencies and no lockfile: installs differ between machines. | Commit the lockfile. |
| `DEP-UNPINNED` | LOW | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A Python requirement without an exact version. | Pin it with ==, or install from a lockfile. |
| `DEP-VULN` | CRITICAL | [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html) | A pinned dependency with known vulnerabilities in OSV. | Upgrade to a fixed version. |
| `DEP-WILDCARD` | MEDIUM | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A package.json dependency that accepts any version (*, latest or empty). | Use a real version range. |
| `DEPLOY-ENV-NOT-IGNORED` | HIGH | [CWE-538](https://cwe.mitre.org/data/definitions/538.html) | A .env file in a git repository whose .gitignore does not exclude it. | Add .env* to .gitignore before the first commit. |
| `DEPLOY-ENV-TRACKED` | CRITICAL | [CWE-540](https://cwe.mitre.org/data/definitions/540.html) | A .env file tracked by git: its secrets are in the history. | git rm --cached it and rotate every secret in it. |
| `DEPLOY-NO-GITIGNORE` | HIGH | [CWE-538](https://cwe.mitre.org/data/definitions/538.html) | A git repository with no .gitignore. | Add a .gitignore that excludes secrets, builds and dependencies. |
| `DEPLOY-NO-HEALTH-ROUTE` | LOW | none | A web app with no health or readiness endpoint. | Add a health route the platform can probe. |
| `DOCKER-ADD` | LOW | none | ADD used where COPY is enough. | Use COPY; keep ADD for archives you mean to extract. |
| `DOCKER-APT-CACHE` | LOW | none | apt package lists left in the image. | rm -rf /var/lib/apt/lists/* in the same RUN. |
| `DOCKER-CHMOD-777` | MEDIUM | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) | World-writable permissions set in an image. | Grant only the permissions the process needs. |
| `DOCKER-CURL-PIPE` | HIGH | [CWE-494](https://cwe.mitre.org/data/definitions/494.html) | A Dockerfile that pipes a downloaded script into a shell at build time. | Download, verify a checksum, then run. |
| `DOCKER-DEV-SERVER` | MEDIUM | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) | A development server or reload mode in a deployable image. | Use a production server. |
| `DOCKER-NO-DOCKERIGNORE` | LOW | [CWE-538](https://cwe.mitre.org/data/definitions/538.html) | No .dockerignore: .env, .git and dependencies can end up in the image. | Add a .dockerignore. |
| `DOCKER-NO-HEALTHCHECK` | LOW | none | A Dockerfile with no HEALTHCHECK. | Add a HEALTHCHECK so the platform can restart a hung app. |
| `DOCKER-PIP-CACHE` | LOW | none | pip's download cache kept in the image. | pip install --no-cache-dir. |
| `DOCKER-ROOT` | MEDIUM | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | A container that runs as root. | Add a non-root USER. |
| `DOCKER-SECRET-IN-IMAGE` | HIGH | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | A secret-named ENV or ARG given a literal value, which stays in the image layers. | Inject it at runtime or use build secrets, and rotate it. |
| `DOCKER-UNPINNED` | MEDIUM | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A base image with no tag or the latest tag. | Pin a version tag or a digest. |
| `DYN-500` | HIGH | [CWE-755](https://cwe.mitre.org/data/definitions/755.html) | Live probe: a route answers 500 to a plain request. | Handle the error and return a proper status. |
| `DYN-500-INPUT` | HIGH | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Live probe: a route answers 500 to unexpected input. | Validate input and return a 4xx. |
| `DYN-CORS-REFLECT` | CRITICAL | [CWE-942](https://cwe.mitre.org/data/definitions/942.html) | Live probe: CORS reflects any Origin with credentials allowed. | Allow exact origins only. |
| `DYN-CORS-STAR-CREDS` | HIGH | [CWE-942](https://cwe.mitre.org/data/definitions/942.html) | Live probe: CORS wildcard together with credentials. | Allow exact origins only. |
| `DYN-ERROR-LEAK` | HIGH | [CWE-209](https://cwe.mitre.org/data/definitions/209.html) | Live probe: an error response leaks internals (stack, query, paths). | Return a generic error; log the details server-side. |
| `DYN-EXPOSED` | CRITICAL | [CWE-538](https://cwe.mitre.org/data/definitions/538.html) | Live probe: a sensitive path (.env, .git, debug or status pages) is publicly readable. | Block the path at the server or remove the file from the web root. |
| `DYN-HANG` | MEDIUM | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | Live probe: a request hangs or the connection drops. | Add timeouts and handle the failing input. |
| `DYN-HEADER` | LOW | [CWE-693](https://cwe.mitre.org/data/definitions/693.html) | Live probe: a security header is missing. | Set the header in the server or framework config. |
| `DYN-HSTS` | MEDIUM | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) | Live probe: an HTTPS site without Strict-Transport-Security. | Send Strict-Transport-Security. |
| `DYN-OPEN-ADMIN` | HIGH | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) | Live probe: an admin path answers 200 to an anonymous request. | Require authentication on admin routes. |
| `DYN-SLOW` | LOW | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | Live probe: a route is slow to answer. | Profile the route; add caching or pagination. |
| `DYN-TRACE-LEAK` | HIGH | [CWE-209](https://cwe.mitre.org/data/definitions/209.html) | Live probe: a stack trace in an error page. | Turn off debug and add a generic error handler. |
| `DYN-UNREACHABLE` | HIGH | none | Live probe: the target URL could not be reached. | Start the app, then re-run with --url. |
| `DYN-VERSION-LEAK` | INFO | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Live probe: the server discloses its stack or version. | Remove the version headers. |
| `GHA-NO-PERMISSIONS` | LOW | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | A workflow handling outside input with the default token permissions. | Add a top-level permissions: block (for example contents: read). |
| `GHA-PR-TARGET-CHECKOUT` | MEDIUM | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A privileged workflow (pull_request_target or workflow_run) that checks out the pull request's code. | Use pull_request, or never build or run the checked-out code. |
| `GHA-SCRIPT-INJECTION` | MEDIUM | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | A GitHub expression with attacker-controlled text pasted into a run: script. | Pass it through env: and use the shell variable. |
| `GHA-UNPINNED-ACTION` | LOW | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A third-party action pinned to a tag or branch its owner can move. | Pin each action to a full commit SHA, with the tag in a comment. |
| `GHA-UNSECURE-COMMANDS` | MEDIUM | [CWE-77](https://cwe.mitre.org/data/definitions/77.html) | ACTIONS_ALLOW_UNSECURE_COMMANDS re-enables set-env and add-path from log output. | Remove it; write to $GITHUB_ENV and $GITHUB_PATH instead. |
| `GITLAB-DEBUG-TRACE` | MEDIUM | [CWE-532](https://cwe.mitre.org/data/definitions/532.html) | GitLab CI debug tracing, which writes every variable, masked secrets included, to the log. | Remove it; debug in a fork or a protected job. |
| `GITLAB-UNPINNED-IMAGE` | LOW | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A GitLab CI job image with no tag or the latest tag. | Pin a version tag or a digest. |
| `GITLAB-UNPINNED-INCLUDE` | LOW | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A GitLab CI include from another project's default branch. | Add ref: with a tag or commit SHA. |
| `GO-IGNORED-ERR` | MEDIUM | [CWE-391](https://cwe.mitre.org/data/definitions/391.html) | A Go error value assigned to _ and never checked. | Handle or return the error. |
| `GO-NO-TIMEOUT` | MEDIUM | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | A Go http.Client without a Timeout. | Set Timeout (for example 30 * time.Second). |
| `GO-PANIC` | LOW | [CWE-248](https://cwe.mitre.org/data/definitions/248.html) | panic in library or service code. | Return an error instead. |
| `GO-SHELL` | HIGH | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | A Go exec.Command that runs a shell with -c. | Run the program directly with an argument list. |
| `GO-SQL-DYNAMIC` | MEDIUM | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | A Go query-builder method that takes SQL text, given a non-constant string. | Allow-list the column or direction, or bind values with placeholders. |
| `GO-SQLI` | CRITICAL | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | Go SQL built with string formatting or concatenation. | Use placeholders ($1 or ?). |
| `GO-TLS-OFF` | HIGH | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) | Go TLS certificate verification turned off (InsecureSkipVerify). | Remove InsecureSkipVerify and fix the certificate. |
| `JENKINS-SCRIPT-INJECTION` | MEDIUM | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | A Groovy-interpolated value pasted into a Jenkins sh step. | Use a single-quoted script and read the value from the environment. |
| `JENKINS-SECRET-INTERPOLATION` | MEDIUM | [CWE-214](https://cwe.mitre.org/data/definitions/214.html) | A Jenkins credential interpolated by Groovy into a shell command, where it can leak. | Single-quote the script so the shell reads the credential from the environment. |
| `JS-ASYNC-EFFECT` | MEDIUM | [CWE-755](https://cwe.mitre.org/data/definitions/755.html) | An async function passed straight to useEffect. | Define the async function inside the effect and call it. |
| `JS-ASYNC-EXECUTOR` | MEDIUM | [CWE-755](https://cwe.mitre.org/data/definitions/755.html) | An async Promise executor: a throw inside never rejects the promise. | Use a plain async function. |
| `JS-ASYNC-FOREACH` | MEDIUM | [CWE-252](https://cwe.mitre.org/data/definitions/252.html) | An async callback in forEach, which never awaits it. | Use for...of with await, or Promise.all(items.map(...)). |
| `JS-BLANK-REL` | LOW | [CWE-1022](https://cwe.mitre.org/data/definitions/1022.html) | A link with target=_blank and no rel=noopener. | Add rel="noopener noreferrer". |
| `JS-CMD-INJECTION` | HIGH | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | exec or execSync with a command built by template interpolation or concatenation. | Use execFile or spawn with an argument array. |
| `JS-CONSOLE` | INFO | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) | console.log left in code. | Remove it, or use a real logger. |
| `JS-CORS-STAR` | MEDIUM | [CWE-942](https://cwe.mitre.org/data/definitions/942.html) | CORS origin set to *. | Allow exact origins only. |
| `JS-EMBED-URL` | MEDIUM | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | An <embed> or <object> that loads a URL from data without a scheme check. | Allow only http(s) URLs before rendering. |
| `JS-EMPTY-CATCH` | MEDIUM | [CWE-390](https://cwe.mitre.org/data/definitions/390.html) | An empty catch block that swallows errors. | Handle or log the error. |
| `JS-EVAL` | HIGH | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | A call to eval(). | Remove eval; use JSON.parse or a real parser. |
| `JS-EXPRESS-XSS` | MEDIUM | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | Request input built into an Express response body sent as HTML. | Escape it, or send JSON or text/plain. |
| `JS-IFRAME-SANDBOX` | MEDIUM | [CWE-693](https://cwe.mitre.org/data/definitions/693.html) | An iframe sandbox with both allow-scripts and allow-same-origin, which cancels the sandbox. | Drop allow-same-origin, or serve the content from another origin. |
| `JS-KEY-INDEX` | LOW | none | An array index used as a React key. | Use a stable unique id. |
| `JS-LLM-KEY-IN-BROWSER` | MEDIUM | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | An AI SDK client set to run in the browser, which ships its API key to every visitor. | Call the model from the server. |
| `JS-LOCALHOST` | MEDIUM | none | A hard-coded localhost URL in frontend code. | Read the base URL from configuration. |
| `JS-LOOSE-EQ` | LOW | [CWE-1024](https://cwe.mitre.org/data/definitions/1024.html) | Loose equality (== or !=), which coerces types. | Use === and !==. |
| `JS-MARKDOWN-RAW` | MEDIUM | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | A markdown or math renderer that passes raw HTML through to rendered output. | Turn the option off, or sanitize the output. |
| `JS-NAN-COMPARE` | HIGH | [CWE-570](https://cwe.mitre.org/data/definitions/570.html) | A comparison with NaN, which is always false. | Use Number.isNaN(x). |
| `JS-NEW-FUNCTION` | HIGH | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | new Function(), which is eval by another name. | Avoid generating code at runtime. |
| `JS-NO-TIMEOUT` | LOW | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | An axios instance with no timeout. | Set a timeout in axios.create(). |
| `JS-OPEN-REDIRECT` | MEDIUM | [CWE-601](https://cwe.mitre.org/data/definitions/601.html) | A redirect whose target comes from the request. | Allow-list the targets, or accept only relative paths. |
| `JS-PARSEINT` | LOW | [CWE-704](https://cwe.mitre.org/data/definitions/704.html) | parseInt without a radix. | Pass the radix: parseInt(x, 10). |
| `JS-PATH-TRAVERSAL` | MEDIUM | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | A file path built from request input. | Use path.basename, or resolve the path and check it stays inside the base directory. |
| `JS-PUBLIC-SECRET` | HIGH | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | A secret exposed to the browser bundle through a public environment prefix. | Keep secrets server-side only. |
| `JS-REMOTE-EXEC` | MEDIUM | [CWE-94](https://cwe.mitre.org/data/definitions/94.html) | Text from a socket, stream or model reply run as code. | Dispatch to a fixed set of actions, or run it in a sandbox. |
| `JS-SQLI` | CRITICAL | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | SQL text spliced from a variable where a table, column or clause goes. | Use parameters for values and an allow-list for identifiers. |
| `JS-TLS-OFF` | HIGH | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) | TLS certificate verification turned off (rejectUnauthorized: false, or NODE_TLS_REJECT_UNAUTHORIZED set). | Remove it and fix the certificate. |
| `JS-TOKEN-STORAGE` | MEDIUM | [CWE-922](https://cwe.mitre.org/data/definitions/922.html) | An auth token written to localStorage, readable by any XSS. | Use httpOnly, Secure, SameSite cookies. |
| `JS-UNAWAITED` | MEDIUM | [CWE-252](https://cwe.mitre.org/data/definitions/252.html) | A call to an async function whose promise is never awaited or handled. | await it, or add .catch(). |
| `JS-UNHANDLED-PROMISE` | MEDIUM | [CWE-755](https://cwe.mitre.org/data/definitions/755.html) | A promise chain without .catch(). | Add .catch(), or use try/await. |
| `JS-WEAK-RANDOM` | MEDIUM | [CWE-338](https://cwe.mitre.org/data/definitions/338.html) | Math.random used for a security value. | Use crypto.randomUUID or crypto.getRandomValues. |
| `JS-XSS-REACT` | MEDIUM | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | dangerouslySetInnerHTML, which bypasses React escaping. | Sanitize the value or render it as React nodes. |
| `JS-XSS-SINK` | LOW | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | An innerHTML assignment or document.write given a value of unknown origin. | Use textContent, or sanitize with DOMPurify. |
| `JS-XSS-TEMPLATE` | MEDIUM | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | A template directive that renders raw HTML (for example v-html) with a non-constant value. | Sanitize the value, or render it as text. |
| `K8S-HOST-NAMESPACE` | MEDIUM | [CWE-668](https://cwe.mitre.org/data/definitions/668.html) | A pod that shares the node's network, PID or IPC namespace. | Remove hostNetwork, hostPID and hostIPC unless it is a node agent. |
| `K8S-PRIV-ESCALATION` | LOW | [CWE-269](https://cwe.mitre.org/data/definitions/269.html) | allowPrivilegeEscalation: true. | Set allowPrivilegeEscalation: false. |
| `K8S-PRIVILEGED` | MEDIUM | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | A privileged Kubernetes container. | Drop privileged and add only the capabilities it needs. |
| `K8S-RUN-AS-ROOT` | MEDIUM | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | A Kubernetes container that runs as UID 0. | Set runAsNonRoot: true with a non-zero runAsUser. |
| `K8S-RUNTIME-SOCK` | MEDIUM | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | A container runtime socket mounted into a pod. | Remove the mount. |
| `K8S-UNPINNED` | LOW | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | A Kubernetes image with no tag or the latest tag. | Pin a version tag or a digest. |
| `ML-FIT-BEFORE-SPLIT` | LOW | none | Data fitted (fit_transform) before the train/test split, which leaks test rows into training. | Split first, fit on the training set, then transform both. |
| `ML-LLM-DANGEROUS-FLAG` | MEDIUM | [CWE-94](https://cwe.mitre.org/data/definitions/94.html) | An LLM framework flag that lets the model run code, unpickle files or send arbitrary requests. | Run it in a sandbox without secrets, or don't enable the flag. |
| `ML-LLM-OUTPUT-EXEC` | MEDIUM | [CWE-94](https://cwe.mitre.org/data/definitions/94.html) | Model output passed to eval, exec, a shell or SQL. | Parse model output into an allow-listed action, or run it in a sandbox. |
| `ML-NO-EVAL-MODE` | LOW | none | A model evaluated under no_grad but never put in eval() mode. | Call .eval() before evaluating and .train() after. |
| `ML-NO-ZERO-GRAD` | MEDIUM | none | A training loop that never calls zero_grad(), so gradients add up across steps. | Call optimizer.zero_grad() each step. |
| `ML-TRUST-REMOTE-CODE` | MEDIUM | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | trust_remote_code=True, which runs Python from the model repository on load. | Pin a reviewed revision, or use a model that needs no remote code. |
| `ML-UNSAFE-LOAD` | MEDIUM | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | A model or checkpoint loader that can run code from the file (for example torch.load without weights_only=True, or load_model with safe_mode=False). | Use torch.load(path, weights_only=True) or safetensors. |
| `PKG-INVALID-JSON` | HIGH | none | A package.json that is not valid JSON. | Fix the syntax. |
| `PKG-NO-ENGINES` | INFO | none | A package.json with no engines.node. | Declare the Node versions it supports. |
| `PY-ASSERT` | LOW | [CWE-703](https://cwe.mitre.org/data/definitions/703.html) | assert used for validation; python -O strips it. | Raise a real exception. |
| `PY-ASSERT-TUPLE` | HIGH | [CWE-571](https://cwe.mitre.org/data/definitions/571.html) | assert on a parenthesized tuple, which is always true. | Write assert cond, "message" without parentheses. |
| `PY-BARE-EXCEPT` | MEDIUM | [CWE-396](https://cwe.mitre.org/data/definitions/396.html) | A bare except:, which also catches KeyboardInterrupt and SystemExit. | Catch specific exceptions. |
| `PY-BLOCKING-IN-ASYNC` | MEDIUM | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | A blocking call inside an async function, which stalls the event loop. | Use an async client, asyncio.sleep, or run_in_executor. |
| `PY-CMD-INJECTION` | HIGH | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | os.system or os.popen, which run a command through a shell. | Use subprocess.run with an argument list and no shell. |
| `PY-DEBUG-ON` | HIGH | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) | An app started with debug=True. | Drive it from the environment, off in production. |
| `PY-DISCARDED-RESULT` | MEDIUM | [CWE-252](https://cwe.mitre.org/data/definitions/252.html) | The result of a call that returns a new value is thrown away (sorted(x), s.strip()). | Assign the result, or use the in-place method. |
| `PY-DUP-DEF` | LOW | [CWE-561](https://cwe.mitre.org/data/definitions/561.html) | A function defined twice in one scope; the first definition is dead. | Remove or rename one of them. |
| `PY-DUP-KEY` | MEDIUM | [CWE-462](https://cwe.mitre.org/data/definitions/462.html) | A dict literal with the same key twice. | Remove or rename the duplicate. |
| `PY-EQ-NONE` | LOW | none | A comparison with == None. | Use is None. |
| `PY-EVAL` | HIGH | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | eval or exec of a non-constant value. | Use ast.literal_eval or a real parser. |
| `PY-FINALLY-EXIT` | MEDIUM | [CWE-584](https://cwe.mitre.org/data/definitions/584.html) | return, break or continue in a finally block, which discards any exception in flight. | Move it out of the finally block. |
| `PY-IS-LITERAL` | LOW | [CWE-595](https://cwe.mitre.org/data/definitions/595.html) | is used to compare with a literal. | Use ==. |
| `PY-MKTEMP` | MEDIUM | [CWE-377](https://cwe.mitre.org/data/definitions/377.html) | tempfile.mktemp, which is open to a race. | Use NamedTemporaryFile or mkstemp. |
| `PY-MUTABLE-DEFAULT` | MEDIUM | [CWE-665](https://cwe.mitre.org/data/definitions/665.html) | A mutable default argument, shared across calls. | Default to None and create the value inside. |
| `PY-NO-TIMEOUT` | MEDIUM | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | A requests call without a timeout. | Pass timeout=(connect, read). |
| `PY-PRINT` | INFO | none | print() in application code. | Use logging. |
| `PY-SHELL-TRUE` | HIGH | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | A subprocess call with shell=True. | Pass an argument list and drop shell=True. |
| `PY-SQLI` | CRITICAL | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | SQL text built with formatting or concatenation from a variable. | Use bound parameters for values and an allow-list for identifiers. |
| `PY-STAR-IMPORT` | LOW | none | from module import *. | Import names explicitly. |
| `PY-SWALLOWED` | MEDIUM | [CWE-390](https://cwe.mitre.org/data/definitions/390.html) | An exception caught and silently ignored. | Log it or handle it. |
| `PY-SYNTAX` | HIGH | none | A Python file that does not parse. | Fix the syntax error. |
| `PY-TLS-OFF` | HIGH | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) | TLS certificate verification turned off (verify=False). | Fix the certificate chain instead. |
| `PY-UNAWAITED` | HIGH | [CWE-252](https://cwe.mitre.org/data/definitions/252.html) | A coroutine created but never awaited, so it never runs. | await it, or schedule it with asyncio.create_task(). |
| `PY-UNREACHABLE` | LOW | [CWE-561](https://cwe.mitre.org/data/definitions/561.html) | Code after return, raise, break or continue. | Remove it, or fix the control flow. |
| `PY-UNSAFE-DESERIALIZE` | HIGH | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | pickle, marshal or shelve loading data that may be untrusted. | Use JSON or another safe format. |
| `PY-UTCNOW` | INFO | [CWE-477](https://cwe.mitre.org/data/definitions/477.html) | datetime.utcnow(), deprecated and timezone-naive. | Use datetime.now(timezone.utc). |
| `PY-WEAK-HASH` | LOW | [CWE-328](https://cwe.mitre.org/data/definitions/328.html) | MD5 or SHA-1 used where security may depend on it. | Use SHA-256 or better; bcrypt or argon2 for passwords. |
| `PY-YAML-LOAD` | HIGH | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | yaml.load without a safe Loader. | Use yaml.safe_load. |
| `QA-NO-CI` | INFO | none | No CI pipeline configuration found. | Add a CI workflow that runs the tests. |
| `QA-NO-TESTS` | MEDIUM | none | No test files found. | Add tests, starting with the API contract and auth paths. |
| `RS-TODO` | MEDIUM | [CWE-248](https://cwe.mitre.org/data/definitions/248.html) | todo!() or unimplemented!(), which panic at runtime. | Implement it, or return an error. |
| `RS-UNSAFE` | MEDIUM | none | A Rust unsafe block without a safety justification. | Document the invariants it relies on, or remove it. |
| `RS-UNWRAP` | LOW | [CWE-248](https://cwe.mitre.org/data/definitions/248.html) | unwrap(), which panics on None or Err. | Propagate with ? or handle the case. |
| `SECRET` | CRITICAL | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | A hard-coded credential: API key, token, private key, password or connection string. | Move it to the environment or a secret manager, and rotate it. |
| `SRC-HIDDEN-UNICODE` | HIGH | [CWE-451](https://cwe.mitre.org/data/definitions/451.html) | Invisible Unicode in source: tag characters hiding text, or bidirectional controls that make code read differently than it runs. | Remove it, or write it as an escape sequence inside the string. |
| `TEST-ASSERTTRUE-VALUE` | MEDIUM | none | assertTrue(x, expected), which only checks that x is truthy. | Use assertEqual(x, expected). |
| `TEST-DEAD-ASSERT` | MEDIUM | [CWE-561](https://cwe.mitre.org/data/definitions/561.html) | A check placed after the call expected to raise, inside the raises block, so it never runs. | Move the check after the with block. |
| `TEST-EMPTY` | LOW | [CWE-1071](https://cwe.mitre.org/data/definitions/1071.html) | A test with no body, which always passes. | Write the test, or mark it skipped with a reason. |
| `TEST-FOCUSED` | MEDIUM | none | A focused test (.only, fit, fdescribe) that makes the runner skip the rest. | Remove .only before committing. |
| `TEST-MOCK-NO-ASSERT` | MEDIUM | [CWE-571](https://cwe.mitre.org/data/definitions/571.html) | A mock method used as if it were an assertion; it returns a truthy mock and checks nothing. | Use the real assertion method (assert_called_once_with and similar). |
| `TEST-NO-MATCHER` | MEDIUM | [CWE-1164](https://cwe.mitre.org/data/definitions/1164.html) | expect(...) with no matcher, which checks nothing. | Add the matcher: expect(x).toBe(...). |
| `TEST-REMOVED-ALIAS` | LOW | [CWE-477](https://cwe.mitre.org/data/definitions/477.html) | A unittest assertion alias removed in Python 3.12. | Use the current name (assertEqual, assertTrue, ...). |
| `TEST-SELF-COMPARE` | MEDIUM | [CWE-571](https://cwe.mitre.org/data/definitions/571.html) | An assertion that compares a value with itself. | Compare against the expected value. |
| `TEST-SHADOWED` | MEDIUM | [CWE-561](https://cwe.mitre.org/data/definitions/561.html) | A test function defined twice; the first never runs. | Rename one of them. |
| `TEST-UNAWAITED-ASSERTION` | MEDIUM | [CWE-252](https://cwe.mitre.org/data/definitions/252.html) | An async assertion whose promise nobody awaits; the test ends before it runs. | await expect(...). |
| `TF-IAM-WILDCARD` | MEDIUM | [CWE-269](https://cwe.mitre.org/data/definitions/269.html) | An IAM policy allowing every action on every resource. | List the actions and resources it needs. |
| `TF-IMDSV1` | LOW | [CWE-1188](https://cwe.mitre.org/data/definitions/1188.html) | Instance metadata v1 allowed, so an SSRF can read the instance's cloud credentials. | Set http_tokens = "required". |
| `TF-OPEN-INGRESS` | MEDIUM | [CWE-284](https://cwe.mitre.org/data/definitions/284.html) | A security group or firewall rule that admits the whole internet. | Restrict the CIDR, or reach it through a bastion or VPN. |
| `TF-PUBLIC-BUCKET` | MEDIUM | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) | A bucket ACL that makes every object readable by anyone. | Use private ACLs; serve public files through a CDN with an origin identity. |
| `TF-PUBLIC-DB` | MEDIUM | [CWE-668](https://cwe.mitre.org/data/definitions/668.html) | A database with a public endpoint. | Set publicly_accessible = false. |
| `TF-UNENCRYPTED` | LOW | [CWE-311](https://cwe.mitre.org/data/definitions/311.html) | Storage encryption turned off. | Turn encryption on, with a KMS key. |
| `TODO` | INFO | [CWE-546](https://cwe.mitre.org/data/definitions/546.html) | An unfinished-work marker (TODO, FIXME, XXX, HACK). | Resolve it before release. |
| `TS-ANY` | LOW | none | The TypeScript any type. | Type it properly, or use unknown. |
| `TS-IGNORE` | LOW | none | A @ts-ignore or @ts-nocheck that suppresses type checking. | Fix the type error instead. |
| `WS-NO-AUTH` | MEDIUM | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) | A socket event handler that never checks the user or session. | Look up the authenticated user for the connection and check it. |
