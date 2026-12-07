# Changelog

## 1.0.7 (unreleased)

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

## 1.0.6

- XSS sanitizer skip applies per sink, not per file. See the GitHub release notes for 1.0.6 and earlier.
