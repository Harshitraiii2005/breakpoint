"""
breakpoint - local, zero-dependency full-stack bug scanner and release gate.

  breakpoint scan [PATH]                                code, secrets, API contract, deployment, config
  breakpoint scan . --diff origin/main                  only findings on lines changed since the merge-base
  breakpoint scan . --write-baseline bp-baseline.json   accept today's findings ...
  breakpoint scan . --baseline bp-baseline.json         ... and fail only on new ones
  breakpoint scan . --format sarif -o breakpoint.sarif  GitHub / GitLab / Azure DevOps code scanning
  breakpoint scan . --deps                              known CVEs in lockfiles (sends name+version to api.osv.dev;
                                                        answers cached 24 h in ~/.cache/breakpoint, delete it to
refresh)
  breakpoint scan . --url http://localhost:8000         live probing, read-only GETs
  breakpoint scan . --url http://staging:8000 --fuzz    + malformed POST/PUT/PATCH bodies (WRITES DATA)
  breakpoint scan . --llm                               AI review of the riskiest files (ANTHROPIC_API_KEY)

Config: PATH/.breakpoint.toml  (exclude, disable, severity, fail_on, min_severity).
Suppress one line with a comment containing: breakpoint-ignore
Exit: 0 pass, 1 a finding at/above --fail-on (default HIGH), 2 usage/config error.
Stdlib only, Python 3.11+. Install with `pipx install breakpoint-scan`, or run this file directly.
"""

__version__ = "1.1.3"
