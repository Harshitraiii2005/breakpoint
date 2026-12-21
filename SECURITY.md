# Security policy

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on https://github.com/Harshitraiii2005/breakpoint (private vulnerability reporting is on). Please don't open a public issue.

Useful to include: the breakpoint version (`breakpoint --version`), the command you ran, and a minimal folder or file that shows the problem. A harmless payload (`touch /tmp/marker`) is enough to prove code execution.

## What counts

breakpoint treats the folder it scans as hostile. In scope:

- anything in a scanned folder that makes breakpoint run a program, read or write outside that folder, or hang or crash the scan;
- output a scanned folder can forge or use against the person running breakpoint (terminal escapes, fake CI annotations, a false "pass");
- the release pipeline itself (a way to publish a version without the maintainer's approval).

Out of scope: vulnerabilities breakpoint fails to *find* in the code it scans. Those are missed detections; open a normal issue.

## Response

- Acknowledgement within **7 days**.
- A fix or a mitigation plan within **30 days** for a confirmed CRITICAL or HIGH issue, then a GitHub Security Advisory with credit, unless you prefer to stay anonymous.
- We publish an advisory when a fix ships, or after 90 days, whichever comes first.

## Supported versions

Only the latest release gets security fixes. Every release before 1.1.3 (1.0.0–1.0.4, 1.0.6–1.0.8 and 1.1.2) can run a program named in a scanned folder's own `.git/config`; upgrade to 1.1.3 or later.

## Release safety

A version is published only when it is listed in [RELEASES_PLANNED.md](RELEASES_PLANNED.md), its tag equals `__version__` and points at main (checked in CI before any upload), and the maintainer approves the deployment in the protected `pypi` environment. Publishing uses PyPI Trusted Publishing; no token is stored.
