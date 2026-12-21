# Releases planned

A version tag publishes to PyPI only if its version is listed in the table below. Adding a row is the maintainer's written approval for that one release; CI (`tools/check_release.py`) refuses any other tag before anything is uploaded, and the `pypi` GitHub environment then waits for the maintainer to approve the deployment.

Add the row in its own commit on main, before tagging. Released versions stay listed.

| Version | Approved by | Date | Notes |
|---|---|---|---|
| 1.1.3 | Harshit Rai (maintainer) | 2026-12-21 | released |

1.1.2 is deliberately not listed: it was published by mistake on 2026-12-21 (see `RELEASE_LOG.md`), and this file exists so that can't happen again.
