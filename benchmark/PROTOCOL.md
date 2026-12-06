# Benchmark protocol

Written and committed on 2026-12-06, before any repo below was scanned. The commit that adds this file is tagged `bench-freeze`.

## Frozen tool

breakpoint 1.0.3 (`breakpoint_scan.py`, sha256 in `env.json`; identical to the `v1.0.3` release). Every rule change after `bench-freeze` is a post-hoc fix. Post-hoc fixes are reported in their own before/after table and never mixed into the headline numbers.

## Repos

The selection rule and every candidate, with the reason each was excluded, are in `repos.json`. 30 well-known repos were checked; 12 passed, exactly the 4 DEV + 8 SEALED needed, so no further choice was made.

DEV or SEALED was assigned by seeded random choice: one DEV repo per stack. Anyone can rerun it:

```python
import random
stacks = [["fastapi/full-stack-fastapi-template", "mealie-recipes/mealie"],
          ["apache/answer", "casdoor/casdoor", "usememos/memos"],
          ["Mintplex-Labs/anything-llm", "hoppscotch/hoppscotch", "louislam/uptime-kuma"],
          ["ChatGPTNextWeb/NextChat", "gethomepage/homepage", "linkwarden/linkwarden", "umami-software/umami"]]
rng = random.Random(42)
print([rng.choice(sorted(s)) for s in stacks])  # the 4 DEV repos; the other 8 are SEALED
```

- **DEV** repos may be used to tune rules.
- **SEALED** repos are scanned exactly once per frozen version. Their results never drive a rule change, except as a labelled post-hoc fix.
- **Acme Shop** (the planted-bug demo) is a regression suite only: tuned on, not held out, never in the headline.

## Precision (SEALED)

1. **Runs:** each repo, checked out at its pinned sha, gets two runs: `breakpoint scan <repo> --format json`, and the same with `--deps`. The output is saved unmodified, with its sha256 recorded at scan time.
2. **Sampling (seed 42):** samples are drawn per repo from the `--deps` run, with findings sorted by (rule, file, line).
   - All CRITICAL findings, or 15 random ones if there are more.
   - Then HIGH, MEDIUM and LOW split the rest of a 50-finding budget equally. When a stratum runs out, its unused share passes to the others.
   - INFO is not sampled.
3. **Labels:**
   - **TP:** the defect or condition the finding describes is present at that location.
   - **FP:** it is not.
   - **UNCLEAR:** the code alone can't settle it.
   - Every label carries a one-line reason. Whether the severity is right is not judged.
4. **Reporting:**
   - Precision per severity and per rule, with Wilson 95% intervals.
   - Both strict (UNCLEAR counts as FP) and lenient (UNCLEAR excluded).
   - Every rule under 80% is listed.
   - Every percentage shows its n.
5. **Human spot-check:** a random 20% of labels (seed 42), plus every UNCLEAR, is flagged for review by a person.

## Mutation recall (SEALED)

`mutators/mutators.py` defines 12 single-line mutations. `mutators/run.py select` pooled every candidate site across the SEALED repos and drew up to 20 per mutator (seed 42) into `mutations.json`, committed before any mutated scan. A mutation counts as **detected** only when the static scan of the mutated tree has a finding absent from that repo's recorded baseline, in the mutated file, within 3 lines of the mutated line.

## Historical vulnerabilities

- **Pool:** `historical_pool.json` holds every published GitHub security advisory of the DEV and SEALED repos plus five widely deployed projects (open-webui, outline, gitea, langflow, 1Panel) that names a fix commit. That's 174 advisories.
- **Scope:** decided from the advisory's CWEs alone, using the CWE-to-rule table in `historical.py`, before any scan. Advisories that list no CWE are classified by keywords in the summary. Anything without a mapped rule is out of scope; that includes path traversal, SSRF, IDOR, CSRF, open redirect and DoS.
- **Two sets,** both in `historical.json` and committed before any scan:
  - **random20:** 20 advisories drawn with seed 42. It shows how much of a real vulnerability stream is in scope at all.
  - **census:** every in-scope advisory, 51 of the 174. It measures recall.
- **Caught:** the static scan of a fix commit's parent has a finding of a mapped rule, in a file the fix changed, within 5 lines of a line the fix removed or of the point where it inserted code. When an advisory has several fix commits, each parent is scanned, and the advisory is caught if any of them is.
- **Lenient:** any mapped-rule finding anywhere in a changed file. This is reported as a secondary number.

## Disclosure

These are real, widely deployed projects, so the following rules apply to security findings labelled TP:

- **Private report first:** a code-level weakness (injection, hardcoded secret, missing auth, path traversal, unsafe deserialization, SSRF, credentialed CORS and the like) is reported privately to the maintainers, through their security policy, before any detail is published.
- **Withheld locations:** until the issue is fixed, or 90 days have passed, the public `labels.csv` withholds its file and line. Rule, severity and label stay, so the precision numbers can still be checked.
- **Raw output stays local:** raw scan output is not committed until disclosure is finished. Its sha256 is committed at scan time, so it can't be quietly changed later. `reproduce.sh` regenerates it from the pinned commits.
- **Known dependency CVEs (`DEP-VULN`)** are public already and are not withheld.
