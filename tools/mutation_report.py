"""The mutation score of breakpoint/core/ from mutmut's results (mutants/**/*.meta), as Markdown.

Score = killed / (killed + survived), where killed includes timeouts, segfaults and type-check catches (the tests or
the run stopped the mutant). Mutants with no covering test, skipped or not checked are counted but not scored.
Lists the 10 functions with the most surviving mutants, each with its first survivor's diff (`mutmut show`).

usage: python tools/mutation_report.py [MUTANTS_DIR]   (run where mutmut ran; mutmut must be installed for the diffs)"""
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

KILLED = {1, 3, 36, 37, -24, 24, 152, 255, -11, -9}  # mutmut 3.10 stats.status_by_exit_code: killed/timeout/caught
SURVIVED = {0}


def statuses(mutants):
    out = {}
    for meta in sorted(Path(mutants).rglob("*.meta")):
        out.update(json.loads(meta.read_text())["exit_code_by_key"])
    return out


def main():
    codes = statuses(sys.argv[1] if len(sys.argv) > 1 else "mutants")
    if not codes:
        sys.exit("no mutmut results (mutants/**/*.meta): did mutmut run?")
    killed = sorted(k for k, c in codes.items() if c in KILLED)
    survived = sorted(k for k, c in codes.items() if c in SURVIVED)
    other = Counter(str(c) for c in codes.values() if c not in KILLED | SURVIVED)
    scored = len(killed) + len(survived)
    print("## Mutation score, breakpoint/core/ (mutmut)\n")
    print(f"{100 * len(killed) / scored:.1f}% ({len(killed)} killed of {scored} scored; {len(codes)} mutants)"
          if scored else f"no scored mutants ({len(codes)} mutants)")
    if other:
        print("\nNot scored, by mutmut exit code: " + ", ".join(f"{c}: {n}" for c, n in other.most_common()))
    worst(survived)


def worst(survived):
    """The 10 functions with the most survivors, each with its first survivor's diff."""
    by_fn = Counter(k.rsplit("__mutmut_", 1)[0] for k in survived)
    print("\n### Functions with the most surviving mutants\n")
    for fn, n in by_fn.most_common(10):
        first = next(k for k in survived if k.startswith(fn + "__mutmut_"))
        diff = subprocess.run(["mutmut", "show", first], capture_output=True, text=True).stdout.strip()
        print(f"- `{fn}`: {n} survived; first: `{first}`\n\n```diff\n{diff or '(mutmut show gave nothing)'}\n```\n")


if __name__ == "__main__":
    main()
