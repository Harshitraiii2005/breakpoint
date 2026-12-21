"""docs/rules.md, generated from the rule registry (RULES in breakpoint_scan.py). A test fails when the file is stale.

usage: python tools/rules_doc.py           write docs/rules.md
       python tools/rules_doc.py --check   exit 1 if docs/rules.md is not what the registry generates"""

import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "rules.md"


def cell(text):
    return text.replace("|", "\\|")


def render(rules, severities):
    counts = Counter(r.severity for r in rules.values())
    out = [
        "# Rules",
        "",
        "Generated from `RULES` in `breakpoint_scan.py` by `tools/rules_doc.py`. Don't edit it by hand: change the",
        "registry and run `python tools/rules_doc.py`.",
        "",
        f"{len(rules)} rules. Severity is the highest the rule reports; context can lower it (a test file, a guard",
        "applied elsewhere). CWE is left out where no weakness class fits (tool status, code health, test quality).",
        "",
        "| Highest severity | Rules |",
        "|---|---|",
        *(f"| {s} | {counts[s]} |" for s in severities if counts[s]),
        "",
        "| Rule | Severity | CWE | What it finds | Fix |",
        "|---|---|---|---|---|",
    ]
    for rid in sorted(rules):
        r = rules[rid]
        cwe = f"[CWE-{r.cwe}](https://cwe.mitre.org/data/definitions/{r.cwe}.html)" if r.cwe else "none"
        out.append(f"| `{rid}` | {r.severity} | {cwe} | {cell(r.description)} | {cell(r.fix)} |")
    return "\n".join(out) + "\n"


def main(argv):
    sys.path.insert(0, str(ROOT))
    import breakpoint_scan

    text = render(breakpoint_scan.RULES, breakpoint_scan.SEVERITIES)
    if "--check" in argv:
        if not DOC.is_file() or DOC.read_text(encoding="utf-8") != text:
            print("docs/rules.md is stale: run python tools/rules_doc.py", file=sys.stderr)
            return 1
        return 0
    DOC.parent.mkdir(exist_ok=True)
    DOC.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
