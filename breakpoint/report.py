"""The human-readable report and SARIF output (ADR 0001: report layer)."""

import urllib.parse
from collections import Counter

from breakpoint import __version__
from breakpoint.legacy import (
    COLOR,
    RANK,
    SEVERITIES,
    plain,
)

BANNER = r"""
  ____                 _    ____       _       _
 | __ ) _ __ ___  __ _| | _|  _ \ ___ (_)_ __ | |_
 |  _ \| '__/ _ \/ _` | |/ / |_) / _ \| | '_ \| __|
 | |_) | | |  __/ (_| |   <|  __/ (_) | | | | | |_
 |____/|_|  \___|\__,_|_|\_\_|   \___/|_|_| |_|\__|
   break it before production does
"""


def report_text(fs, stats, min_sev, fail_on, elapsed, out):
    shown = [f for f in fs if RANK[f.sev] <= RANK[min_sev]]
    print(BANNER, file=out)
    for sev in SEVERITIES:
        group = [f for f in shown if f.sev == sev]
        if not group:
            continue
        print(f"{COLOR[sev]} {sev} {COLOR['reset']} {COLOR['bold']}{len(group)}{COLOR['reset']}", file=out)
        for f in group:
            loc = plain(f"{f.file}:{f.line}" if f.line else f.file)
            print(f"  {COLOR['dim']}{f.rule:<24}{COLOR['reset']} {loc}\n    {plain(f.msg)}", file=out)
            if f.fix:
                print(f"    {COLOR['green']}fix:{COLOR['reset']} {plain(f.fix)}", file=out)
        print(file=out)
    counts = Counter(f.sev for f in fs)
    extra = "".join(
        f" | {stats[k]} {label}"
        for k, label in (
            ("probed", "endpoints probed"),
            ("deps", "dependencies checked"),
            ("baselined", "baselined"),
            ("outside_diff", "outside diff"),
        )
        if k in stats
    )
    print("-" * 60, file=out)
    print("  " + "  ".join(f"{COLOR[s]} {s} {counts[s]} {COLOR['reset']}" for s in SEVERITIES), file=out)
    print(
        f"  {stats.get('files', 0)} files | {stats.get('routes', 0)} routes | {stats.get('calls', 0)} frontend calls"
        f"{extra} | {elapsed:.1f}s",
        file=out,
    )
    if "hidden" in stats:
        n, x = stats["hidden"], stats["excluded"]
        print(
            f"  {n} finding{'s' * (n != 1)} and {x} file{'s' * (x != 1)} hidden by this repo's own config and "
            f"ignore comments; "
            "--untrusted shows them",
            file=out,
        )
    blockers = sum(1 for f in fs if RANK[f.sev] <= RANK[fail_on])
    if n := sum(f.rule in ("BREAKPOINT-TIMEOUT", "BREAKPOINT-FILE-ERROR", "BREAKPOINT-CHECK-FAILED") for f in fs):
        print(f"  {n} files or checks did not finish, so this result is incomplete (see BREAKPOINT-*)", file=out)
    off = stats.get("hidden_blocking", 0)
    off = (
        f", but {off} finding{'s' * (off != 1)} would block without this repo's own config (--untrusted)" if off else ""
    )
    print(
        f"  verdict: {COLOR['HIGH']}BLOCK RELEASE ({blockers} findings at or above {fail_on}){off}{COLOR['reset']}"
        if blockers
        else f"  verdict: {COLOR['green']}pass, nothing at or above {fail_on}{COLOR['reset']}{off}",
        file=out,
    )


def to_sarif(fs):
    level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    results = []
    for f in fs:
        loc = {
            "artifactLocation": {"uri": urllib.parse.quote(f.file, errors="surrogateescape") if f.file != "-" else "."}
        }
        if f.line:
            loc["region"] = {"startLine": f.line}
        results.append(
            {
                "ruleId": f.rule,
                "level": level[f.sev],
                "message": {"text": f"[{f.sev}] {f.msg}" + (f" Fix: {f.fix}" if f.fix else "")},
                "locations": [{"physicalLocation": loc}],
                "partialFingerprints": {"breakpointFingerprint/v1": f.fp},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "breakpoint",
                        "version": __version__,
                        "rules": [{"id": r, "shortDescription": {"text": r}} for r in sorted({f.rule for f in fs})],
                    }
                },
                "results": results,
            }
        ],
    }
