"""The command line: breakpoint scan PATH [options] (ADR 0001: cli layer)."""

import argparse
import contextlib
import fnmatch
import hashlib
import json
import os
import subprocess
import sys
import time
from dataclasses import asdict
from pathlib import Path

from breakpoint import __version__
from breakpoint.core.config import in_diff, load_baseline, load_config, write_baseline
from breakpoint.core.files import is_agent_file, list_files, off_limits, real_dir
from breakpoint.core.git import changed_lines
from breakpoint.core.model import RANK, SEVERITIES, Finding, disable_color, plain
from breakpoint.legacy import Scanner, rule_ids
from breakpoint.report import report_text, to_sarif


def main(argv=None, settings=None):
    ap = argparse.ArgumentParser(prog="breakpoint", description="Local full-stack bug scanner and release gate")
    ap.add_argument("--version", action="version", version=f"breakpoint {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("scan", help="scan a project directory")
    sp.add_argument("path", nargs="?", default=".")
    sp.add_argument("--config", help="config file (default: PATH/.breakpoint.toml)")
    sp.add_argument(
        "--untrusted",
        action="store_true",
        help="scanning code you don't trust: ignore its .breakpoint.toml, breakpoint-ignore comments and .gitignore,"
        " and exit 1 if any file was not fully checked",
    )
    sp.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    sp.add_argument("--json", action="store_const", const="json", dest="format", help="same as --format json")
    sp.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    sp.add_argument(
        "--min-severity",
        type=str.upper,
        choices=SEVERITIES,
        help="hide findings below this (display only; default INFO)",
    )
    sp.add_argument(
        "--fail-on", type=str.upper, choices=SEVERITIES, help="exit 1 if any finding is at or above this (default HIGH)"
    )
    sp.add_argument("--diff", metavar="REF", help="only report findings on lines changed since the merge-base with REF")
    sp.add_argument("--baseline", metavar="FILE", help="hide findings recorded in this baseline file")
    sp.add_argument("--write-baseline", metavar="FILE", help="record every current finding as accepted, then exit 0")
    sp.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=getattr(os, "process_cpu_count", os.cpu_count)() or 1,
        help="worker processes for the per-file pass (default: CPU count)",
    )
    sp.add_argument(
        "--deps",
        action="store_true",
        help="look up known CVEs for lockfile dependencies (sends names+versions to api.osv.dev)",
    )
    sp.add_argument("--url", help="base URL of the running app for live probing (read-only GETs)")
    sp.add_argument(
        "--fuzz",
        action="store_true",
        help="with --url: also send malformed POST/PUT/PATCH bodies (WRITES DATA; staging only)",
    )
    sp.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="an incomplete scan (stopped early; with --untrusted, any file not fully checked) exits by its findings,"
        " not 1",
    )
    sp.add_argument("--llm", action="store_true", help="AI review of the riskiest files (needs ANTHROPIC_API_KEY)")
    sp.add_argument("--llm-max-files", type=int, default=15)
    sp.add_argument("--model", default=os.environ.get("BREAKPOINT_MODEL", "claude-sonnet-5-5"))
    sp.add_argument("--no-color", action="store_true")
    a = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # a name this terminal's encoding lacks is escaped, not a crash
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")

    def stop(why):
        ap.exit(2, f"breakpoint: {plain(why)}\n")

    root = Path(a.path)
    if not root.is_dir():
        stop(f"not a directory: {root}")
    try:
        cfg = load_config(root, a.config, rule_ids()) if a.config or not a.untrusted else {}
    except (OSError, ValueError) as e:
        stop(f"bad config: {e}")
    fail_on = (a.fail_on or str(cfg.get("fail_on", "HIGH"))).upper()
    min_sev = (a.min_severity or str(cfg.get("min_severity", "INFO"))).upper()
    overrides = {k: str(v).upper() for k, v in cfg.get("severity", {}).items()}
    bad = [s for s in (fail_on, min_sev, *overrides.values()) if s not in RANK]
    if bad:
        stop(f"unknown severity {bad[0]!r} (use one of {', '.join(SEVERITIES)})")
    changed = None
    if a.diff:  # resolve before the scan so a bad ref fails fast
        try:
            changed = changed_lines(root, a.diff)
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            detail = ((getattr(e, "stderr", "") or str(e)).strip().splitlines() or ["git failed"])[0]
            stop(f"--diff {a.diff} failed: {detail}")
    if a.fuzz and not a.url:
        stop("--fuzz needs --url")
    if a.no_color or a.format != "text" or a.output or not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        disable_color()

    baseline = a.baseline or (cfg.get("baseline") and root / str(cfg["baseline"]))  # config path: relative to the repo
    if baseline and not a.baseline and (why := off_limits(root.resolve(), root.resolve() / str(cfg["baseline"]))):
        stop(f"bad config: baseline {why}")
    for target in filter(None, (a.output, a.write_baseline)):  # the repo can't choose where our report is written
        t = Path(os.path.abspath(target))
        if (
            t.is_symlink()
            and real_dir(t.parent).is_relative_to(root.resolve())
            and not t.resolve().is_relative_to(root.resolve())
        ):
            stop(f"{target} is a link in the scanned folder that points outside it; not writing there")
    exclude = list(cfg.get("exclude", []))
    for own in (baseline, a.write_baseline):  # never scan breakpoint's own output
        if own and Path(own).resolve().is_relative_to(root.resolve()):
            exclude.append(Path(own).resolve().relative_to(root.resolve()).as_posix())

    t0 = time.monotonic()
    sc = Scanner(root, exclude, not a.untrusted, settings=settings)
    try:
        sc.run_static(max(1, a.jobs))
        if a.url and not sc.ended:
            sc.probe(a.url, a.fuzz)
        if a.deps and not sc.ended:
            sc.check_deps()
        if a.llm and not sc.ended:
            sc.llm_pass(a.llm_max_files, a.model, changed)
    except KeyboardInterrupt:
        return 130

    fs, hidden = [], sc.ignored
    would_block = sum(
        RANK[f.sev] <= RANK[(a.fail_on or "HIGH").upper()] for f in sc.findings
    )  # before the repo's own config
    for f in sc.findings:
        if any(fnmatch.fnmatch(f.rule, d) for d in cfg.get("disable", [])):
            hidden += 1
            continue
        for pat, sev in overrides.items():
            if fnmatch.fnmatch(f.rule, pat):
                f.sev = sev
        fs.append(f)
    sc.stats["hidden_blocking"] = max(0, would_block - sum(RANK[f.sev] <= RANK[fail_on] for f in fs))
    if a.write_baseline:
        n = write_baseline(a.write_baseline, fs)
        print(f"breakpoint: wrote {n} accepted findings to {a.write_baseline}", file=sys.stderr)
        return 0
    if baseline:
        try:
            known = load_baseline(baseline)
        except (OSError, ValueError, KeyError, TypeError) as e:
            stop(f"bad baseline {baseline}: {e}")
        kept = []
        for f in fs:  # a Counter, so 2 accepted copies of a line never hide a 3rd new one
            if known[f.fp] > 0 and not f.rule.startswith("BREAKPOINT-"):
                known[f.fp] -= 1
            else:
                kept.append(f)
        sc.stats["baselined"] = len(fs) - len(kept)
        fs = kept
    if changed is not None:
        for rel in sorted(changed):  # added or edited agent files: they act on their own, so a human should read them
            if is_agent_file(rel) and (root / rel).is_file():
                f = Finding(
                    "MEDIUM",
                    "AGENT-CONFIG-CHANGED",
                    rel,
                    1,
                    f"AI agent file {'added' if changed[rel] is None else 'changed'} in this diff: "
                    "agents load it with no prompt, so review it like code",
                    "Read every line, including hidden characters (cat -A), before merging",
                    "",
                )
                f.fp = hashlib.sha256(f"{f.rule}|{rel}".encode("utf-8", "surrogatepass")).hexdigest()[:20]
                if not any(fnmatch.fnmatch(f.rule, d) for d in cfg.get("disable", [])):
                    for pat, sev in overrides.items():
                        if fnmatch.fnmatch(f.rule, pat):
                            f.sev = sev
                    fs.append(f)
        api_touched = bool({sc.rel(r.file) for r in sc.routes} & changed.keys())
        kept = [f for f in fs if in_diff(f, changed, api_touched)]
        sc.stats["outside_diff"] = len(fs) - len(kept)
        fs = kept
    fs.sort(key=lambda f: (RANK[f.sev], f.file, f.line))
    left_out = (
        len(list_files(sc.root, (), sc.trust)) - len(list_files(sc.root, cfg["exclude"], sc.trust))
        if cfg.get("exclude")
        else 0
    )
    if hidden or left_out:
        sc.stats["hidden"], sc.stats["excluded"] = hidden, left_out

    # the report file is closed when done; stdout is left open
    with open(a.output, "w", encoding="utf-8") if a.output else contextlib.nullcontext(sys.stdout) as out:
        shown = [f for f in fs if RANK[f.sev] <= RANK[min_sev]]
        if a.format == "json":
            json.dump(
                {
                    "tool": "breakpoint",
                    "version": __version__,
                    "stats": sc.stats,
                    "findings": [asdict(f) for f in shown],
                },
                out,
                indent=2,
            )
            print(file=out)
        elif a.format == "sarif":
            json.dump(to_sarif(shown), out, indent=2)
            print(file=out)
        else:
            report_text(fs, sc.stats, min_sev, fail_on, time.monotonic() - t0, out)
    # a scan that ended early (BREAKPOINT-TIMEOUT) fails the gate whatever --fail-on says, unless --allow-incomplete;
    # under --untrusted so does any file left unread (a repo built to dodge a check by crashing or stalling it, or by
    # padding a source file past the size limit). sc.findings and sc.unread, not fs: the scanned repo's config,
    # baseline or --diff can't hide these.
    incomplete = sc.ended or (
        a.untrusted
        and (sc.unread or any(f.rule in ("BREAKPOINT-TIMEOUT", "BREAKPOINT-FILE-ERROR") for f in sc.findings))
    )
    return 1 if (incomplete and not a.allow_incomplete) or any(RANK[f.sev] <= RANK[fail_on] for f in fs) else 0
