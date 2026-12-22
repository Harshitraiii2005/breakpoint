"""git in the scanned folder, with every program the folder's own git config could name switched off."""

import functools
import os
import re
import subprocess
from pathlib import Path


@functools.cache
def git_env(root: Path | str) -> dict[str, str]:
    """Environment for git in the scanned folder. A copied folder brings its own .git/config and hooks, and git runs
    programs
    they name (fsmonitor, filters, hooks, transports): every one of those is switched off here."""
    off = {"core.fsmonitor": "false", "core.hooksPath": os.devnull, "core.pager": "cat"}
    env = os.environ | {
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_TERMINAL_PROMPT": "0",
    }
    out = subprocess.run(
        ["git", "-C", str(root), "config", "--list", "--show-scope", "--name-only", "-z"],
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=30,
        check=True,
    ).stdout.split("\0")
    for scope, key in zip(out[::2], out[1::2], strict=False):
        if scope in ("local", "worktree") and (
            m := re.fullmatch(r"(?s)(filter\..*\.)(?:clean|smudge|process|required)", key)
        ):
            off |= {m[1] + "clean": "", m[1] + "smudge": "", m[1] + "process": "", m[1] + "required": "false"}
    count = env.get("GIT_CONFIG_COUNT", "")  # the user's own (CI sets safe.directory this way)
    kept = int(count) if count.isdecimal() else 0
    env["GIT_CONFIG_COUNT"] = str(kept + len(off))
    for i, (k, v) in enumerate(off.items(), kept):
        env |= {f"GIT_CONFIG_KEY_{i}": k, f"GIT_CONFIG_VALUE_{i}": v}
    return env


def git_out(root: Path | str, *args: str) -> str:
    """What a git command in the scanned folder prints; raises CalledProcessError if it fails."""
    return subprocess.run(
        ["git", "-C", str(root), "-c", "core.quotePath=false", *args],
        env=git_env(root),
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=120,
        check=True,
    ).stdout


def git_tree_holds(root: Path | str) -> bool:
    """True when git's work tree is the scanned folder or a folder above it. A .git file or core.worktree can point git
    at another folder; its file list would then name files that are not here."""
    top = git_out(root, "rev-parse", "--show-toplevel").strip()
    return bool(top) and Path(root).resolve().is_relative_to(Path(top).resolve())


def changed_lines(root: Path, ref: str) -> dict[str, set[int] | None]:
    """{repo-relative file: set of changed lines, or None for a new untracked file} since merge-base(ref, HEAD)."""

    def git(*args: str) -> str:
        return git_out(root, *args)

    try:
        git("rev-parse", "--is-inside-work-tree")
    except subprocess.CalledProcessError:
        raise ValueError(f"{root} is not a git repository") from None
    if not git_tree_holds(root):
        raise ValueError(f"git's work tree for {root} is another folder (a .git file or core.worktree points there)")
    try:
        git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    except subprocess.CalledProcessError:
        raise ValueError(f"unknown git ref {ref!r}") from None
    try:
        base = git("merge-base", ref, "HEAD").strip()
    except subprocess.CalledProcessError:
        base = ref  # unrelated history or shallow clone: diff against the ref itself
    changed: dict[str, set[int] | None] = {}
    cur: str | None = None
    lines: set[int] = set()
    for line in git(
        "diff",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--ignore-submodules=all",
        "--relative",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        base,
        "--",
    ).splitlines():
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else None  # '+++ /dev/null' = deleted
            if cur:
                changed[cur] = lines = set()
        elif line.startswith("@@") and cur:
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
            if m:
                start = int(m.group(1))
                lines.update(range(start, start + int(m.group(2) or 1)))
    for f in git("ls-files", "-z", "-o", "--exclude-standard").split("\0"):
        if f:
            changed[f] = None
    return {f: v for f, v in changed.items() if os.path.lexists(Path(root, f))}  # only files that are here
