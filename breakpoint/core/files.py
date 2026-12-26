"""Which files a scan reads, and reading them: git's file list or a walk, links and devices refused."""

import fnmatch
import functools
import os
import re
import stat
import subprocess
from collections.abc import Iterable
from pathlib import Path

from breakpoint.core.git import git_out, git_tree_holds

JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}
TS_EXT = {".ts", ".tsx"}
CODE_EXT = JS_EXT | {".py", ".go", ".rs", ".java", ".rb", ".php"}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".mypy_cache",
    ".pytest_cache",
    "target",
    "vendor",
    ".idea",
    ".vscode",
    "coverage",
}


BINARY_EXT = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".svg",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".mp4",
    ".mp3",
    ".webp",
    ".pyc",
    ".so",
    ".dll",
    ".exe",
    ".bin",
    ".map",
}


LOCK_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
    "go.sum",
    "Pipfile.lock",
    "composer.lock",
    "uv.lock",
}


# Files that Claude Code, Codex, Gemini CLI, Cursor, Copilot, Windsurf, Cline and friends load on their own when a repo
# is opened. Text in them is read as instructions; settings in them can run commands with no prompt. AI Hulud
# (AIR Security, Dec 2026) spread by committing exactly these files into hijacked repositories.
AGENT_INSTRUCTIONS = re.compile(
    r"(?i)(?:^|/)(?:agents?|claude(?:\.local)?|gemini|copilot-instructions)\.md$|"
    r"(?:^|/)\.(?:cursorrules|windsurfrules|clinerules|augment-guidelines)$|"
    r"(?:^|/)\.clinerules/|^\.github/(?:instructions|prompts|chatmodes|agents)/[^/]+\.md$|"
    r"(?:^|/)\.(?:cursor|windsurf|roo|amazonq|continue|augment|kiro|junie)/(?:[\w.-]+/)*[^/]+\.(?:mdc?|txt)$|"
    r"(?:^|/)\.(?:claude|gemini|codex)/(?:commands|agents|skills|prompts)/(?:[\w.-]+/)*[^/]+\.(?:md|toml)$"
)


AGENT_CONFIG = re.compile(
    r"(?:^|/)\.(?:claude/settings(?:\.local)?|gemini/settings|cursor/(?:mcp|hooks|environment)|windsurf/(?:mcp|hooks)|"
    r"vscode/(?:mcp|tasks|settings)|amazonq/(?:mcp|default)|kiro/settings/mcp|mcp|roo/mcp)\.json$|"
    r"(?:^|/)(?:\.claude\.json|Code/User/(?:mcp|tasks|settings)\.json|\.codeium/windsurf/(?:hooks|mcp_config)\.json)$|"
    r"(?:^|/)\.codex/config\.toml$"
)


AGENT_KEEP = re.compile(r"(?:^|/)\.vscode/(?:mcp|tasks|settings)\.json$")  # .vscode is in SKIP_DIRS for everything else


def is_agent_file(rel: str) -> bool:
    return bool(AGENT_INSTRUCTIONS.search(rel) or AGENT_CONFIG.search(rel))


GENERATED_NAME = re.compile(r"\.pb(?:\.gw)?\.go$|[._]gen\.go$|^zz_generated|\.generated\.\w+$|_pb2(?:_grpc)?\.py$")
GENERATED_MARK = re.compile(
    r"(?im)^[ \t]*(?://|#|/?\*|<!--|--)[^\n]*(?:do not edit|@generated|"
    r"(?:file|code) (?:is |was )?(?:auto-?|automatically )?generated)"
)


def is_generated(p: Path, src: str) -> bool:
    """protoc/grpc-gateway/codegen output: nobody hand-edits it, so code rules don't apply. A repo can claim it for any
    file, so a scan with --untrusted ignores it (ScanBase.generated)."""
    return bool(GENERATED_NAME.search(p.name) or GENERATED_MARK.search("\n".join(src.splitlines()[:10])))


K8S_WORKLOAD = re.compile(
    r"(?m)^kind:\s*['\"]?(?:Pod|Deployment|StatefulSet|DaemonSet|ReplicaSet|ReplicationController|Job|CronJob)\b"
)
CI_FILE = re.compile(
    r"(?:^|/)(?:\.circleci/config|azure-pipelines[\w.-]*|bitbucket-pipelines|\.travis|\.drone)\.ya?ml$"
)


COMPOSE_NAME = re.compile(r"(docker-)?compose.*\.ya?ml$")
ENV_NAME = re.compile(r"\.env(\.(local|production|prod|staging|development))?$")
YAML = (".yml", ".yaml")


def ci_kind(rel: str, n: str, low: str, suffix: str) -> str | None:
    if (rel.startswith(".github/workflows/") and suffix in YAML) or n in ("action.yml", "action.yaml"):
        return "workflow"  # a composite action's run: steps are workflow scripts too
    if n.startswith("Jenkinsfile") or low.endswith(".jenkinsfile") or suffix == ".groovy":
        return "jenkins"
    if n.endswith(".gitlab-ci.yml") or (rel.startswith(".gitlab/") and suffix in YAML):
        return "gitlab"
    return "ci-other" if CI_FILE.search(rel) else None


def deploy_kind(rel: str, n: str, src: str) -> str | None:
    """The deploy-phase kind of a file (rules.registry.DEPLOY_KINDS), or None: the first match wins."""
    suffix, low = Path(n).suffix, n.lower()
    kind = ci_kind(rel, n, low, suffix)
    if kind:
        return kind
    if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
        return "dockerfile"
    if COMPOSE_NAME.match(n):
        return "compose"
    if suffix == ".tf":
        return "terraform"
    if suffix in YAML and K8S_WORKLOAD.search(src):
        return "k8s"
    if ENV_NAME.match(n):
        return "env"
    if n.startswith("requirements") and n.endswith(".txt"):
        return "requirements"
    return {"package.json": "package-json", "pyproject.toml": "pyproject"}.get(n)


def ci_config(rel: str, n: str, low: str, yaml: bool) -> bool:
    """CI workflows and actions, Jenkins, GitLab and other CI files."""
    return bool(
        (rel.startswith(".github/workflows/") and yaml)
        or n in ("action.yml", "action.yaml")
        or n.startswith("Jenkinsfile")
        or low.endswith(".jenkinsfile")
        or n.endswith((".groovy", ".gitlab-ci.yml"))
        or (rel.startswith(".gitlab/") and yaml)
        or CI_FILE.search(rel)
    )


def deploy_config(n: str, low: str, yaml: bool, src: str | None) -> bool:
    """Dockerfiles, compose, terraform, and Kubernetes YAML (by its kind:, or any YAML whose text could not be read)."""
    return bool(
        n.endswith(".tf")
        or low == "dockerfile"
        or low.startswith("dockerfile.")
        or low.endswith(".dockerfile")
        or re.match(r"(docker-)?compose.*\.ya?ml$", n)
        or (yaml and (src is None or K8S_WORKLOAD.search(src)))
    )


def config_file(rel: str, src: str | None) -> bool:
    """A file one of the config checks reads whole (see deploy_kind)."""
    n = rel.rpartition("/")[2]
    low, yaml = n.lower(), n.endswith((".yml", ".yaml"))
    return ci_config(rel, n, low, yaml) or deploy_config(n, low, yaml, src)


def off_limits(root: Path, p: Path) -> str | None:
    """Why p must not be opened, or None: a link that leaves the scanned folder (it could point at a private file), or a
    pipe
    or device (reading one can block for ever)."""
    try:
        mode = p.lstat().st_mode
        if stat.S_ISLNK(mode) or not real_dir(p.parent).is_relative_to(root):
            if not p.resolve().is_relative_to(root):
                return "is a link to a place outside the scanned folder, so it was not opened"
            mode = p.stat().st_mode
        if not stat.S_ISREG(mode) and not stat.S_ISDIR(mode):
            return "is not a regular file, so it was not opened"
    except (OSError, RuntimeError):  # gone, unreadable, or a link loop: reading it says so
        pass
    return None


@functools.lru_cache(maxsize=4096)
def real_dir(d: Path) -> Path:
    return d.resolve()


def list_files(root: Path, exclude: Iterable[str] = (), trust: bool = True) -> list[Path]:
    """Every file to consider: git's view when available (honours .gitignore), else a directory walk."""
    rels = []
    try:
        if trust and git_tree_holds(root):  # only names that are here: a .git file can bring another repo's index
            rels = [
                f
                for f in git_out(root, "ls-files", "-z", "-co", "--exclude-standard").split("\0")
                if f and os.path.lexists(root / f)
            ]
    except (OSError, subprocess.SubprocessError):
        pass
    if not rels:  # not a repo, no git, or PATH itself is gitignored by an enclosing repo: never scan nothing
        for dp, dns, fns in os.walk(root):
            dns[:] = [
                d for d in dns if d not in SKIP_DIRS or d == ".vscode"
            ]  # its mcp/tasks/settings.json; the rest is filtered below
            rels += [Path(dp, fn).relative_to(root).as_posix() for fn in fns]
    return [
        root / r
        for r in rels
        if (not SKIP_DIRS.intersection(r.split("/")[:-1]) or AGENT_KEEP.search(r))
        and not any(fnmatch.fnmatch(r, g) for g in exclude)
    ]


LINE_LIMIT = 5000  # chars; every line rule stays under 1 ms on adversarial input this long


CODE_LIMIT = 1_000_000  # bytes; past this a file is a bundle or data, so only the secrets check runs on it


READ_LIMIT = 20_000_000


def read_source(p: Path) -> tuple[str | None, str | None]:
    """(text or None, problem or None). A known non-text file is (None, None): nothing applies to it, so nothing is
    lost. Every other file that can't be read in full says why, so "didn't run" never looks like "clean"."""
    if p.suffix.lower() in BINARY_EXT or p.name in LOCK_NAMES:  # lockfiles: the dependency checks parse those
        return None, None
    if p.name.endswith(".min.js"):
        return None, "is minified"
    try:
        size = p.stat().st_size
        if size > READ_LIMIT:
            return None, f"is {size / 1e6:.0f} MB, over the {READ_LIMIT // 10**6} MB read limit; no checks ran on it"
        data = p.read_bytes()
    except OSError as e:
        return None, f"could not be read ({type(e).__name__}: {e.strerror or e}); no checks ran on it"
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):  # UTF-16 with a BOM (Windows editors): text, though it has NULs
        try:
            return data.decode("utf-16"), None
        except UnicodeDecodeError:
            pass
    if b"\0" in data[:8192]:
        return None, "is binary, not text; no checks ran on it"
    try:
        return data.decode("utf-8-sig"), None  # -sig: a UTF-8 BOM is not code (ast.parse rejects U+FEFF)
    except UnicodeDecodeError:
        text = data.decode("utf-8-sig", errors="replace")
        return (
            text,
            f"is not valid UTF-8; {text.count(chr(0xFFFD))} undecodable bytes were replaced and the rest was scanned",
        )
