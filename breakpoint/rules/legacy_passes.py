"""The Scanner's checks, registered (ADR 0002). Each wrapper has its method's name (a crash report names the check)
and calls it unchanged; a domain's wrappers go when the domain is converted to registered functions. The env and
requirements checks are converted already."""

import re

from breakpoint.core.context import FileContext, ProjectContext
from breakpoint.core.files import deploy_kind, is_agent_file
from breakpoint.rules.engine import run_checks
from breakpoint.rules.registry import LEGACY, checks, file_check, project_check

ENV_SECRET = re.compile(
    r"(?im)^[ \t]*(?:export\s+)?\w{0,60}(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE|CREDENTIAL|DSN|"
    r"DATABASE_URL)\w{0,60}\s*=\s*['\"]?[^\s'\"#]"
)


# ------------------------------------------------------------ every file, in a worker
@file_check("any", LEGACY, oversized=True)
def check_secrets(ctx: FileContext) -> None:
    ctx.legacy.check_secrets(ctx.path, ctx.src)


@file_check("any", LEGACY)
def check_hidden_unicode(ctx: FileContext) -> None:
    if not is_agent_file(ctx.rel):  # agent files get the stricter AGENT-HIDDEN-TEXT check instead
        ctx.legacy.check_hidden_unicode(ctx.path, ctx.src)


@file_check("python", LEGACY)
def check_python(ctx: FileContext) -> None:
    ctx.legacy.check_python(ctx.path, ctx.src)


@file_check("code", LEGACY)
def check_lines(ctx: FileContext) -> None:
    ctx.legacy.check_lines(ctx.path, ctx.src)


@file_check("js", LEGACY)
def check_js_multiline(ctx: FileContext) -> None:
    ctx.legacy.check_js_multiline(ctx.path, ctx.src)


@file_check("go", LEGACY)
def check_go_multiline(ctx: FileContext) -> None:
    ctx.legacy.check_go_multiline(ctx.path, ctx.src)


# ------------------------------------------------------------ project phases
@project_check("cross-file", LEGACY)
def check_js_unawaited(ctx: ProjectContext) -> None:
    ctx.legacy.check_js_unawaited()


@project_check("cross-file", LEGACY)
def drop_go_non_errors(ctx: ProjectContext) -> None:
    ctx.legacy.drop_go_non_errors()


@project_check("cross-file", LEGACY)
def check_cmd_wrappers(ctx: ProjectContext) -> None:
    ctx.legacy.check_cmd_wrappers()


@project_check("api", LEGACY)
def extract_routes(ctx: ProjectContext) -> None:
    ctx.legacy.extract_routes()


@project_check("api", LEGACY)
def check_auth_consistency(ctx: ProjectContext) -> None:
    ctx.legacy.check_auth_consistency()


@project_check("api", LEGACY)
def extract_calls(ctx: ProjectContext) -> None:
    ctx.legacy.extract_calls()


@project_check("api", LEGACY)
def check_api(ctx: ProjectContext) -> None:
    ctx.legacy.check_api()


@project_check("deploy", LEGACY)
def check_deploy(ctx: ProjectContext) -> None:
    """Each file's deploy-kind checks, between the scan-wide setup and the scan-wide checks."""
    ctx.legacy.deploy_setup()
    for p, src in ctx.text.budgeted():
        kind = deploy_kind(ctx.rel(p), p.name, src)
        if kind:
            run_checks(FileContext(ctx.legacy, p, src, ctx), checks(kind))
    ctx.legacy.deploy_tail()


@project_check("agents", LEGACY)
def check_agents(ctx: ProjectContext) -> None:
    ctx.legacy.check_agents()


# ------------------------------------------------------------ deploy kinds
@file_check("workflow", LEGACY)
def check_workflow(ctx: FileContext) -> None:
    ctx.legacy.check_workflow(ctx.path, ctx.src)


@file_check("jenkins", LEGACY)
def check_jenkins(ctx: FileContext) -> None:
    ctx.legacy.check_jenkins(ctx.path, ctx.src)


@file_check("gitlab", LEGACY)
def check_gitlab(ctx: FileContext) -> None:
    ctx.legacy.check_gitlab(ctx.path, ctx.src)


@file_check("ci-other", LEGACY)
def ci_curl_pipe(ctx: FileContext) -> None:
    ctx.legacy.ci_curl_pipe(ctx.path, ctx.src)


@file_check("dockerfile", LEGACY)
def check_dockerfile(ctx: FileContext) -> None:
    ctx.legacy.check_dockerfile(ctx.path, ctx.src)


@file_check("compose", LEGACY)
def check_compose(ctx: FileContext) -> None:
    ctx.legacy.check_compose(ctx.path, ctx.src)


@file_check("terraform", LEGACY)
def check_terraform(ctx: FileContext) -> None:
    ctx.legacy.check_terraform(ctx.path, ctx.src)


@file_check("k8s", LEGACY)
def check_k8s(ctx: FileContext) -> None:
    ctx.legacy.check_k8s(ctx.path, ctx.src)


@file_check("env", {"DEPLOY-ENV-TRACKED", "DEPLOY-ENV-NOT-IGNORED"})
def check_env_file(ctx: FileContext) -> None:
    gi = ctx.project.text.get(ctx.project.root / ".gitignore")
    if ctx.rel in ctx.legacy.git_tracked:
        if ENV_SECRET.search(ctx.src):  # only public build URLs: nothing to rotate
            ctx.add(
                "CRITICAL",
                "DEPLOY-ENV-TRACKED",
                1,
                f"{ctx.rel} is tracked by git: secrets are in history",
                "git rm --cached, rotate every secret in it",
            )
    elif gi is None or not re.search(r"(?m)^[ \t]*/?\.env", gi):
        ctx.add(
            "HIGH",
            "DEPLOY-ENV-NOT-IGNORED",
            1,
            f"{ctx.rel} exists but .gitignore does not exclude .env",
            "Add .env* to .gitignore before the first commit",
        )


@file_check("requirements", {"DEP-UNPINNED"})
def check_requirements(ctx: FileContext) -> None:
    for i, line in enumerate(ctx.lines(), 1):
        s = line.strip()
        if not s or s.startswith(("#", "-")) or "==" in s or " @ " in s or s.startswith("git+"):
            continue
        ctx.add(
            "LOW",
            "DEP-UNPINNED",
            i,
            f"'{s}' is not pinned to an exact version",
            "Pin with == (or use a lockfile) for reproducible deploys",
        )


@file_check("package-json", LEGACY)
def check_package_json(ctx: FileContext) -> None:
    ctx.legacy.check_package_json(ctx.path, ctx.src)


@file_check("pyproject", LEGACY)
def check_pyproject(ctx: FileContext) -> None:
    if not {"uv.lock", "poetry.lock", "pdm.lock"} & {q.name for q in ctx.project.files if q.parent == ctx.path.parent}:
        ctx.legacy.check_pyproject(ctx.path, ctx.src)
