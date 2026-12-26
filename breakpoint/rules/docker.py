"""Containers: Dockerfiles (base image, user, secrets in layers, build hygiene) and compose files (privileged or
host-level access, unpinned images, literal passwords, exposed databases, restart and health policies)."""

import re
from pathlib import Path

from breakpoint.core.context import FileContext, ProjectContext
from breakpoint.core.files import COMPOSE_NAME
from breakpoint.core.model import Rule
from breakpoint.engines.formats import compose_services
from breakpoint.rules.registry import declare, fact, file_check

RULES_DOCKER = declare(
    {
        "COMPOSE-DB-EXPOSED": Rule(
            "MEDIUM",
            668,
            "A database port published on all interfaces in a compose file.",
            "Bind it to 127.0.0.1, or keep it on the internal network.",
        ),
        "COMPOSE-DOCKER-SOCK": Rule(
            "HIGH",
            250,
            "The Docker socket mounted into a container: escaping it gives root on the host.",
            "Remove the mount, or put a restricted socket proxy in front of it.",
        ),
        "COMPOSE-HOST-NET": Rule(
            "MEDIUM",
            668,
            "A service on the host network, outside container network isolation.",
            "Use a bridge network and publish only the ports it needs.",
        ),
        "COMPOSE-LITERAL-PASSWORD": Rule(
            "HIGH", 798, "A password written into a compose file.", "Use env_file or secrets, and rotate the password."
        ),
        "COMPOSE-NO-HEALTHCHECK": Rule(
            "LOW",
            None,
            "No service in the compose file has a healthcheck.",
            "Add a healthcheck to each long-running service.",
        ),
        "COMPOSE-NO-RESTART": Rule(
            "LOW",
            None,
            "No service in the compose file has a restart policy.",
            "Add restart: unless-stopped (or a policy that fits).",
        ),
        "COMPOSE-PRIVILEGED": Rule(
            "HIGH",
            250,
            "A privileged container in a compose file.",
            "Drop privileged and add only the capabilities it needs.",
        ),
        "COMPOSE-UNPINNED": Rule(
            "MEDIUM", 829, "A compose image with no tag or the latest tag.", "Pin a version tag or a digest."
        ),
        "DOCKER-ADD": Rule(
            "LOW", None, "ADD used where COPY is enough.", "Use COPY; keep ADD for archives you mean to extract."
        ),
        "DOCKER-APT-CACHE": Rule(
            "LOW", None, "apt package lists left in the image.", "rm -rf /var/lib/apt/lists/* in the same RUN."
        ),
        "DOCKER-CHMOD-777": Rule(
            "MEDIUM",
            732,
            "World-writable permissions set in an image.",
            "Grant only the permissions the process needs.",
        ),
        "DOCKER-CURL-PIPE": Rule(
            "HIGH",
            494,
            "A Dockerfile that pipes a downloaded script into a shell at build time.",
            "Download, verify a checksum, then run.",
        ),
        "DOCKER-DEV-SERVER": Rule(
            "MEDIUM", 489, "A development server or reload mode in a deployable image.", "Use a production server."
        ),
        "DOCKER-NO-DOCKERIGNORE": Rule(
            "LOW", 538, "No .dockerignore: .env, .git and dependencies can end up in the image.", "Add a .dockerignore."
        ),
        "DOCKER-NO-HEALTHCHECK": Rule(
            "LOW",
            None,
            "A Dockerfile with no HEALTHCHECK.",
            "Add a HEALTHCHECK so the platform can restart a hung app.",
        ),
        "DOCKER-PIP-CACHE": Rule("LOW", None, "pip's download cache kept in the image.", "pip install --no-cache-dir."),
        "DOCKER-ROOT": Rule("MEDIUM", 250, "A container that runs as root.", "Add a non-root USER."),
        "DOCKER-SECRET-IN-IMAGE": Rule(
            "HIGH",
            798,
            "A secret-named ENV or ARG given a literal value, which stays in the image layers.",
            "Inject it at runtime or use build secrets, and rotate it.",
        ),
        "DOCKER-UNPINNED": Rule(
            "MEDIUM", 829, "A base image with no tag or the latest tag.", "Pin a version tag or a digest."
        ),
    }
)

NONROOT_BASE = re.compile(r"(?i)nonroot|unprivileged|^cgr\.dev/")  # distroless :nonroot, *-unprivileged, Chainguard


def unpinned_tag(image: str) -> bool:
    """No tag on the image's last path segment, or the latest tag."""
    return ":" not in image.split("/")[-1] or image.endswith(":latest")


def base_image(s: str, stages: set[str]) -> tuple[str, bool]:
    """A FROM line: its image and whether that image is unpinned (not scratch, not an earlier build stage, not
    templated, no digest). A stage it names (FROM x AS name) joins stages."""
    parts = [x for x in s.split()[1:] if not x.startswith("--")]
    img = parts[0] if parts else ""
    own = parts[2].lower() if len(parts) >= 3 else ""
    if own and parts[1].upper() == "AS":
        stages.add(own)
    pinned = not img or img.lower() == "scratch" or img.lower() in stages - {own} or "$" in img or "@sha256" in img
    return img, not pinned and unpinned_tag(img)


def compose_built_lines(src: str) -> set[int]:
    """Lines of compose services that build their own image (image: there names the local build)."""
    return {
        i
        for start, block in compose_services(src)
        if re.search(r"(?m)^[ \t]*build\s*:", block)
        for i in range(start, start + block.count("\n") + 1)
    }


def compose_unpinned(line: str, i: int, built: set[int]) -> str:
    """The image a compose line names when it is unpinned (not templated, not a local build), else ''."""
    m = re.search(r"image:\s*(\S+)", line)
    if not m or "$" in m.group(1) or i in built:
        return ""
    return m.group(1) if unpinned_tag(m.group(1)) else ""


@file_check(
    "dockerfile",
    {
        "DOCKER-ADD",
        "DOCKER-APT-CACHE",
        "DOCKER-CHMOD-777",
        "DOCKER-CURL-PIPE",
        "DOCKER-DEV-SERVER",
        "DOCKER-NO-DOCKERIGNORE",
        "DOCKER-NO-HEALTHCHECK",
        "DOCKER-PIP-CACHE",
        "DOCKER-ROOT",
        "DOCKER-SECRET-IN-IMAGE",
        "DOCKER-UNPINNED",
    },
)
def check_dockerfile(ctx: FileContext) -> None:
    src = ctx.src
    if ".devcontainer" in ctx.rel.split("/"):
        return  # a local dev environment, never deployed
    has_user = has_health = False
    stages: set[str] = set()
    last_from = run_line = 0
    for i, line in enumerate(src.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        up = s.upper()
        if up.startswith("FROM "):
            img, unpinned = base_image(s, stages)
            last_from, run_line = i, 0
            if unpinned:
                ctx.add(
                    "MEDIUM",
                    "DOCKER-UNPINNED",
                    i,
                    f"Base image '{img}' is unpinned/latest: builds are not reproducible",
                    "Pin a version tag or digest",
                )
            has_user = bool(NONROOT_BASE.search(img))  # a new stage starts as its base image's user
        if up.startswith("USER "):
            has_user = s.split()[1].split(":")[0].lower() not in ("root", "0")
        has_health = has_health or up.startswith("HEALTHCHECK")
        if up.startswith(("CMD", "ENTRYPOINT")):
            run_line = i
        dockerfile_line(ctx, i, s, up)
    dockerfile_runtime(ctx, src, has_user, has_health, run_line or last_from or 1)
    dockerfile_hygiene(ctx, src)


def dockerfile_line(ctx: FileContext, i: int, s: str, up: str) -> None:
    if re.search(r"curl[^|]{0,500}\|\s*(?:sudo\s+)?(?:sh|bash)", s):
        ctx.add(
            "HIGH",
            "DOCKER-CURL-PIPE",
            i,
            "curl | sh executes unverified remote code at build",
            "Download, verify checksum, then run",
        )
    if re.match(r"(?i)(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)\w*[=\s]\s*[^$\s]+", s):
        ctx.add(
            "HIGH",
            "DOCKER-SECRET-IN-IMAGE",
            i,
            "Secret baked into image layers",
            "Inject at runtime / use build secrets",
        )
    if up.startswith("ADD ") and not re.search(r"https?://|\.tar|\.tgz|\.gz", s):
        ctx.add("LOW", "DOCKER-ADD", i, "ADD used where COPY is enough", "Use COPY")
    if "chmod 777" in s or "chmod -R 777" in s:
        ctx.add("MEDIUM", "DOCKER-CHMOD-777", i, "World-writable permissions", "Grant minimal permissions")
    if re.search(r"--reload|npm run dev|next dev|flask run.{0,200}--debug|nodemon", s) and up.startswith(
        ("CMD", "ENTRYPOINT", "RUN")
    ):
        ctx.add(
            "MEDIUM",
            "DOCKER-DEV-SERVER",
            i,
            "Dev server/reload mode in a deployable image",
            "Use a production server (gunicorn/uvicorn workers, next start)",
        )


def dockerfile_runtime(ctx: FileContext, src: str, has_user: bool, has_health: bool, line: int) -> None:
    p = ctx.path
    if not has_user and not re.search(r"\b(?:su-exec|gosu|setpriv|runuser)\b|chroot\s+--userspec", src):
        ctx.add("MEDIUM", "DOCKER-ROOT", line, "Container runs as root", "Add a non-root USER")
    if (
        not has_health
        and p.resolve() not in ctx.project.fact("compose_health")
        and not re.search(r"(?i)playwright|cypress|test|e2e", p.name)
    ):
        ctx.add(
            "LOW",
            "DOCKER-NO-HEALTHCHECK",
            1,
            "No HEALTHCHECK",
            "Add HEALTHCHECK so the platform can restart a hung app",
        )


def dockerfile_hygiene(ctx: FileContext, src: str) -> None:
    p = ctx.path
    if re.search(r"apt-get install", src) and "/var/lib/apt/lists" not in src:
        ctx.add(
            "LOW",
            "DOCKER-APT-CACHE",
            1,
            "apt lists not cleaned: bloated image",
            "rm -rf /var/lib/apt/lists/* in the same RUN",
        )
    if re.search(r"pip install", src) and "--no-cache-dir" not in src:
        ctx.add("LOW", "DOCKER-PIP-CACHE", 1, "pip cache kept in image", "pip install --no-cache-dir")
    if not (
        (p.parent / ".dockerignore").exists()
        or (ctx.project.root / ".dockerignore").exists()
        or p.with_name(p.name + ".dockerignore").exists()
    ):
        ctx.add(
            "LOW",
            "DOCKER-NO-DOCKERIGNORE",
            1,
            "No .dockerignore: .env/.git/node_modules may leak into the image",
            "Add .dockerignore",
        )


@file_check(
    "compose",
    {
        "COMPOSE-DB-EXPOSED",
        "COMPOSE-DOCKER-SOCK",
        "COMPOSE-HOST-NET",
        "COMPOSE-LITERAL-PASSWORD",
        "COMPOSE-NO-HEALTHCHECK",
        "COMPOSE-NO-RESTART",
        "COMPOSE-PRIVILEGED",
        "COMPOSE-UNPINNED",
    },
)
def check_compose(ctx: FileContext) -> None:
    p, src = ctx.path, ctx.src
    test = ctx.is_test()  # docker-compose.test.yml: a throwaway CI database
    built = compose_built_lines(src)
    for i, line in enumerate(src.splitlines(), 1):
        compose_line(ctx, i, line, built, test)
    if "restart:" not in src and not test:
        ctx.add("LOW", "COMPOSE-NO-RESTART", 1, "No restart policy on any service")
    base = next(
        (
            t
            for n in ("compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml")
            if n != p.name and (t := ctx.project.text.get(p.parent / n)) is not None
        ),
        None,
    )
    if (
        "healthcheck:" not in src
        and not (base and "healthcheck:" in base)  # an override/deploy overlay of a base that has them
        and not test
        and not dockerfile_health_near(ctx, src)
    ):
        ctx.add("LOW", "COMPOSE-NO-HEALTHCHECK", 1, "No healthcheck on any service")


def compose_line(ctx: FileContext, i: int, line: str, built: set[int], test: bool) -> None:
    if re.search(r"privileged:\s*true", line):
        ctx.add(
            "HIGH",
            "COMPOSE-PRIVILEGED",
            i,
            "Privileged container",
            "Drop privileged; add only needed capabilities",
        )
    if "/var/run/docker.sock" in line:
        ctx.add(
            "HIGH",
            "COMPOSE-DOCKER-SOCK",
            i,
            "Docker socket mounted: container escape = host root",
            "Avoid or use a socket proxy",
        )
    image = compose_unpinned(line, i, built)
    if image:
        ctx.add("MEDIUM", "COMPOSE-UNPINNED", i, f"Image '{image}' unpinned/latest", "Pin a version")
    if (
        re.search(r"(?i)\b\w{0,60}PASSWORD\w{0,60}\s*[:=]\s*[^$\s{]+", line)
        and "${" not in line
        and not line.strip().startswith("#")
        and not test
    ):
        ctx.add(
            "HIGH",
            "COMPOSE-LITERAL-PASSWORD",
            i,
            "Password hardcoded in compose file",
            "Use env_file / secrets",
        )
    if re.search(
        r"""-\s*["']?(?!127\.0\.0\.1)(?:\d+\.\d+\.\d+\.\d+:)?\d+:(?:5432|3306|27017|6379|9200|5672)\b""", line
    ):
        ctx.add(
            "MEDIUM",
            "COMPOSE-DB-EXPOSED",
            i,
            "Database port published on all interfaces",
            "Bind 127.0.0.1 or keep it on the internal network",
        )
    if re.search(r"network_mode:\s*[\"']?host", line):
        ctx.add("MEDIUM", "COMPOSE-HOST-NET", i, "Host networking removes isolation")


def dockerfile_health_near(ctx: FileContext, src: str) -> bool:
    """A Dockerfile with a HEALTHCHECK next to the compose file or in a directory it builds."""
    p = ctx.path
    built = {(p.parent / c).resolve() for c in re.findall(r"(?m)^[ \t]*(?:build|context):[ \t]*['\"]?([.\w/-]+)", src)}
    dirs = {p.parent.resolve()} | built
    return any(
        q.name.startswith("Dockerfile") and "HEALTHCHECK" in t and q.parent.resolve() in dirs
        for q, t in ctx.project.text.budgeted()
    )


@fact("compose_health")
def compose_health(ctx: ProjectContext) -> set[Path]:
    """Dockerfiles that a compose service builds and health-checks."""
    out = set()
    for q, t in ctx.text.budgeted():
        if not COMPOSE_NAME.match(q.name):
            continue
        for _, block in compose_services(t):
            c = re.search(r"(?m)^[ \t]*(?:build|context)[ \t]*:[ \t]*['\"]?([.\w/-]+)", block)
            if c and "healthcheck:" in block:
                d = re.search(r"(?m)^[ \t]*dockerfile[ \t]*:[ \t]*['\"]?([.\w/-]+)", block)
                out.add((q.parent / c.group(1) / (d.group(1) if d else "Dockerfile")).resolve())
    return out
