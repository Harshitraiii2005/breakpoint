"""CI/CD pipelines (1.0.7, MEDIUM or lower until measured): GitHub Actions workflows and composite actions, Jenkins
pipelines, GitLab CI, and any of them piping a download into a shell."""

import bisect
import itertools
import re
from pathlib import Path

from breakpoint.core.model import Rule
from breakpoint.rules.base import ScanBase

RULES_CI = {
    "CI-CURL-PIPE": Rule(
        "LOW",
        494,
        "A CI step that pipes a downloaded script into a shell, with the job's secrets in its environment.",
        "Download, verify a pinned checksum, then run; or use a pinned action.",
    ),
    "GHA-NO-PERMISSIONS": Rule(
        "LOW",
        250,
        "A workflow handling outside input with the default token permissions.",
        "Add a top-level permissions: block (for example contents: read).",
    ),
    "GHA-PR-TARGET-CHECKOUT": Rule(
        "MEDIUM",
        829,
        "A privileged workflow (pull_request_target or workflow_run) that checks out the pull request's code.",
        "Use pull_request, or never build or run the checked-out code.",
    ),
    "GHA-SCRIPT-INJECTION": Rule(
        "MEDIUM",
        78,
        "A GitHub expression with attacker-controlled text pasted into a run: script.",
        "Pass it through env: and use the shell variable.",
    ),
    "GHA-UNPINNED-ACTION": Rule(
        "LOW",
        829,
        "A third-party action pinned to a tag or branch its owner can move.",
        "Pin each action to a full commit SHA, with the tag in a comment.",
    ),
    "GHA-UNSECURE-COMMANDS": Rule(
        "MEDIUM",
        77,
        "ACTIONS_ALLOW_UNSECURE_COMMANDS re-enables set-env and add-path from log output.",
        "Remove it; write to $GITHUB_ENV and $GITHUB_PATH instead.",
    ),
    "GITLAB-DEBUG-TRACE": Rule(
        "MEDIUM",
        532,
        "GitLab CI debug tracing, which writes every variable, masked secrets included, to the log.",
        "Remove it; debug in a fork or a protected job.",
    ),
    "GITLAB-UNPINNED-IMAGE": Rule(
        "LOW", 829, "A GitLab CI job image with no tag or the latest tag.", "Pin a version tag or a digest."
    ),
    "GITLAB-UNPINNED-INCLUDE": Rule(
        "LOW", 829, "A GitLab CI include from another project's default branch.", "Add ref: with a tag or commit SHA."
    ),
    "JENKINS-SCRIPT-INJECTION": Rule(
        "MEDIUM",
        78,
        "A Groovy-interpolated value pasted into a Jenkins sh step.",
        "Use a single-quoted script and read the value from the environment.",
    ),
    "JENKINS-SECRET-INTERPOLATION": Rule(
        "MEDIUM",
        214,
        "A Jenkins credential interpolated by Groovy into a shell command, where it can leak.",
        "Single-quote the script so the shell reads the credential from the environment.",
    ),
}

# workflow values an outside contributor writes: in run:/script: they are pasted into the script before it runs
GHA_UNTRUSTED = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)|"
    r"comment\.body|"
    r"review\.body|review_comment\.body|discussion\.(?:title|body)|pages\.[^}]{0,200}\.page_name|"
    r"(?:commits\.[^}]{0,200}|head_commit)\.(?:message|author\.(?:email|name))|workflow_run\.(?:head_branch|"
    r"display_title|"
    r"head_commit\.message))|github\.head_ref|toJSON\(\s*github\.event(?:\.(?:issue|pull_request|comment|review|"
    r"review_comment|discussion|head_commit|commits|workflow_run))?\s*\))\s*\}\}"
)
GHA_HEAD_CHECKOUT = re.compile(
    r"\bref:\s*['\"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|"
    r"github\.event\.workflow_run\.head_(?:sha|branch))\s*\}\}|refs/pull/\$\{\{[^}]*\}\}/(?:merge|head)"
)
GHA_UNTRUSTED_TRIGGER = re.compile(r"\b(pull_request_target|workflow_run|issue_comment|issues|discussion_comment)\b")
GHA_PRIVILEGED = {"pull_request_target", "workflow_run"}
CURL_PIPE = re.compile(
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+\S+\s+)?(?:ba|z|da)?sh\b|"
    r"\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(?:curl|wget)\b"
)
# a Groovy shell step whose script is a double-quoted GString: sh "...", sh("""..."""), sh(script: "...", returnStdout:
# true)
JENKINS_STEP = re.compile(
    r"\b(?:sh|bat|powershell|pwsh)\s*(?:\(\s*(?:(?!script\b)\w+\s*:\s*(?:true|false|\d+|'[^'\n]*')\s*,\s*)*"
    r"(?:script\s*:\s*)?)?(\"\"\"|\")"
)
# values a pull request's author or a build's parameters set (Jenkins docs, "String interpolation")
JENKINS_UNTRUSTED = re.compile(r"^(?:params\.\w+|(?:env\.)?CHANGE_(?:TITLE|BRANCH|AUTHOR\w*|FORK|URL))\b")
JENKINS_CRED_VAR = re.compile(
    r"\b(?:usernameVariable|passwordVariable|variable|keyFileVariable|passphraseVariable|tokenVariable)"
    r"\s*:\s*['\"](\w+)['\"]"
)


def uncommented(lines: list[str]) -> str:
    """The text with every comment line blanked, so line numbers stay."""
    return "\n".join("" if ln.lstrip().startswith("#") else ln for ln in lines)


def listed(names: list[str]) -> str:
    return f"{', '.join(names[:5])}{' ...' if len(names) > 5 else ''}"


def run_block_end(lines: list[str], i: int, indent: int, value: str) -> int:
    """The line after a run:/script: key at i: past the more-indented lines of a block scalar."""
    j = i + 1
    if re.fullmatch(r"[|>][-+0-9]*\s*", value):
        while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > indent):
            j += 1
    return j


def jenkins_text(src: str) -> str:
    """The pipeline with comments that start a line blanked ('/*' is a glob in sh), so lines keep their numbers."""
    parts, k = [], 0
    for m in re.finditer(r"(?m)^[ \t]*/\*", src):
        if m.start() < k:
            continue
        e = src.find("*/", m.end())
        if e < 0:
            break
        parts += [src[k : m.start()], "\n" * src.count("\n", m.start(), e)]
        k = e + 2
    return re.sub(r"(?m)^[ \t]*//.*$", "", "".join(parts) + src[k:])


def jenkins_creds(text: str) -> set[str]:
    """Variables a credentials binding fills: withCredentials(...Variable: 'X'), environment { X = credentials() }."""
    creds = set(JENKINS_CRED_VAR.findall(text))
    for m in re.finditer(r"(?m)^[ \t]*(\w+)\s*=\s*credentials\(", text):
        creds |= {m.group(1), m.group(1) + "_USR", m.group(1) + "_PSW"}
    return creds


def gstring_end(text: str, q: str, i: int) -> int:
    """Where the GString opened by q just before i ends, or -1."""
    if q == '"""':
        return text.find('"""', i)
    return next((k for k in range(i, min(len(text), i + 5000)) if text[k] in '"\n' and text[k - 1] != "\\"), -1)


def unpinned_image(name: str) -> bool:
    return (
        not re.search(r"[{$]", name)
        and "@sha256:" not in name
        and (":" not in name.split("/")[-1] or name.endswith(":latest"))
    )


class CiChecks(ScanBase):
    def check_workflow(self, p: Path, src: str) -> None:
        """GitHub Actions (1.0.7, MEDIUM or lower): untrusted event text in a script, pull_request_target running the
        PR's code, third-party actions not pinned to a commit, and untrusted triggers with default token
        permissions."""
        lines = src.splitlines()
        yaml_text = uncommented(lines)
        on = re.search(r"(?ms)^['\"]?on['\"]?:(.*?)(?=^\S)", yaml_text + "\nend:")
        triggers = set(GHA_UNTRUSTED_TRIGGER.findall(on.group(0))) if on else set()
        self.gha_script_injection(p, lines)
        if triggers & GHA_PRIVILEGED:
            self.gha_pr_checkout(p, lines, triggers)
        self.gha_unpinned(p, lines)
        self.gha_token(p, yaml_text, triggers)
        self.ci_curl_pipe(p, yaml_text)

    def gha_script_injection(self, p: Path, lines: list[str]) -> None:
        i = 0
        while i < len(lines):
            key = re.match(r"^(\s*)(-\s+)?(?:run|script):\s*(.*)$", lines[i])
            if not key:
                i += 1
                continue
            j = run_block_end(lines, i, len(key.group(1)) + len(key.group(2) or ""), key.group(3))
            for k in range(i, j):
                m = GHA_UNTRUSTED.search(lines[k])
                if m:
                    self.add(
                        "MEDIUM",
                        "GHA-SCRIPT-INJECTION",
                        p,
                        k + 1,
                        f"{m.group(0)} is written by whoever opens the "
                        "issue/PR and is pasted into the script before it runs: command injection",
                        'Pass it through env: (TITLE: ${{ ... }}) and use "$TITLE" in the script',
                    )
            i = j

    def gha_pr_checkout(self, p: Path, lines: list[str], triggers: set[str]) -> None:
        for k, line in enumerate(lines):
            if not line.lstrip().startswith("#") and GHA_HEAD_CHECKOUT.search(line):
                self.add(
                    "MEDIUM",
                    "GHA-PR-TARGET-CHECKOUT",
                    p,
                    k + 1,
                    "Checks out the pull request's code in a "
                    f"{'/'.join(sorted(triggers & GHA_PRIVILEGED))} workflow, which has "
                    "the repository's secrets and a write token",
                    "Use pull_request, or never build/run the checked-out code",
                )

    def gha_unpinned(self, p: Path, lines: list[str]) -> None:
        loose = [
            (k, m.group(1))
            for k, line in enumerate(lines)
            for m in [re.match(r"^\s*(?:-\s+)?uses:\s*['\"]?(([\w.-]+)/[\w./-]+@([\w./-]+))", line)]
            if m and m.group(2) not in ("actions", "github") and not re.fullmatch(r"[0-9a-f]{40}", m.group(3))
        ]
        if loose:  # one finding per workflow: it is one decision (pin by SHA), not one bug per step
            names = sorted({a for _, a in loose})
            self.add(
                "LOW",
                "GHA-UNPINNED-ACTION",
                p,
                loose[0][0] + 1,
                f"{len(names)} third-party action(s) use a tag or branch their owner can move: {listed(names)}",
                "Pin each to its full commit SHA (with the tag in a comment)",
            )

    def gha_token(self, p: Path, yaml_text: str, triggers: set[str]) -> None:
        if triggers and not re.search(r"(?m)^[ \t]*permissions:", yaml_text):
            self.add(
                "LOW",
                "GHA-NO-PERMISSIONS",
                p,
                1,
                f"Runs on {', '.join(sorted(triggers))} (outside input) with the "
                "default token permissions, which can be write-all",
                "Add permissions: (e.g. contents: read) at the top",
            )
        m = re.search(r"(?m)^[ \t]*ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*['\"]?true", yaml_text)
        if m:
            self.add(
                "MEDIUM",
                "GHA-UNSECURE-COMMANDS",
                p,
                yaml_text.count("\n", 0, m.start()) + 1,
                "ACTIONS_ALLOW_UNSECURE_COMMANDS "
                "re-enables set-env/add-path: any log line a step prints (from a PR title, a dependency) can set "
                "PATH or "
                "env vars for later steps",
                "Remove it; write to $GITHUB_ENV / $GITHUB_PATH instead",
            )

    def ci_curl_pipe(self, p: Path, text: str) -> None:
        """A CI script that pipes a download straight into a shell: one LOW per file, like unpinned actions."""
        hits = [
            i
            for i, line in enumerate(text.splitlines(), 1)
            if not line.lstrip().startswith(("#", "//")) and CURL_PIPE.search(line)
        ]
        if hits:
            self.add(
                "LOW",
                "CI-CURL-PIPE",
                p,
                hits[0],
                f"{len(hits)} place(s) pipe a downloaded script straight into a shell, "
                "with the job's secrets in its environment: whoever controls that URL runs code in your CI",
                "Download, check a pinned checksum, then run; or use a pinned action/image",
            )

    def check_jenkins(self, p: Path, src: str) -> None:
        """Jenkins pipelines (1.0.7, MEDIUM or lower). Groovy fills in "${...}" before the shell sees the script, so a
        build parameter or a pull request's title becomes part of the command, and a credential lands in the process
        list and can slip past log masking (Jenkins docs, "String interpolation")."""
        text = jenkins_text(src)
        nl = [m.start() for m in re.finditer("\n", text)]
        creds = jenkins_creds(text)
        for m in JENKINS_STEP.finditer(text):
            i = m.end()
            end = gstring_end(text, m.group(1), i)
            body = text[i : end if end > 0 else len(text)]
            for v in re.finditer(r"(?<!\\)\$(?:\{([^}]*)\}|([A-Za-z_]\w*(?:\.\w+)?))", body):
                self.jenkins_value(
                    p, (v.group(1) or v.group(2)).strip(), bisect.bisect_left(nl, i + v.start()) + 1, creds
                )
        self.ci_curl_pipe(p, text)

    def jenkins_value(self, p: Path, expr: str, line: int, creds: set[str]) -> None:
        if JENKINS_UNTRUSTED.match(expr):
            self.add(
                "MEDIUM",
                "JENKINS-SCRIPT-INJECTION",
                p,
                line,
                f"${{{expr}}} is pasted into the shell script by "
                "Groovy before it runs: whoever sets it (a build parameter, a pull request) can run commands",
                "Use a single-quoted script and read it from the environment: sh 'echo \"$VALUE\"'",
            )
        elif re.sub(r"^env\.", "", expr) in creds:
            self.add(
                "MEDIUM",
                "JENKINS-SECRET-INTERPOLATION",
                p,
                line,
                f"The credential ${{{expr}}} is interpolated by "
                "Groovy into the command line: it shows in process listings and can escape log masking",
                "Single-quote the script so the shell reads it from the environment: sh 'curl -u \"$USER:$PASS\" ...'",
            )

    def check_gitlab(self, p: Path, src: str) -> None:
        """GitLab CI (1.0.7, MEDIUM or lower): debug tracing that prints every variable, includes fetched from a URL
        or another project's moving branch, and images with no tag."""
        text = uncommented(src.splitlines())
        m = re.search(r"(?m)^[ \t]*CI_DEBUG_(?:TRACE|SERVICES)\s*:\s*['\"]?true", text)
        if m:
            self.add(
                "MEDIUM",
                "GITLAB-DEBUG-TRACE",
                p,
                text.count("\n", 0, m.start()) + 1,
                "Debug tracing writes every CI variable, masked secrets included, into the job log",
                "Remove it; debug in a fork or a protected job",
            )
        self.gitlab_includes(p, text)
        self.gitlab_images(p, text)
        self.ci_curl_pipe(p, text)

    def gitlab_includes(self, p: Path, text: str) -> None:
        inc = re.search(r"(?ms)^include:(.*?)(?=^\S|\Z)", text)
        if not inc:
            return
        block, line = inc.group(0), text.count("\n", 0, inc.start()) + 1
        cuts = [0] + [m.start() for m in re.finditer(r"(?m)^[ \t]*-[ \t]+", block)] + [len(block)]
        for a, b in itertools.pairwise(cuts):
            item, where = block[a:b], line
            line += item.count("\n")
            if re.search(r"https?://", item):
                self.add(
                    "LOW",
                    "GITLAB-UNPINNED-INCLUDE",
                    p,
                    where,
                    "Pipeline YAML is fetched from a URL on every run: "
                    "whoever controls it controls your jobs and their secrets",
                    "Vendor the file, or include it from a project at a pinned ref",
                )
            elif re.search(r"\bproject:", item) and not re.search(r"\bref:", item):
                self.add(
                    "LOW",
                    "GITLAB-UNPINNED-INCLUDE",
                    p,
                    where,
                    "Included from another project's default branch: a push there changes this pipeline",
                    "Add ref: with a tag or commit SHA",
                )

    def gitlab_images(self, p: Path, text: str) -> None:
        loose = [
            (text.count("\n", 0, m.start(1)) + 1, m.group(1))
            for m in re.finditer(  # image: x, or image:\n  name: x
                r"(?m)^[ \t]*image:[ \t]*(?:\n[ \t]+name:[ \t]*)?['\"]?([^\s'\"#]+)", text
            )
            if unpinned_image(m.group(1))
        ]
        if loose:
            names = sorted({x for _, x in loose})
            self.add(
                "LOW",
                "GITLAB-UNPINNED-IMAGE",
                p,
                loose[0][0],
                f"{len(names)} job image(s) have no tag or use latest: {listed(names)}",
                "Pin a version tag or digest",
            )
