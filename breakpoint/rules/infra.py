"""Infrastructure as code (1.0.7, MEDIUM or lower until measured): Kubernetes workloads (and Helm templates of them)
and Terraform for AWS, GCP and Azure."""

import bisect
import itertools
import re

from breakpoint.core.context import FileContext
from breakpoint.core.model import Rule
from breakpoint.engines.formats import hcl_blocks
from breakpoint.rules.registry import declare, file_check

RULES_INFRA = declare(
    {
        "K8S-HOST-NAMESPACE": Rule(
            "MEDIUM",
            668,
            "A pod that shares the node's network, PID or IPC namespace.",
            "Remove hostNetwork, hostPID and hostIPC unless it is a node agent.",
        ),
        "K8S-PRIV-ESCALATION": Rule(
            "LOW", 269, "allowPrivilegeEscalation: true.", "Set allowPrivilegeEscalation: false."
        ),
        "K8S-PRIVILEGED": Rule(
            "MEDIUM",
            250,
            "A privileged Kubernetes container.",
            "Drop privileged and add only the capabilities it needs.",
        ),
        "K8S-RUN-AS-ROOT": Rule(
            "MEDIUM",
            250,
            "A Kubernetes container that runs as UID 0.",
            "Set runAsNonRoot: true with a non-zero runAsUser.",
        ),
        "K8S-RUNTIME-SOCK": Rule("MEDIUM", 250, "A container runtime socket mounted into a pod.", "Remove the mount."),
        "K8S-UNPINNED": Rule(
            "LOW", 829, "A Kubernetes image with no tag or the latest tag.", "Pin a version tag or a digest."
        ),
        "TF-IAM-WILDCARD": Rule(
            "MEDIUM",
            269,
            "An IAM policy allowing every action on every resource.",
            "List the actions and resources it needs.",
        ),
        "TF-IMDSV1": Rule(
            "LOW",
            1188,
            "Instance metadata v1 allowed, so an SSRF can read the instance's cloud credentials.",
            'Set http_tokens = "required".',
        ),
        "TF-OPEN-INGRESS": Rule(
            "MEDIUM",
            284,
            "A security group or firewall rule that admits the whole internet.",
            "Restrict the CIDR, or reach it through a bastion or VPN.",
        ),
        "TF-PUBLIC-BUCKET": Rule(
            "MEDIUM",
            732,
            "A bucket ACL that makes every object readable by anyone.",
            "Use private ACLs; serve public files through a CDN with an origin identity.",
        ),
        "TF-PUBLIC-DB": Rule("MEDIUM", 668, "A database with a public endpoint.", "Set publicly_accessible = false."),
        "TF-UNENCRYPTED": Rule("LOW", 311, "Storage encryption turned off.", "Turn encryption on, with a KMS key."),
    }
)

K8S_KEY = r"(?:^\s*|[{,]\s*)"  # a key in block style, or inside a flow mapping {privileged: true}
K8S_RULES = [  # 1.0.7, MEDIUM or lower until measured; the compose equivalents are HIGH
    (
        K8S_KEY + r"privileged:\s*(?i:true)\b",
        "MEDIUM",
        "K8S-PRIVILEGED",
        "Privileged container: root on the node if it is compromised",
        "Drop privileged; add only the capabilities it needs",
    ),
    (
        K8S_KEY + r"host(?:Network|PID|IPC):\s*(?i:true)\b",
        "MEDIUM",
        "K8S-HOST-NAMESPACE",
        "Pod shares the node's network/PID/IPC namespace",
        "Remove hostNetwork/hostPID/hostIPC unless this is a node agent",
    ),
    (
        r"^\s*(?:-\s+)?path:\s*['\"]?/(?:var/)?run/(?:docker|containerd/containerd)\.sock",
        "MEDIUM",
        "K8S-RUNTIME-SOCK",
        "Container runtime socket mounted: container escape = node root",
        "Avoid it, or use a restricted proxy",
    ),
    (
        K8S_KEY + r"runAsUser:\s*0\b",
        "MEDIUM",
        "K8S-RUN-AS-ROOT",
        "Container runs as UID 0",
        "runAsNonRoot: true with a non-zero runAsUser",
    ),
    (
        K8S_KEY + r"allowPrivilegeEscalation:\s*(?i:true)\b",
        "LOW",
        "K8S-PRIV-ESCALATION",
        "allowPrivilegeEscalation: true lets a process gain more privileges than its parent",
        "Set allowPrivilegeEscalation: false",
    ),
]

ADMIN_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "SQL Server",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    5601: "Kibana",
    2375: "Docker API",
}
OPEN_CIDR = re.compile(
    r'(?:cidr_blocks|cidr_ipv4|cidr_ipv6|ipv6_cidr_blocks)\s*=\s*(?:\[[^\]]{0,800})?"(?:0\.0\.0\.0/0|::/0)"'
)
# Terraform attributes judged one line at a time, in this order: (regex, severity, rule, message, fix); {0} is the
# regex's first group
TF_LINE_RULES = (
    (
        r'^\s*acl\s*=\s*"public-read(?:-write)?"',
        "MEDIUM",
        "TF-PUBLIC-BUCKET",
        "Bucket ACL makes every object readable by anyone",
        "Use private ACLs and serve public files through a CDN with an origin identity",
    ),
    (
        r"^\s*publicly_accessible\s*=\s*true\b",
        "MEDIUM",
        "TF-PUBLIC-DB",
        "Database gets a public endpoint",
        "publicly_accessible = false",
    ),
    (
        r"^\s*(?:storage_)?encrypted\s*=\s*false\b",
        "LOW",
        "TF-UNENCRYPTED",
        "Storage encryption turned off",
        "Set it to true (and pick a KMS key)",
    ),
    (
        r"^\s*(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b",
        "MEDIUM",
        "TF-PUBLIC-BUCKET",
        "S3 public access block turned off ({0} = false): a public ACL or bucket policy now takes effect",
        "{0} = true",
    ),
    (
        r"^\s*(?:allow_blob_public_access|allow_nested_items_to_be_public)\s*=\s*true\b|"
        r'^\s*container_access_type\s*=\s*"(?:blob|container)"',
        "MEDIUM",
        "TF-PUBLIC-BUCKET",
        "Azure storage allows anonymous public reads",
        'Turn it off; container_access_type = "private"',
    ),
    (
        r'^\s*http_tokens\s*=\s*"optional"',
        "LOW",
        "TF-IMDSV1",
        "Instance metadata v1 allowed: an SSRF in the app can read the instance's cloud credentials",
        'http_tokens = "required"',
    ),
)
IAM_TOKEN = re.compile(r'[{}\[\]]|(?<![A-Za-z])(?:"Action"|Action|actions)\s*[:=]\s*')
IAM_RESOURCE = re.compile(r'(?<![A-Za-z])(?:"Resource"|Resource|resources)\s*[:=]\s*')


def exposed_ports(ranges: list[str]) -> str:
    """'every port', the admin/database ports inside port specs like "22", "20-30", "*", or "" for none of them."""
    hit: set[int] = set()
    for r in ranges:
        if r.strip() in ("*", "0-65535", "1-65535", "-1", "all"):
            return "every port"
        lo, _, hi = r.strip().partition("-")
        if lo.isdigit() and (hi or lo).isdigit():
            hit |= {q for q in ADMIN_PORTS if int(lo) <= q <= int(hi or lo)}
    return ", ".join(f"{ADMIN_PORTS[q]} ({q})" for q in sorted(hit))


def daemonset(lines: list[str], i: int, line: str) -> bool:
    """The YAML document starting at line i (1-based; a '---' line or the first line) is a DaemonSet."""
    doc = itertools.takewhile(lambda x: not x.startswith("---"), lines[i if line.startswith("---") else 0 :])
    return any(re.match(r"kind:\s*['\"]?DaemonSet\b", x) for x in doc)


def unpinned_k8s_image(line: str) -> str:
    """The image an `image:` line names when it has no tag or uses latest (not templated, not a digest), else ''."""
    m = re.match(r"^\s*(?:-\s+)?image:\s*['\"]?([^\s'\"#]+)", line)
    if not m or re.search(r"[{$]", m.group(1)) or "@sha256:" in m.group(1):
        return ""
    image = m.group(1)
    return image if ":" not in image.split("/")[-1] or image.endswith(":latest") else ""


def aws_exposed(body: str) -> str:
    """What an AWS ingress rule opens to the whole internet: 'every port', the admin ports, or '' (not open to the
    internet, no admin port, or ports from variables)."""
    if not OPEN_CIDR.search(body):
        return ""
    lo, hi = (re.search(rf"\b{k}\s*=\s*(-?\d+)\b", body) for k in ("from_port", "to_port"))
    if lo and hi:
        if int(lo.group(1)) <= 0 and int(hi.group(1)) in (0, -1, 65535):
            return "every port"
        return exposed_ports([f"{lo.group(1)}-{hi.group(1)}"])
    return "every port" if re.search(r'\b(?:ip_)?protocol\s*=\s*"?(-1|all)"?', body) else ""


def gcp_exposed(body: str) -> str:
    """What the first allow block of a GCP firewall exposing anything opens: 'every port', the admin ports, or ''."""
    for _, allow in hcl_blocks(body, r"\ballow\s*"):
        ports = re.search(r"\bports\s*=\s*\[([^\]]{0,800})\]", allow)
        exposed = exposed_ports(re.findall(r'"([^"]+)"', ports.group(1))) if ports else "every port"
        if exposed:
            return exposed
    return ""


def iam_tokens(code: str) -> tuple[dict[int, int], list[tuple[re.Match[str], int | None]]]:
    """One pass over code: the end of each matched {} and [] pair by its start, and each Action key with the start
    of the innermost '{' open around it (its statement)."""
    close: dict[int, int] = {}
    stacks: dict[str, list[int]] = {"{": [], "[": []}
    keys: list[tuple[re.Match[str], int | None]] = []
    for m in IAM_TOKEN.finditer(code):
        c = m.group(0)
        if c in "{[":
            stacks[c].append(m.start())
        elif c in "}]":
            opened = stacks["{" if c == "}" else "["]
            if opened:
                close[opened.pop()] = m.end()
        else:
            keys.append((m, stacks["{"][-1] if stacks["{"] else None))
    return close, keys


def iam_wildcard_lines(code: str) -> list[int]:
    """Lines of each Action key whose Allow statement has both actions and resources "*" (HCL statement {},
    jsonencode or heredoc JSON)."""
    close, keys = iam_tokens(code)

    def star_at(i: int) -> bool:  # the value at i is "*", or a list holding "*"
        return code.startswith('"*"', i) or (code.startswith("[", i) and i in close and '"*"' in code[i : close[i]])

    nl, judged, lines = [m.start() for m in re.finditer("\n", code)], {}, []
    for m, at in keys:
        if at is None or at not in close or not star_at(m.end()):
            continue
        if at not in judged:  # each statement read once, however many Action keys it holds
            stmt = code[at : close[at]]
            judged[at] = any(star_at(at + r.end()) for r in IAM_RESOURCE.finditer(stmt)) and not re.search(
                r'(?i)"?effect"?\s*[:=]\s*"Deny"', stmt
            )
        if judged[at]:
            lines.append(bisect.bisect_left(nl, m.start()) + 1)
    return lines


@file_check(
    "k8s",
    {
        "K8S-HOST-NAMESPACE",
        "K8S-PRIV-ESCALATION",
        "K8S-PRIVILEGED",
        "K8S-RUN-AS-ROOT",
        "K8S-RUNTIME-SOCK",
        "K8S-UNPINNED",
    },
)
def check_k8s(ctx: FileContext) -> None:
    """Kubernetes workloads (and Helm templates of them): the compose checks, for pod specs. A DaemonSet is a node
    agent (log shipper, monitoring, CNI), which needs host access by design: its findings are LOW."""
    src = ctx.src
    lines, agent = src.splitlines(), False
    for i, line in enumerate(lines, 1):
        if i == 1 or line.startswith("---"):  # a new YAML document: find its kind
            agent = daemonset(lines, i, line)
        if line.lstrip().startswith("#"):
            continue
        for rx, sev, rule, msg, fix in K8S_RULES:
            if re.search(rx, line):
                ctx.add("LOW" if agent else sev, rule, i, msg + (" (in a DaemonSet)" if agent else ""), fix)
        image = unpinned_k8s_image(line)
        if image:
            ctx.add(
                "LOW",
                "K8S-UNPINNED",
                i,
                f"Image '{image}' has no tag or uses latest: a redeploy can pull different code",
                "Pin a version tag or digest",
            )


@file_check(
    "terraform",
    {"TF-IAM-WILDCARD", "TF-IMDSV1", "TF-OPEN-INGRESS", "TF-PUBLIC-BUCKET", "TF-PUBLIC-DB", "TF-UNENCRYPTED"},
)
def check_terraform(ctx: FileContext) -> None:
    """Terraform (1.0.7, MEDIUM or lower until measured): admin/database ports open to the internet, public buckets
    and databases, storage encryption turned off."""
    src = ctx.src
    code = re.sub(r"(?m)(?:#|//).*$", "", src)  # comments; a '#' inside a string is rare in these attributes
    tf_aws_ingress(ctx, code)
    tf_gcp_firewall(ctx, code)
    tf_azure_nsg(ctx, code)
    tf_lines(ctx, code)
    tf_gcs_public(ctx, code)
    for line in iam_wildcard_lines(code):
        ctx.add(
            "MEDIUM",
            "TF-IAM-WILDCARD",
            line,
            "IAM policy allows every action on every resource: whoever gets this role or key is admin of the account",
            "List the actions and resources it needs",
        )


def tf_aws_ingress(ctx: FileContext, code: str) -> None:
    rules = (
        hcl_blocks(code, r"(?m)^[ \t]*ingress\s*")
        + [
            (ln, b)
            for ln, b in hcl_blocks(code, r'resource\s+"aws_security_group_rule"\s+"[^"]*"\s*')
            if re.search(r'\btype\s*=\s*"ingress"', b)
        ]
        + hcl_blocks(code, r'resource\s+"aws_vpc_security_group_ingress_rule"\s+"[^"]*"\s*')
    )
    for ln, body in rules:
        exposed = aws_exposed(body)
        if exposed:
            ctx.add(
                "MEDIUM",
                "TF-OPEN-INGRESS",
                ln,
                f"Ingress from the whole internet to {exposed}",
                "Restrict the CIDR to known ranges, or reach it through a bastion/VPN",
            )


def tf_gcp_firewall(ctx: FileContext, code: str) -> None:
    for ln, body in hcl_blocks(code, r'resource\s+"google_compute_firewall"\s+"[^"]*"\s*'):
        if re.search(r'\bdirection\s*=\s*"EGRESS"', body) or not re.search(
            r'source_ranges\s*=\s*\[[^\]]{0,1000}"0\.0\.0\.0/0"', body
        ):
            continue
        exposed = gcp_exposed(body)
        if exposed:
            ctx.add(
                "MEDIUM",
                "TF-OPEN-INGRESS",
                ln,
                f"Firewall allows the whole internet to {exposed}",
                "Restrict source_ranges to known ranges, or use IAP / a bastion",
            )


def tf_azure_nsg(ctx: FileContext, code: str) -> None:
    nsg = hcl_blocks(code, r"(?m)^[ \t]*security_rule\s*") + hcl_blocks(
        code, r'resource\s+"azurerm_network_security_rule"\s+"[^"]*"\s*'
    )
    for ln, body in nsg:
        if not (
            re.search(r'\bdirection\s*=\s*"Inbound"', body)
            and re.search(r'\baccess\s*=\s*"Allow"', body)
            and re.search(r'\bsource_address_prefix\s*=\s*"(?:\*|0\.0\.0\.0/0|Internet|Any)"', body)
        ):
            continue
        one = re.search(r'\bdestination_port_range\s*=\s*"([^"]+)"', body)
        many = re.search(r"\bdestination_port_ranges\s*=\s*\[([^\]]{0,1000})\]", body)
        exposed = exposed_ports([one.group(1)] if one else re.findall(r'"([^"]+)"', many.group(1)) if many else [])
        if exposed:
            ctx.add(
                "MEDIUM",
                "TF-OPEN-INGRESS",
                ln,
                f"Network security rule allows the whole internet to {exposed}",
                "Restrict source_address_prefix, or use Bastion / a VPN",
            )


def tf_lines(ctx: FileContext, code: str) -> None:
    for i, line in enumerate(code.splitlines(), 1):
        for rx, sev, rule, msg, fix in TF_LINE_RULES:
            m = re.search(rx, line)
            if m:
                ctx.add(sev, rule, i, msg.format(*m.groups()), fix.format(*m.groups()))


def tf_gcs_public(ctx: FileContext, code: str) -> None:
    for ln, body in hcl_blocks(
        code,
        r'resource\s+"google_storage_(?:bucket|default_object|object)_(?:iam_\w+|access_control)"\s+"[^"]*"\s*',
    ):
        if re.search(r'"all(?:Authenticated)?Users"', body):
            ctx.add(
                "MEDIUM",
                "TF-PUBLIC-BUCKET",
                ln,
                "Bucket access granted to allUsers/allAuthenticatedUsers: anyone on "
                "the internet (or with any Google account) can read it",
                "Grant named principals; serve public files via a CDN",
            )
