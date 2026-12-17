"""The 12 mutators. Each finds candidate sites in a checked-out repo and says how to break one line.

A site is (file, line, new_text). new_text replaces that one line; if it holds a newline, lines are inserted
there. Every mutation is a single-line edit so the result is easy to inspect and revert with git.
Test, fixture, example and generated files are never mutated: the point is production code.
"""
import re

SKIP = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|fixtures?|examples?|mocks?|vendor|node_modules|dist|build|gen|generated|locales?|i18n|\.devcontainer)(/|$)"
                  r"|\.(test|spec|stories|d)\.\w+$|_test\.go$|(^|/)test_[^/]*\.py$|\.pb(\.gw)?\.go$|\.min\.js$", re.I)
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
BACKEND_PATH = re.compile(r"(^|/)(server|backend|api|routes?|controllers?|handlers?|middlewares?)(/|$)|-backend/|pages/api/|app/api/", re.I)
COMMENT = re.compile(r"^\s*(#|//|\*|/\*)")


def candidates(root, files, name):
    out = []
    for f in files:
        if SKIP.search(f):
            continue
        try:
            lines = (root / f).read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError):
            continue
        for i, line in enumerate(lines):
            if COMMENT.match(line) or len(line) > 300:  # comments and minified bundles
                continue
            new = MUTATORS[name](f, line, lines, i)
            if new is not None and new != line:
                out.append((f, i + 1, new))
    return out


# 1. remove an await
def remove_await(f, line, lines, i):
    if f.endswith((".py",) + JS) and re.search(r"\bawait\s+[\w.(]", line):
        return re.sub(r"\bawait\s+", "", line, count=1)


# 2. change a frontend HTTP method
SWAP = {"GET": "POST", "POST": "PUT", "PUT": "POST", "PATCH": "PUT", "DELETE": "GET"}


def frontend_method(f, line, lines, i):
    if not f.endswith(JS) or BACKEND_PATH.search(f):
        return None
    m = re.search(r"\bmethod\s*:\s*([\"'])(GET|POST|PUT|PATCH|DELETE)\1", line, re.I)
    if m:
        new = SWAP[m.group(2).upper()]
        return line[:m.start(2)] + (new if m.group(2).isupper() else new.lower()) + line[m.end(2):]
    m = re.search(r"\b(axios|api\w*|http\w*|client|request|restApi|instance|\$fetch|ky)\.(get|post|put|patch|delete)\(\s*[`'\"]", line, re.I)
    if m:
        return line[:m.start(2)] + SWAP[m.group(2).upper()].lower() + line[m.end(2):]


# 3. rename a backend route
ROUTE_RES = [
    re.compile(r"\b(?:app|router|\w*[Rr]outer|api|r|g|e|v\d)\.(?:get|post|put|patch|delete|GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\(\s*([`'\"])(/[^`'\"]*)\1"),
    re.compile(r"@\w+\.(?:get|post|put|patch|delete|api_route)\(\s*([\"'])(/[^\"']*)\1"),
    re.compile(r"\bweb\.Router\(\s*(\")(/[^\"]*)\""),
    re.compile(r"@(?:Get|Post|Put|Patch|Delete)\(\s*(')([^']+)'\s*\)"),
]


def rename_route(f, line, lines, i):
    if not (f.endswith((".py", ".go")) or (f.endswith(JS) and BACKEND_PATH.search(f))):
        return None
    for rx in ROUTE_RES:
        m = rx.search(line)
        if m:
            break
    else:  # Express route whose path sits alone on the line after app.post(
        m = re.match(r"\s*([`'\"])(/[^`'\"]*)\1\s*,", line)
        if not (m and i and re.search(r"\.(get|post|put|patch|delete)\(\s*$", lines[i - 1])):
            return None
    path = m.group(2)
    new = path[:-1] + "-renamed/" if path.endswith("/") and len(path) > 1 else path + "-renamed"
    return line[:m.start(2)] + new + line[m.end(2):]


# 4. delete auth
PASS_JS = "((req, res, next) => next())"


def delete_auth(f, line, lines, i):
    if f.endswith(".py"):
        m = re.search(r",?\s*dependencies\s*=\s*\[[^\]]*(require|auth|user|admin|perm|Depends)[^\]]*\]", line, re.I)
        if m and re.search(r"@\w+\.(get|post|put|patch|delete|api_route)\(|APIRouter\(", line):
            return line[:m.start()] + line[m.end():]
        if re.search(r"Depends\(\s*\w*(current_user|admin|auth|login|token|verify)\w*\s*\)", line, re.I):
            return re.sub(r"Depends\(\s*\w*(current_user|admin|auth|login|token|verify)\w*\s*\)", "Depends(lambda: None)", line, count=1, flags=re.I)
    elif f.endswith(JS):
        if re.match(r"\s*@UseGuards\([^)]*(Auth|Admin|Jwt|JWT|Role|Member|Owner)", line):
            return ""
        if re.search(r"\b(app|router|\w*[Rr]outer|api)\.(get|post|put|patch|delete|use)\(", line):
            m = re.search(r"\b(validatedRequest|validApiKey|requireAuth\w*|isAuthenticated|ensureAuth\w*|authenticate\w*|auth\w*Middleware|verifyToken|requireLogin)\b", line)
            if m:
                return line[:m.start()] + PASS_JS + line[m.end():]
    elif f.endswith(".go"):
        if re.search(r"\.Use\([^)]*(auth|Auth|jwt|JWT|session|Session)[^)]*\)", line):
            return ""
        m = re.search(r"\b(\w*[Aa]uth\w*Middleware|[Rr]equire\w*[Aa]uth\w*|[Aa]uthRequired)\b,\s*", line)
        if m and re.search(r"\.(GET|POST|PUT|PATCH|DELETE|Handle\w*)\(", line):
            return line[:m.start()] + line[m.end():]


# 5. parameterized query -> f-string / concatenation
def param_to_fstring(f, line, lines, i):
    if f.endswith(".py"):
        m = re.search(r"\.execute\(\s*(text\()?([\"'])((?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^\"']*)\2\)?\s*,\s*([\[{(].*[\]})])\s*\)", line, re.I)
        if m and re.search(r":\w+|%s|\?", m.group(3)):
            sql = re.sub(r":(\w+)", r"{\1}", m.group(3))
            sql = re.sub(r"%s|\?", "{" + _first_name(m.group(4)) + "}", sql)
            return line[:m.start()] + f'.execute({"text(" if m.group(1) else ""}f"{sql}"{")" if m.group(1) else ""})' + line[m.end():]
    elif f.endswith(JS):
        m = re.search(r"\.(query|execute|raw|run|all|get|prepare)\(\s*([`'\"])((?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^`'\"]*)\2\s*,\s*\[([^\]]+)\]\s*\)", line, re.I)
        if m and re.search(r"\$\d|\?", m.group(3)):
            args = [a.strip() for a in m.group(4).split(",")]
            k = iter(range(len(args)))
            sql = re.sub(r"\$(\d+)|\?", lambda x: "${" + args[min(int(x.group(1)) - 1 if x.group(1) else next(k), len(args) - 1)] + "}", m.group(3))
            return line[:m.start()] + f".{m.group(1)}(`{sql}`)" + line[m.end():]
    elif f.endswith(".go"):
        m = re.search(r"\.(Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Raw|Where)\(\s*(ctx,\s*)?\"([^\"]*(?:\?|\$\d)[^\"]*)\"\s*,\s*([\w.]+)", line)
        if m:
            sql = re.sub(r"\?|\$\d", '\'" + ' + m.group(4) + ' + "\'', m.group(3), count=1)
            return line[:m.start()] + f'.{m.group(1)}({m.group(2) or ""}"{sql}")' + line[line.index(")", m.end()) + 1:] if ")" in line[m.end():] else None


def _first_name(params):
    m = re.search(r"[\w.]+", params.strip("[]{}()"))
    return m.group(0) if m else "value"


# 6. drop a timeout
def drop_timeout(f, line, lines, i):
    if f.endswith(".py") and re.search(r"\b(requests|httpx|session|client|aiohttp)\.", line, re.I):
        new = re.sub(r",\s*timeout\s*=\s*[^,)]+", "", line, count=1)
    elif f.endswith(JS):
        new = re.sub(r"\btimeout\s*:\s*[^,}]+,?\s*|\bsignal\s*:\s*AbortSignal\.timeout\([^)]*\),?\s*", "", line, count=1)
    elif f.endswith(".go") and re.search(r"http\.Client\{", line):
        new = re.sub(r"Timeout\s*:\s*[^,}]+,?\s*", "", line, count=1)
    else:
        return None
    return new


# 7. add a bare except
def bare_except(f, line, lines, i):
    if f.endswith(".py"):
        m = re.match(r"(\s*)except\s+(\([^)]*\)|[\w.]+)(\s+as\s+\w+)?\s*:(.*)$", line)
        if m:
            return f"{m.group(1)}except:{m.group(4)}"


# 8. set DEBUG=True
def debug_true(f, line, lines, i):
    m = re.search(r"\b(DEBUG|debug|Debug)(\s*[:=]\s*|\s*:\s*bool\s*=\s*)(False|false|0|\"false\"|'false'|\"0\")(?=\W|$)", line)
    if m:
        val = {"False": "True", "false": "true", "0": "1", '"false"': '"true"', "'false'": "'true'", '"0"': '"1"'}[m.group(3)]
        return line[:m.start(3)] + val + line[m.end(3):]
    if "gin.ReleaseMode" in line:
        return line.replace("gin.ReleaseMode", "gin.DebugMode")


# 9. unpin a dependency
def unpin_dependency(f, line, lines, i):
    name = f.rsplit("/", 1)[-1]
    if name == "package.json":
        m = re.match(r'(\s*"[@\w./-]+"\s*:\s*")([~^]?\d[^"]*)(",?\s*)$', line)
        if m and any(re.search(r'"(dependencies|devDependencies|peerDependencies)"\s*:', l) for l in lines[:i]):
            return m.group(1) + "*" + m.group(3)
    elif re.match(r"requirements[^/]*\.txt$", name):
        m = re.match(r"(\s*[A-Za-z0-9_.\[\]-]+)\s*(==|~=|>=|<=)\s*[^\s;#]+(.*)$", line)
        if m:
            return m.group(1) + m.group(3)
    elif name == "pyproject.toml":
        m = re.match(r'(\s*")([A-Za-z0-9_.\[\]-]+)\s*(==|~=|>=)[^"]*(",?\s*)$', line)
        if m:
            return m.group(1) + m.group(2) + m.group(4)


# 10. delete USER from a Dockerfile
def delete_user(f, line, lines, i):
    if re.search(r"(^|/)Dockerfile[^/]*$", f) and re.match(r"\s*USER\s+(?!root\b|0\b)\S", line):  # removing USER root changes nothing
        return ""


# 11. expose a DB port in compose
DB_PORTS = {"postgres": 5432, "mysql": 3306, "mariadb": 3306, "redis": 6379, "valkey": 6379, "mongo": 27017, "clickhouse": 8123, "memcached": 11211}


def expose_db_port(f, line, lines, i):
    if not re.search(r"(^|/)(docker-)?compose[^/]*\.ya?ml$", f):
        return None
    m = re.match(r"(\s*)image\s*:\s*[\"']?([^\s\"']+)", line)
    if not m:
        return None
    port = next((p for k, p in DB_PORTS.items() if k in m.group(2).lower()), None)
    indent = m.group(1)
    block = []  # the rest of this service: lines indented at least as deep as image:
    for l in lines[i + 1:]:
        if l.strip() and len(l) - len(l.lstrip()) < len(indent):
            break
        block.append(l)
    if port and not any(re.match(rf"{indent}ports\s*:", l) for l in block):
        return f"{line}\n{indent}ports:\n{indent}  - \"{port}:{port}\""


# 12. allow_origins=["*"] with credentials
def cors_wildcard(f, line, lines, i):
    text = "\n".join(lines)
    if f.endswith(".py") and re.search(r"\ballow_origins\s*=", line):
        new = re.sub(r"allow_origins\s*=\s*[^,)]+", 'allow_origins=["*"]', line, count=1)
        if "allow_credentials" not in text:
            new = new.replace('allow_origins=["*"]', 'allow_origins=["*"], allow_credentials=True', 1)
        return new
    if f.endswith(JS) and re.search(r"\bcors\(\s*[^)]*\)", line):
        return re.sub(r"\bcors\(\s*[^)]*\)", 'cors({ origin: "*", credentials: true })', line, count=1)
    if f.endswith(JS) and re.search(r"const\s+app\s*=\s*express\(\)\s*;?\s*$", line):
        return line + '\napp.use(require("cors")({ origin: "*", credentials: true }));'
    if f.endswith(JS) and re.search(r"[\"']Access-Control-Allow-Origin[\"']\s*[:,]\s*[\"'](?!\*[\"'])[^\"']*[\"']", line):
        return re.sub(r"([\"']Access-Control-Allow-Origin[\"']\s*[:,]\s*)[\"'][^\"']*[\"']", r'\1"*"', line, count=1)
    if f.endswith(".go") and re.search(r"\bAllowOrigins\s*:", line):
        return re.sub(r"AllowOrigins\s*:\s*[^,}]+", 'AllowOrigins: []string{"*"}, AllowCredentials: true', line, count=1)


# 13. render text as HTML (1.1.2, holdout 5: no earlier mutator plants an XSS)
def text_to_html(f, line, lines, i):
    m = re.search(r"\.(textContent|innerText)\s*=(?!=)\s*(.+?);?\s*$", line) if f.endswith(JS) else None
    if m and re.search(r"[A-Za-z_$]", re.sub(r"'[^']*'|\"[^\"]*\"|`[^`$]*`|\b(?:null|undefined|true|false)\b", "", m.group(2))):
        return line[:m.start(1)] + "innerHTML" + line[m.end(1):]       # only when the value isn't a plain literal


# 14. delete a login check on one route: a decorator above/below @x.route, or a middleware argument
GUARD = r"(?:\w+\.)*(?:login_\w+|\w*_login|\w*auth\w*|admins?_\w+|\w*[Aa]uth\w*|isAdmin\w*|requireAdmin\w*|protect|ensure\w+|jwt\w*)"


def delete_guard(f, line, lines, i):
    near = "\n".join(lines[max(0, i - 4):i] + lines[i + 1:i + 5])
    if f.endswith(".py"):
        if re.match(r"\s*@" + GUARD + r"(?:\(.*\))?\s*$", line) and re.search(r"@\w+\.(?:route|get|post|put|patch|delete)\(", near):
            return ""
    elif f.endswith(JS) and re.search(r"\b(?:app|router|\w*[Rr]outer)\.(?:post|put|patch|delete)\(\s*[`'\"]", line):
        m = re.search(r",\s*" + GUARD + r"(?:\([^()]*\))?(?=\s*,)", line)
        if m:
            return line[:m.start()] + line[m.end():]


MUTATORS = {
    "remove-await": remove_await, "frontend-method": frontend_method, "rename-route": rename_route,
    "delete-auth": delete_auth, "param-to-fstring": param_to_fstring, "drop-timeout": drop_timeout,
    "bare-except": bare_except, "debug-true": debug_true, "unpin-dependency": unpin_dependency,
    "delete-user": delete_user, "expose-db-port": expose_db_port, "cors-wildcard": cors_wildcard,
    "text-to-html": text_to_html, "delete-guard": delete_guard,
}
