"""Live probing (--url): security headers, CORS, leaks and exposed files on the running app, then each route with a
plain request (and with --fuzz, malformed bodies). Read-only unless --fuzz."""

import json
import re

from breakpoint.core.model import Rule
from breakpoint.rules.base import ScanBase

RULES_PROBE = {
    "BREAKPOINT-PROBE-CAPPED": Rule(
        "INFO",
        None,
        "The live probe stopped at its route limit.",
        "Probe the remaining routes in a second run, or raise the limit.",
    ),
    "DYN-500": Rule(
        "HIGH",
        755,
        "Live probe: a route answers 500 to a plain request.",
        "Handle the error and return a proper status.",
    ),
    "DYN-500-INPUT": Rule(
        "HIGH", 20, "Live probe: a route answers 500 to unexpected input.", "Validate input and return a 4xx."
    ),
    "DYN-CORS-REFLECT": Rule(
        "CRITICAL", 942, "Live probe: CORS reflects any Origin with credentials allowed.", "Allow exact origins only."
    ),
    "DYN-CORS-STAR-CREDS": Rule(
        "HIGH", 942, "Live probe: CORS wildcard together with credentials.", "Allow exact origins only."
    ),
    "DYN-ERROR-LEAK": Rule(
        "HIGH",
        209,
        "Live probe: an error response leaks internals (stack, query, paths).",
        "Return a generic error; log the details server-side.",
    ),
    "DYN-EXPOSED": Rule(
        "CRITICAL",
        538,
        "Live probe: a sensitive path (.env, .git, debug or status pages) is publicly readable.",
        "Block the path at the server or remove the file from the web root.",
    ),
    "DYN-HANG": Rule(
        "MEDIUM",
        400,
        "Live probe: a request hangs or the connection drops.",
        "Add timeouts and handle the failing input.",
    ),
    "DYN-HEADER": Rule(
        "LOW", 693, "Live probe: a security header is missing.", "Set the header in the server or framework config."
    ),
    "DYN-HSTS": Rule(
        "MEDIUM", 319, "Live probe: an HTTPS site without Strict-Transport-Security.", "Send Strict-Transport-Security."
    ),
    "DYN-OPEN-ADMIN": Rule(
        "HIGH",
        306,
        "Live probe: an admin path answers 200 to an anonymous request.",
        "Require authentication on admin routes.",
    ),
    "DYN-SLOW": Rule(
        "LOW", 400, "Live probe: a route is slow to answer.", "Profile the route; add caching or pagination."
    ),
    "DYN-TRACE-LEAK": Rule(
        "HIGH", 209, "Live probe: a stack trace in an error page.", "Turn off debug and add a generic error handler."
    ),
    "DYN-UNREACHABLE": Rule(
        "HIGH", None, "Live probe: the target URL could not be reached.", "Start the app, then re-run with --url."
    ),
    "DYN-VERSION-LEAK": Rule(
        "INFO", 200, "Live probe: the server discloses its stack or version.", "Remove the version headers."
    ),
}

SECURITY_HEADERS = (
    ("x-content-type-options", "MIME sniffing"),
    ("x-frame-options", "clickjacking (or use CSP frame-ancestors)"),
    ("content-security-policy", "XSS mitigation"),
)
EXPOSED_PATHS = (
    ("/.env", "CRITICAL"),
    ("/.git/config", "CRITICAL"),
    ("/actuator/env", "HIGH"),
    ("/server-status", "MEDIUM"),
    ("/debug", "MEDIUM"),
    ("/phpinfo.php", "MEDIUM"),
)
BAD_BODIES = (
    ("empty body", "{}"),
    ("malformed JSON", "{bad json"),
    ("wrong types", '{"id": [], "name": {}, "email": 12345}'),
    ("oversized field", '{"name": "' + "A" * 200000 + '"}'),
)
TRACE_PAGE = re.compile(r"Traceback \(most recent|\bat \S{1,300} \([^\n]{0,300}:\d{1,9}:\d{1,9}\)|stack trace", re.I)
MAX_ROUTES = 150


class ProbeChecks(ScanBase):
    def probe(self, base: str, fuzz: bool = False) -> None:
        base = base.rstrip("/")
        self.phase(f"live probing {base}" + (" (+ write fuzzing)" if fuzz else " (read-only)"))
        st, h, body, _ = self.settings.http("GET", base + "/")
        if st is None:
            self.add(
                "HIGH",
                "DYN-UNREACHABLE",
                None,
                0,
                f"Target {base} unreachable: {body}",
                "Start the app, then re-run with --url",
            )
            return
        self.probe_headers(base, h)
        self.probe_cors(base)
        self.probe_leaks(base)
        routes = self.probe_routes(base, fuzz)
        self.stats["probed"] = len(routes)
        for method, path in routes:
            url, label = base + re.sub(r"\{[^}]{0,200}\}", "1", path), f"{method} {path}"
            if method == "GET":
                self.probe_get(url, path, label)
            else:
                self.probe_write(method, url, label)

    def probe_headers(self, base: str, h: dict[str, str]) -> None:
        """Security headers on the home page, HSTS on HTTPS, and a server that names its version."""
        for hdr, why in SECURITY_HEADERS:
            if hdr not in h:
                self.add("LOW", "DYN-HEADER", None, 0, f"Missing {hdr}: {why}")
        if base.startswith("https") and "strict-transport-security" not in h:
            self.add("MEDIUM", "DYN-HSTS", None, 0, "Missing Strict-Transport-Security on HTTPS")
        if re.search(r"\d\.\d", h.get("server", "")) or "x-powered-by" in h:
            self.add(
                "INFO",
                "DYN-VERSION-LEAK",
                None,
                0,
                f"Server discloses stack/version ({h.get('server') or h.get('x-powered-by')})",
            )

    def probe_cors(self, base: str) -> None:
        """A request from a foreign Origin: reflected, or a wildcard, with credentials allowed."""
        _, h, _, _ = self.settings.http("GET", base + "/", headers={"Origin": "https://evil.example"})
        acao, acac = h.get("access-control-allow-origin", ""), h.get("access-control-allow-credentials", "")
        if acao == "https://evil.example" and acac.lower() == "true":
            self.add(
                "CRITICAL",
                "DYN-CORS-REFLECT",
                None,
                0,
                "CORS reflects arbitrary Origin with credentials: any site can act as the user",
                "Whitelist origins",
            )
        elif acao == "*" and acac.lower() == "true":
            self.add("HIGH", "DYN-CORS-STAR-CREDS", None, 0, "CORS wildcard with credentials")

    def probe_leaks(self, base: str) -> None:
        """A stack trace on the 404 page, and secrets or debug pages served at well-known paths."""
        st, _, b404, _ = self.settings.http("GET", base + "/__breakpoint_404__")
        if st is not None and TRACE_PAGE.search(b404):
            self.add(
                "HIGH",
                "DYN-TRACE-LEAK",
                None,
                0,
                "Stack trace leaked on a 404/error page",
                "Disable debug, add a generic error handler",
            )
        for path, sev in EXPOSED_PATHS:
            st, _, b, _ = self.settings.http("GET", base + path)
            if st == 200 and b.strip() and not b.lstrip().lower().startswith(("<!doctype html", "<html")):
                self.add(sev, "DYN-EXPOSED", None, 0, f"{path} is publicly readable")

    def probe_routes(self, base: str, fuzz: bool) -> list[tuple[str, str]]:
        """The app's own OpenAPI paths, else the routes found in the code; GET only unless fuzzing; at most 150."""
        routes: list[tuple[str, str]] = []
        st, _, spec, _ = self.settings.http("GET", base + "/openapi.json")
        if st == 200:
            try:
                for pth, ops in json.loads(spec).get("paths", {}).items():
                    routes += [(me.upper(), pth) for me in ops if me.upper() in ("GET", "POST", "PUT", "PATCH")]
            except ValueError:
                pass
        if not routes:
            routes = [("GET" if r.method == "ANY" else r.method, r.path) for r in self.routes if r.method != "DELETE"]
        routes = sorted({r for r in routes if fuzz or r[0] == "GET"})  # writes only with --fuzz
        if len(routes) > MAX_ROUTES:
            self.add(
                "INFO", "BREAKPOINT-PROBE-CAPPED", None, 0, f"Probed the first {MAX_ROUTES} of {len(routes)} endpoints"
            )
            routes = routes[:MAX_ROUTES]
        return routes

    def probe_get(self, url: str, path: str, label: str) -> None:
        st, _, b, dt = self.settings.http("GET", url)
        if st is not None and st >= 500:
            self.add("HIGH", "DYN-500", None, 0, f"{label} returns {st} on a plain request")
        if st == 200 and re.search(r"(?i)admin|internal|debug", path):
            self.add("HIGH", "DYN-OPEN-ADMIN", None, 0, f"{label} answers 200 to an anonymous request", "Require auth")
        if st is not None and re.search(r"Traceback \(most recent|SQLSTATE|syntax error at or near", b):
            self.add("HIGH", "DYN-ERROR-LEAK", None, 0, f"{label} leaks internals in its response")
        if dt > 2.0:
            self.add("LOW", "DYN-SLOW", None, 0, f"{label} took {dt:.1f}s")

    def probe_write(self, method: str, url: str, label: str) -> None:
        """--fuzz: malformed JSON bodies; a dropped connection, a 5xx, or internals in the answer."""
        for tag, payload in BAD_BODIES:
            st, _, b, _ = self.settings.http(method, url, payload, {"Content-Type": "application/json"})
            if st is None and tag != "oversized field":
                self.add("MEDIUM", "DYN-HANG", None, 0, f"{label} dropped/hung on {tag}")
            elif st is not None and st >= 500:
                self.add(
                    "HIGH",
                    "DYN-500-INPUT",
                    None,
                    0,
                    f"{label} returns {st} on {tag}: input validation missing",
                    "Validate and return 4xx",
                )
            if st is not None and re.search(r"Traceback \(most recent|SQLSTATE", b):
                self.add("HIGH", "DYN-ERROR-LEAK", None, 0, f"{label} leaks internals on {tag}")
