"""Route paths: normalized, matched against frontend calls, keyed for the API contract."""

import re


def norm_path(path: str) -> str:
    path = path.split("?")[0].split("#")[0]
    path = re.sub(r"\$\{[^}]{0,200}\}", "{}", path)
    path = re.sub(r"\{[^}]{0,200}\}", "{}", path)
    path = re.sub(r"<[^>]{0,200}>", "{}", path)
    path = re.sub(r"(?<=/):\w+", "{}", path)
    return "/" + "/".join(s for s in path.split("/") if s)


def route_match(a: str, b: str) -> bool:
    sa, sb = a.strip("/").split("/"), b.strip("/").split("/")
    if len(sa) != len(sb) or not all(x == y or x == "{}" or y == "{}" for x, y in zip(sa, sb, strict=False)):
        return False
    # /hints/{} is not /{}/export: wildcards that only meet the other side's literals match anything
    return any(x == y != "{}" for x, y in zip(sa, sb, strict=False)) or not ({"{}"} < set(sa) and {"{}"} < set(sb))


def nseg(path: str) -> int:
    return path.strip("/").count("/") + 1  # same segment count route_match compares


def api_key(path: str) -> str:
    """Path minus a leading /api, /api/vN or /vN: frontends usually hide that prefix in a base URL.
    Known limit: /v1/x and /v2/x compare equal."""
    return re.sub(r"^/(?:api(?:/v\d+)?|v\d+)(?=/|$)", "", path) or "/"
