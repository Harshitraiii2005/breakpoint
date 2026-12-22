"""HTTP for the live probe, OSV and the AI review: stdlib urllib, with retries."""

import time
import urllib.error
import urllib.request

Response = tuple[int | None, dict[str, str], str, float]  # status (None: no answer), headers, body, seconds


def http(
    method: str,
    url: str,
    body: str | bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 8,
    limit: int | None = 30000,
    retries: int = 0,
) -> Response:
    """(status|None, headers, body text, seconds). Retries 429/5xx/connection errors with backoff; never timeouts."""
    data = body.encode() if isinstance(body, str) else body
    t = time.monotonic()
    attempt = -1
    while True:  # retries + 1 attempts; the last one always returns
        attempt += 1
        req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return (
                    r.status,
                    {k.lower(): v for k, v in r.headers.items()},
                    r.read(limit).decode("utf-8", "replace"),
                    time.monotonic() - t,
                )
        except urllib.error.HTTPError as e:
            if attempt < retries and (e.code == 429 or e.code >= 500):
                ra = e.headers.get("retry-after", "")
                time.sleep(min(float(ra) if ra.replace(".", "", 1).isdigit() else 2**attempt, 30))
                continue
            return (
                e.code,
                {k.lower(): v for k, v in e.headers.items()},
                (e.read() if limit is None else e.read(limit)).decode("utf-8", "replace"),
                time.monotonic() - t,
            )
        except Exception as e:  # every network failure becomes a result, not a crash
            if attempt < retries and not isinstance(e, TimeoutError):
                time.sleep(2**attempt)
                continue
            return None, {}, str(e), time.monotonic() - t
