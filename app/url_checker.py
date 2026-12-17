from __future__ import annotations

import ipaddress
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urljoin, urlparse

try:
    import httpx
except ImportError:  # pragma: no cover - optional dependency fallback
    httpx = None

ALLOWED_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
MAX_BODY_PREVIEW_CHARS = 1500
MAX_HEADERS_SNIPPET = 12
MAX_REDIRECTS = 3

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
}
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain")


class UnsafeURLError(ValueError):
    """Raised when a URL fails syntax or SSRF safety validation."""


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is private, loopback, link-local, multicast, or reserved."""
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_url(raw_url: str) -> str:
    """Validate URL format, http/https scheme, and block localhost or private/internal IPs."""
    url = raw_url.strip()
    if not url:
        raise UnsafeURLError("URL cannot be empty.")

    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise UnsafeURLError("Only http:// and https:// URLs are allowed.")
    if not parsed.netloc or not parsed.hostname:
        raise UnsafeURLError("Malformed URL: missing hostname.")
    if parsed.username or parsed.password:
        raise UnsafeURLError("Credentials in URLs are not allowed.")

    hostname = parsed.hostname.strip().lower().rstrip(".")
    if hostname in _BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        raise UnsafeURLError("Blocked URL: localhost and internal hostnames are not allowed.")

    # Direct IP literal check
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_disallowed_ip(literal_ip):
            raise UnsafeURLError("Blocked URL: private, loopback, or internal IP addresses are not allowed.")
        return url

    # Resolve hostname and verify none of its addresses are private/internal
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        # Let the caller surface DNS failure as a diagnostic result unless it's clearly blocked above.
        return url

    for family_info in addr_info:
        sockaddr = family_info[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0].split("%")[0]
        try:
            resolved_ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_disallowed_ip(resolved_ip):
            raise UnsafeURLError("Blocked URL: hostname resolves to a private or internal IP address.")

    return url


def _extract_headers_snippet(headers_items: list[tuple[str, str]]) -> dict[str, str]:
    """Keep a concise, readable header snippet prioritizing diagnostic headers."""
    priority = (
        "content-type",
        "server",
        "cache-control",
        "retry-after",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-request-id",
        "cf-ray",
        "location",
        "date",
    )
    normalized = {k.lower(): v for k, v in headers_items}
    snippet: dict[str, str] = {}
    for key in priority:
        if key in normalized:
            snippet[key] = normalized[key]
    for k, v in headers_items:
        lower_k = k.lower()
        if lower_k not in snippet:
            snippet[lower_k] = v
        if len(snippet) >= MAX_HEADERS_SNIPPET:
            break
    return snippet


def _truncate_body(raw_bytes: bytes) -> str:
    """Decode response bytes safely and truncate to MAX_BODY_PREVIEW_CHARS."""
    if not raw_bytes:
        return ""
    text = raw_bytes[: MAX_BODY_PREVIEW_CHARS * 4].decode("utf-8", errors="replace").strip()
    if len(text) > MAX_BODY_PREVIEW_CHARS:
        return text[:MAX_BODY_PREVIEW_CHARS] + "\n... [truncated]"
    return text


def _diagnose_status(
    status_code: int | None,
    headers: dict[str, str],
    error_kind: str | None = None,
    error_detail: str = "",
) -> dict[str, Any]:
    """Map HTTP status or network error into severity, root cause, what_happened, and fix_steps."""
    if error_kind == "timeout":
        return {
            "healthy": False,
            "severity": "critical",
            "root_cause": "Request Timeout Exceeded",
            "what_happened": (
                f"The target API did not finish responding within the configured timeout window ({error_detail})."
            ),
            "fix_steps": [
                "Inspect server/upstream latency and slow database or external API calls on the target route.",
                "Increase proxy/client read timeouts slightly above p99 latency if the endpoint is legitimately slow.",
                "Move long-running work to an asynchronous background job and return 202 Accepted.",
            ],
        }

    if error_kind == "dns_or_connection":
        return {
            "healthy": False,
            "severity": "critical",
            "root_cause": "DNS / Connection / TLS Failure",
            "what_happened": (
                f"Could not establish a network or TLS connection to the target API ({error_detail})."
            ),
            "fix_steps": [
                "Verify the domain spelling, DNS A/AAAA/CNAME records, and target port.",
                "Confirm the remote server is running and reachable over public HTTPS/HTTP.",
                "Check TLS certificate validity, expiration, and intermediate certificate chain.",
            ],
        }

    assert status_code is not None

    if 200 <= status_code < 300:
        return {
            "healthy": True,
            "severity": "healthy",
            "root_cause": f"Endpoint Healthy (HTTP {status_code})",
            "what_happened": (
                f"The API responded cleanly with HTTP {status_code}, indicating the route is reachable and processing requests."
            ),
            "fix_steps": [
                "Monitor p95/p99 latency over time to catch gradual regressions early.",
                "Validate the response schema and cache headers match client expectations.",
            ],
        }

    if 300 <= status_code < 400:
        location = headers.get("location", "another URL")
        return {
            "healthy": False,
            "severity": "medium",
            "root_cause": f"HTTP Redirect (HTTP {status_code})",
            "what_happened": f"The endpoint returned a redirect response pointing to {location}.",
            "fix_steps": [
                "Update callers to request the canonical destination URL directly if redirects are unintended.",
                "Ensure there is no HTTP-to-HTTPS or trailing-slash redirect loop.",
            ],
        }

    if status_code in (401, 403):
        return {
            "healthy": False,
            "severity": "high",
            "root_cause": f"Authentication or Permission Denied (HTTP {status_code})",
            "what_happened": (
                f"The server rejected the request with HTTP {status_code} because credentials were missing, invalid, or lacked permission."
            ),
            "fix_steps": [
                "Check whether the endpoint requires an API key, Bearer token, or specific auth header.",
                "Verify token expiration, signing key, and RBAC scopes/permissions.",
                "Ensure public health/status routes do not accidentally sit behind auth middleware.",
            ],
        }

    if status_code == 404:
        return {
            "healthy": False,
            "severity": "high",
            "root_cause": "Endpoint Not Found (HTTP 404)",
            "what_happened": (
                "The target host is reachable, but the requested path or resource does not exist on the server."
            ),
            "fix_steps": [
                "Verify the API base path, version prefix (e.g., /api/v1), and trailing slash rules.",
                "Confirm the HTTP method (GET vs. POST) matches the route definition.",
                "Check recent deployments or reverse-proxy path rewrite rules.",
            ],
        }

    if status_code == 429:
        retry_after = headers.get("retry-after")
        retry_note = f" Retry-After header: {retry_after}." if retry_after else ""
        return {
            "healthy": False,
            "severity": "high",
            "root_cause": "Rate Limit Exceeded (HTTP 429)",
            "what_happened": (
                f"The API throttled this request because the caller or IP exceeded its rate/burst quota.{retry_note}"
            ),
            "fix_steps": [
                "Honor the Retry-After header and implement exponential backoff with jitter.",
                "Cache frequent read requests to cut duplicate calls.",
                "Request a higher quota or authenticate with a dedicated API key if hitting shared IP limits.",
            ],
        }

    if 400 <= status_code < 500:
        return {
            "healthy": False,
            "severity": "medium",
            "root_cause": f"Client / Request Error (HTTP {status_code})",
            "what_happened": (
                f"The API rejected the request with HTTP {status_code} due to an invalid method, parameter, or payload."
            ),
            "fix_steps": [
                "Check required query parameters, headers (Content-Type), and HTTP method.",
                "Inspect the response body preview for field-level validation error details.",
            ],
        }

    if status_code == 500:
        return {
            "healthy": False,
            "severity": "critical",
            "root_cause": "Internal Server Error (HTTP 500)",
            "what_happened": (
                "The server crashed or threw an unhandled exception while processing the request."
            ),
            "fix_steps": [
                "Inspect backend application logs and stack traces for the exact timestamp of this check.",
                "Check database connection pool health and unhandled null/schema edge cases.",
                "Verify recent releases or environment variable changes on the server.",
            ],
        }

    if status_code in (502, 503, 504):
        return {
            "healthy": False,
            "severity": "critical",
            "root_cause": f"Upstream / Gateway / Availability Error (HTTP {status_code})",
            "what_happened": (
                f"The edge proxy or API gateway failed to get a timely, healthy response from the backend service (HTTP {status_code})."
            ),
            "fix_steps": [
                "Check upstream service health, container restarts, and readiness probes.",
                "Review proxy read timeouts and upstream dependency latency.",
                "Add circuit breakers and bounded retries for transient upstream outages.",
            ],
        }

    return {
        "healthy": False,
        "severity": "critical",
        "root_cause": f"Unexpected Server Failure (HTTP {status_code})",
        "what_happened": f"The endpoint returned a server-side failure status (HTTP {status_code}).",
        "fix_steps": [
            "Check server error logs and upstream dependencies.",
            "Verify gateway/load-balancer health checks.",
        ],
    }


def _send_with_httpx(url: str, method: str, timeout_sec: float) -> tuple[int, dict[str, str], str]:
    """Perform HTTP check with httpx, validating any redirect hops against SSRF rules."""
    current_url = url
    headers_req = {"User-Agent": "API-Log-Root-Cause-Checker/1.0"}
    with httpx.Client(follow_redirects=False, timeout=timeout_sec) as client:
        for _ in range(MAX_REDIRECTS + 1):
            resp = client.request(method, current_url, headers=headers_req)
            if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                next_url = urljoin(current_url, resp.headers["location"])
                validate_public_url(next_url)
                current_url = next_url
                continue
            snippet = _extract_headers_snippet(list(resp.headers.items()))
            preview = _truncate_body(resp.content)
            return resp.status_code, snippet, preview
        snippet = _extract_headers_snippet(list(resp.headers.items()))
        return resp.status_code, snippet, _truncate_body(resp.content)


class _NoAutoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable urllib automatic redirects so each hop can be SSRF-validated."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _send_with_urllib(url: str, method: str, timeout_sec: float) -> tuple[int, dict[str, str], str]:
    """Fallback HTTP check using Python standard library urllib with validated redirects."""
    opener = urllib.request.build_opener(_NoAutoRedirectHandler())
    current_url = url
    ssl_ctx = ssl.create_default_context()
    https_handler = urllib.request.HTTPSHandler(context=ssl_ctx)
    opener = urllib.request.build_opener(_NoAutoRedirectHandler(), https_handler)

    for _ in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(
            current_url,
            method=method,
            headers={"User-Agent": "API-Log-Root-Cause-Checker/1.0"},
        )
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                status_code = resp.getcode()
                raw_body = resp.read(MAX_BODY_PREVIEW_CHARS * 4 + 1)
                snippet = _extract_headers_snippet(list(resp.headers.items()))
                return status_code, snippet, _truncate_body(raw_body)
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308) and exc.headers.get("Location"):
                next_url = urljoin(current_url, exc.headers["Location"])
                validate_public_url(next_url)
                current_url = next_url
                continue
            raw_body = exc.read(MAX_BODY_PREVIEW_CHARS * 4 + 1)
            snippet = _extract_headers_snippet(list(exc.headers.items())) if exc.headers else {}
            return exc.code, snippet, _truncate_body(raw_body)

    return 302, {}, ""


def check_live_url(raw_url: str, method: str = "GET", timeout_sec: float = 8.0) -> dict[str, Any]:
    """Validate and probe a live HTTP/HTTPS endpoint in memory, returning diagnostics and fixes."""
    clean_method = method.strip().upper() or "GET"
    if clean_method not in ALLOWED_METHODS:
        raise UnsafeURLError(f"Unsupported HTTP method '{clean_method}'. Allowed: {', '.join(sorted(ALLOWED_METHODS))}.")

    if timeout_sec < 1 or timeout_sec > 15:
        raise UnsafeURLError("timeout_sec must be between 1 and 15 seconds.")

    safe_url = validate_public_url(raw_url)
    start = time.perf_counter()

    try:
        if httpx is not None:
            status_code, headers_snippet, body_preview = _send_with_httpx(safe_url, clean_method, timeout_sec)
        else:
            status_code, headers_snippet, body_preview = _send_with_urllib(safe_url, clean_method, timeout_sec)

        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        diagnosis = _diagnose_status(status_code, headers_snippet)
        return {
            "url": safe_url,
            "method": clean_method,
            "timeout_sec": timeout_sec,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "headers": headers_snippet,
            "body_preview": body_preview,
            "error": None,
            **diagnosis,
        }
    except UnsafeURLError:
        raise
    except Exception as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        is_timeout = isinstance(exc, (TimeoutError, socket.timeout)) or (
            httpx is not None and isinstance(exc, httpx.TimeoutException)
        )
        if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, (TimeoutError, socket.timeout)):
            is_timeout = True

        error_kind = "timeout" if is_timeout else "dns_or_connection"
        error_detail = f"{timeout_sec}s" if is_timeout else str(exc)
        diagnosis = _diagnose_status(None, {}, error_kind=error_kind, error_detail=error_detail)
        return {
            "url": safe_url,
            "method": clean_method,
            "timeout_sec": timeout_sec,
            "status_code": None,
            "latency_ms": latency_ms,
            "headers": {},
            "body_preview": "",
            "error": str(exc),
            **diagnosis,
        }
