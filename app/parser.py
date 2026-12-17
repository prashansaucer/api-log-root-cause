from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

# Regexes for structured key=value / key:value and common HTTP access log patterns
_KV_STATUS_RE = re.compile(r"(?:^|\s)status\s*[=:]\s*(\d{3})\b", re.IGNORECASE)
_HTTP_STATUS_RE = re.compile(r'(?:HTTP/\d(?:\.\d)?["\']?\s+|"\s+)([1-5]\d{2})(?:\s|$)')
_KV_ENDPOINT_RE = re.compile(
    r'(?:^|\s)(?:endpoint|path|route|uri|url)\s*[=:]\s*["\']?([^\s"\']+)["\']?',
    re.IGNORECASE,
)
_HTTP_METHOD_PATH_RE = re.compile(
    r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s\"']*)"
)
_KV_LATENCY_RE = re.compile(
    r"(?:^|\s)(?:latency_ms|duration_ms|response_time_ms|latency|duration)\s*[=:]\s*(\d+(?:\.\d+)?)\s*(?:ms)?\b",
    re.IGNORECASE,
)
_BARE_LATENCY_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s*ms\b", re.IGNORECASE)
_KV_MSG_QUOTED_RE = re.compile(
    r'(?:^|\s)(?:msg|message|error|err|detail)\s*[=:]\s*(?:"([^"]*)"|\'([^\']*)\')',
    re.IGNORECASE,
)
_KV_MSG_UNQUOTED_RE = re.compile(
    r"(?:^|\s)(?:msg|message|error|err|detail)\s*[=:]\s*(\S+)",
    re.IGNORECASE,
)

MAX_FAILING_LINES = 500


@dataclass(frozen=True)
class RootCauseRule:
    """Rule mapping failure status codes and message keywords to root cause details."""

    key: str
    title: str
    what_happened: str
    fix_steps: tuple[str, ...]
    statuses: tuple[int, ...]
    keywords: tuple[str, ...]


_ROOT_CAUSE_RULES: tuple[RootCauseRule, ...] = (
    RootCauseRule(
        key="upstream_gateway_timeout",
        title="Upstream Gateway Timeout",
        what_happened=(
            "Your API gateway or reverse proxy waited for an upstream microservice or third-party "
            "provider to respond, hit its read timeout, and aborted the request with HTTP 502/504."
        ),
        fix_steps=(
            "Audit slow downstream dependencies and set explicit upstream connect/read timeouts slightly above p99 latency.",
            "Wrap idempotent upstream calls in bounded retries with exponential backoff and jitter.",
            "Add a circuit breaker so a degraded dependency fails fast instead of piling up worker threads.",
            "Offload non-critical or slow work (e.g., webhooks, heavy exports) to an async queue.",
        ),
        statuses=(502, 504),
        keywords=("timeout", "timed out", "deadline", "gateway timeout"),
    ),
    RootCauseRule(
        key="upstream_connection_refused",
        title="Upstream Service Unreachable / Connection Refused",
        what_happened=(
            "The proxy could not establish a TCP connection to the upstream backend—usually because "
            "the target service crashed, is restarting, or is unreachable on the configured port/DNS."
        ),
        fix_steps=(
            "Check upstream container/pod health, crash loops, and readiness probes.",
            "Verify service discovery, DNS resolution, and target port configuration.",
            "Confirm firewall, VPC, or security group rules permit traffic between proxy and upstream.",
            "Configure graceful shutdown (SIGTERM draining) so in-flight requests finish during deploys.",
        ),
        statuses=(502, 503),
        keywords=("connection refused", "unreachable", "bad gateway", "reset by peer", "eof"),
    ),
    RootCauseRule(
        key="db_pool_exhausted",
        title="Database Connection Pool Exhausted",
        what_happened=(
            "Application workers ran out of available database connections, causing new requests to "
            "wait until pool acquisition timed out and fail with HTTP 500/503."
        ),
        fix_steps=(
            "Inspect long-running or unindexed SQL queries that hold connections open under load.",
            "Ensure every DB session/transaction is released in a finally/context-manager block even on exceptions.",
            "Introduce or tune a connection pooler (e.g., PgBouncer) and align app pool_size with DB max_connections.",
            "Cache hot read-only queries in Redis/memory to cut database connection demand.",
        ),
        statuses=(500, 503),
        keywords=("pool exhausted", "max_connections", "too many connections", "database", "pg connection", "deadlock"),
    ),
    RootCauseRule(
        key="unhandled_runtime_exception",
        title="Unhandled Application Exception / Null Reference",
        what_happened=(
            "Application code hit an unexpected runtime error (such as accessing a field on a null/missing "
            "object) without catching it, returning a generic HTTP 500 error."
        ),
        fix_steps=(
            "Add defensive null checks and strict request/response schema validation (e.g., Pydantic).",
            "Inspect the full application stack trace for the failing endpoint to locate the exact line.",
            "Return structured 4xx validation errors for malformed client inputs instead of crashing.",
            "Add a regression unit test covering missing or null payload fields.",
        ),
        statuses=(500,),
        keywords=("null", "none", "typeerror", "keyerror", "attributeerror", "exception", "panic", "traceback"),
    ),
    RootCauseRule(
        key="rate_limit_exceeded",
        title="Client or API Rate Limit Exceeded",
        what_happened=(
            "A client, IP address, or API key exceeded the configured request-per-second or burst quota, "
            "so the API throttled excess calls with HTTP 429."
        ),
        fix_steps=(
            "Include Retry-After and X-RateLimit-Remaining headers in 429 responses.",
            "Update callers to honor Retry-After and use exponential backoff with jitter.",
            "Cache repetitive read/search responses at the CDN or application layer to reduce burst volume.",
            "Review per-IP vs. per-API-key rate limits to ensure shared NATs or legitimate traffic aren't blocked.",
        ),
        statuses=(429,),
        keywords=("rate limit", "too many", "quota", "throttle", "burst"),
    ),
    RootCauseRule(
        key="auth_failure",
        title="Authentication or Authorization Failure",
        what_happened=(
            "Requests were rejected because credentials, API keys, or JWT tokens were missing, "
            "expired, invalid, or lacked permission for the requested resource."
        ),
        fix_steps=(
            "Verify token expiration handling and automated client token-refresh flows.",
            "Check signing keys/JWKS rotation and clock skew between auth issuer and API servers.",
            "Audit RBAC/scope rules for the failing endpoints to confirm legitimate users have access.",
        ),
        statuses=(401, 403),
        keywords=("unauthorized", "forbidden", "token", "auth", "permission", "signature"),
    ),
    RootCauseRule(
        key="client_bad_request",
        title="Invalid Request Payload or Missing Resource",
        what_happened=(
            "Callers sent malformed JSON, missing required fields, or requested an unknown route/ID, "
            "triggering HTTP 4xx client errors."
        ),
        fix_steps=(
            "Validate payload types and required parameters on the client before sending.",
            "Return clear field-level validation error messages from the API.",
            "Check API version/path spelling if endpoints are returning 404 Not Found.",
        ),
        statuses=(400, 404, 422),
        keywords=(),
    ),
)


def _parse_json_line(line: str) -> dict[str, Any] | None:
    """Attempt to parse a JSON-formatted log line into normalized fields."""
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    status_raw = data.get("status") or data.get("status_code") or data.get("code")
    status = int(status_raw) if status_raw is not None and str(status_raw).isdigit() else None

    endpoint = str(
        data.get("endpoint")
        or data.get("path")
        or data.get("route")
        or data.get("url")
        or "unknown"
    )

    latency_raw = (
        data.get("latency_ms")
        if data.get("latency_ms") is not None
        else data.get("duration_ms")
    )
    latency_ms = float(latency_raw) if isinstance(latency_raw, (int, float)) else None

    msg = str(
        data.get("msg")
        or data.get("message")
        or data.get("error")
        or data.get("detail")
        or ""
    ).strip()

    return {
        "status": status,
        "endpoint": endpoint,
        "latency_ms": latency_ms,
        "msg": msg,
    }


def _parse_text_line(line: str) -> dict[str, Any]:
    """Parse key=value or standard text API log lines for status, endpoint, latency_ms, and msg."""
    status: int | None = None
    status_match = _KV_STATUS_RE.search(line) or _HTTP_STATUS_RE.search(line)
    if status_match:
        status = int(status_match.group(1))

    endpoint = "unknown"
    endpoint_match = _KV_ENDPOINT_RE.search(line) or _HTTP_METHOD_PATH_RE.search(line)
    if endpoint_match:
        endpoint = endpoint_match.group(1)

    latency_ms: float | None = None
    latency_match = _KV_LATENCY_RE.search(line) or _BARE_LATENCY_RE.search(line)
    if latency_match:
        latency_ms = float(latency_match.group(1))

    msg = ""
    quoted_msg_match = _KV_MSG_QUOTED_RE.search(line)
    if quoted_msg_match:
        msg = (quoted_msg_match.group(1) or quoted_msg_match.group(2) or "").strip()
    else:
        unquoted_msg_match = _KV_MSG_UNQUOTED_RE.search(line)
        if unquoted_msg_match:
            msg = unquoted_msg_match.group(1).strip()

    return {
        "status": status,
        "endpoint": endpoint,
        "latency_ms": latency_ms,
        "msg": msg,
    }


def _parse_log_line(line: str) -> dict[str, Any]:
    """Parse a single non-empty log line from JSON or text format."""
    parsed_json = _parse_json_line(line)
    if parsed_json is not None:
        return parsed_json
    return _parse_text_line(line)


def _classify_root_cause(status: int, msg: str) -> tuple[str, str, str, list[str]]:
    """Map a failed request's status and message to (key, title, what_happened, fix_steps)."""
    lowered = msg.lower()

    for rule in _ROOT_CAUSE_RULES:
        if status in rule.statuses and rule.keywords and any(kw in lowered for kw in rule.keywords):
            return rule.key, rule.title, rule.what_happened, list(rule.fix_steps)

    for rule in _ROOT_CAUSE_RULES:
        if rule.keywords and any(kw in lowered for kw in rule.keywords):
            return rule.key, rule.title, rule.what_happened, list(rule.fix_steps)

    if status == 502:
        return (
            "generic_502",
            "Bad Gateway from Upstream Dependency",
            "The reverse proxy received an invalid or broken response from an upstream backend service.",
            [
                "Inspect upstream service health and recent deployment logs.",
                "Verify TLS handshake, keep-alive timeouts, and proxy buffer settings.",
                "Add retries with backoff for safe/idempotent requests.",
            ],
        )
    if status == 429:
        return (
            "rate_limit_exceeded",
            "Client or API Rate Limit Exceeded",
            "Too many requests arrived in a short window, triggering API rate-limit protection.",
            [
                "Return Retry-After headers so clients know when to back off.",
                "Add caching for repeated queries and exponential backoff on callers.",
                "Review burst/sustained quota thresholds per API key or IP.",
            ],
        )
    if status >= 500:
        return (
            f"generic_{status}",
            f"Server Error (HTTP {status})",
            f"The server encountered an internal failure (HTTP {status}) while processing the request.",
            [
                "Check application error logs and stack traces around the failure timestamp.",
                "Verify downstream dependencies (DB, cache, external APIs) are healthy.",
                "Add structured error logging and alerting on 5xx spikes.",
            ],
        )
    return (
        f"generic_{status}",
        f"Client / Request Failure (HTTP {status})",
        f"The request could not be fulfilled due to a client-side issue (HTTP {status}).",
        [
            "Inspect request parameters, headers, and payload schema.",
            "Confirm endpoint URL and authentication credentials are valid.",
        ],
    )


def analyze_logs(raw_log_text: str) -> dict[str, Any]:
    """Analyze raw API log lines and return metrics, failing endpoints, root causes, and failing lines."""
    raw_lines = [line.strip() for line in raw_log_text.splitlines() if line.strip()]

    total_lines = len(raw_lines)
    failure_count = 0
    latencies: list[float] = []
    status_counter: Counter[str] = Counter()
    endpoint_failures: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"endpoint": "", "failures": 0, "statuses": Counter()}
    )
    cause_groups: dict[str, dict[str, Any]] = {}
    failing_lines: list[dict[str, Any]] = []

    for idx, line in enumerate(raw_lines, start=1):
        entry = _parse_log_line(line)
        status = entry["status"]
        endpoint = entry["endpoint"]
        latency_ms = entry["latency_ms"]
        msg = entry["msg"]

        if latency_ms is not None:
            latencies.append(latency_ms)

        if status is not None:
            status_counter[str(status)] += 1

        if status is not None and status >= 400:
            failure_count += 1

            if len(failing_lines) < MAX_FAILING_LINES:
                failing_lines.append(
                    {
                        "line_number": idx,
                        "status": status,
                        "endpoint": endpoint,
                        "latency_ms": latency_ms,
                        "msg": msg,
                        "raw": line,
                    }
                )

            ep_bucket = endpoint_failures[endpoint]
            ep_bucket["endpoint"] = endpoint
            ep_bucket["failures"] += 1
            ep_bucket["statuses"][str(status)] += 1

            cause_key, title, what_happened, fix_steps = _classify_root_cause(status, msg)
            if cause_key not in cause_groups:
                cause_groups[cause_key] = {
                    "root_cause": title,
                    "what_happened": what_happened,
                    "fix_steps": fix_steps,
                    "probable_fix": " ".join(fix_steps),
                    "count": 0,
                    "statuses": set(),
                    "endpoints": set(),
                    "sample_messages": [],
                }
            group = cause_groups[cause_key]
            group["count"] += 1
            group["statuses"].add(status)
            group["endpoints"].add(endpoint)
            if msg and msg not in group["sample_messages"] and len(group["sample_messages"]) < 3:
                group["sample_messages"].append(msg)

    error_rate_percent = round((failure_count / total_lines) * 100, 2) if total_lines > 0 else 0.0
    avg_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0

    top_failing_endpoints = [
        {
            "endpoint": bucket["endpoint"],
            "failures": bucket["failures"],
            "statuses": dict(sorted(bucket["statuses"].items())),
        }
        for bucket in sorted(
            endpoint_failures.values(),
            key=lambda item: (-item["failures"], item["endpoint"]),
        )
    ]

    status_breakdown = dict(sorted(status_counter.items(), key=lambda item: int(item[0])))

    root_causes = [
        {
            "root_cause": group["root_cause"],
            "what_happened": group["what_happened"],
            "fix_steps": group["fix_steps"],
            "probable_fix": group["probable_fix"],
            "count": group["count"],
            "statuses": sorted(group["statuses"]),
            "endpoints": sorted(group["endpoints"]),
            "sample_messages": group["sample_messages"],
        }
        for group in sorted(
            cause_groups.values(),
            key=lambda item: (-item["count"], item["root_cause"]),
        )
    ]

    return {
        "total_lines": total_lines,
        "failure_count": failure_count,
        "error_rate_percent": error_rate_percent,
        "avg_latency_ms": avg_latency_ms,
        "top_failing_endpoints": top_failing_endpoints,
        "status_breakdown": status_breakdown,
        "root_causes": root_causes,
        "failing_lines": failing_lines,
    }
