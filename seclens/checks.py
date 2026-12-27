"""Passive checks for common HTTP security response headers."""

from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    detail: str
    recommendation: str


HEADER_CHECKS = (
    (
        "Strict-Transport-Security",
        "HSTS",
        "When the site is HTTPS, consider enabling HSTS with an appropriate max-age.",
    ),
    (
        "Content-Security-Policy",
        "CSP",
        "Define a Content-Security-Policy suited to the application's resources.",
    ),
    (
        "X-Content-Type-Options",
        "MIME sniffing protection",
        "Set X-Content-Type-Options: nosniff.",
    ),
    (
        "Referrer-Policy",
        "Referrer policy",
        "Set a Referrer-Policy appropriate for the application's privacy needs.",
    ),
    (
        "Permissions-Policy",
        "Browser feature policy",
        "Restrict browser features that the application does not need.",
    ),
)


def inspect_headers(headers: Mapping[str, str], is_https: bool) -> list[CheckResult]:
    """Assess response headers without making network requests."""
    normalized = {key.lower(): value for key, value in headers.items()}
    results: list[CheckResult] = []

    for header, label, recommendation in HEADER_CHECKS:
        value = normalized.get(header.lower())
        if header == "Strict-Transport-Security" and not is_https:
            results.append(
                CheckResult(label, "SKIP", "HSTS is only meaningful over HTTPS.", recommendation)
            )
        elif value:
            results.append(
                CheckResult(label, "PASS", f"Header present: {value[:180]}", recommendation)
            )
        else:
            results.append(
                CheckResult(label, "REVIEW", "Header was not present in the response.", recommendation)
            )

    return results
