"""Passive checks for common HTTP security response headers."""

from dataclasses import asdict, dataclass
from typing import Mapping


@dataclass(frozen=True)
class CheckResult:
    name: str
    header: str
    status: str
    severity: str
    detail: str
    recommendation: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


HEADER_CHECKS = (
    {
        "header": "Strict-Transport-Security",
        "name": "HTTP Strict Transport Security",
        "severity": "MEDIUM",
        "recommendation": (
            "For HTTPS deployments, configure an appropriate HSTS max-age after "
            "confirming that all relevant subdomains support HTTPS."
        ),
    },
    {
        "header": "Content-Security-Policy",
        "name": "Content Security Policy",
        "severity": "MEDIUM",
        "recommendation": (
            "Define a Content-Security-Policy that matches the application's "
            "resources; begin with report-only mode when testing a new policy."
        ),
    },
    {
        "header": "X-Content-Type-Options",
        "name": "MIME Sniffing Protection",
        "severity": "LOW",
        "recommendation": "Set X-Content-Type-Options to nosniff.",
    },
    {
        "header": "Referrer-Policy",
        "name": "Referrer Policy",
        "severity": "LOW",
        "recommendation": (
            "Set a Referrer-Policy that balances privacy and the application's "
            "legitimate referrer requirements."
        ),
    },
    {
        "header": "Permissions-Policy",
        "name": "Permissions Policy",
        "severity": "INFO",
        "recommendation": (
            "Restrict browser features such as camera, microphone, and geolocation "
            "to the origins that need them."
        ),
    },
)


def inspect_headers(headers: Mapping[str, str], is_https: bool) -> list[CheckResult]:
    """Assess selected response headers without making network requests."""
    normalized = {key.lower(): value.strip() for key, value in headers.items()}
    results: list[CheckResult] = []

    for spec in HEADER_CHECKS:
        header = spec["header"]
        value = normalized.get(header.lower(), "")
        status = "PASS"
        detail = f"Header present: {value[:180]}"

        if header == "Strict-Transport-Security" and not is_https:
            status = "SKIP"
            detail = "HSTS is only meaningful when delivered over HTTPS."
        elif not value:
            status = "REVIEW"
            detail = "Header was not present in the response."
        elif header == "X-Content-Type-Options" and value.lower() != "nosniff":
            status = "REVIEW"
            detail = f"Unexpected value: {value[:180]}"
        elif header == "Strict-Transport-Security":
            directives = {
                part.strip().lower()
                for part in value.split(";")
                if part.strip()
            }
            max_age = next(
                (part for part in directives if part.startswith("max-age=")),
                None,
            )
            try:
                valid_max_age = max_age is not None and int(max_age.split("=", 1)[1]) > 0
            except ValueError:
                valid_max_age = False
            if not valid_max_age:
                status = "REVIEW"
                detail = "HSTS is present but max-age is missing or not a positive integer."

        results.append(
            CheckResult(
                name=spec["name"],
                header=header,
                status=status,
                severity=spec["severity"],
                detail=detail,
                recommendation=spec["recommendation"],
            )
        )

    return results
