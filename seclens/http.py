"""Bounded HTTP request helper for a single user-supplied URL."""

from urllib.parse import urlparse

import requests


class TargetError(ValueError):
    """Raised when a target URL is invalid or a request cannot be completed."""


def validate_url(url: str) -> str:
    candidate = url.strip()
    parsed = urlparse(candidate)

    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise TargetError("Enter a complete http:// or https:// URL.")

    if parsed.username or parsed.password:
        raise TargetError("URLs containing embedded credentials are not supported.")

    try:
        parsed.port
    except ValueError as exc:
        raise TargetError("The URL contains an invalid port.") from exc

    return candidate


def fetch_headers(
    url: str,
    timeout: float = 8.0,
) -> tuple[int, dict[str, str], str]:
    """Fetch one response without following redirects or downloading its body."""
    target = validate_url(url)
    if not 0.1 <= timeout <= 60:
        raise TargetError("Timeout must be between 0.1 and 60 seconds.")

    try:
        response = requests.get(
            target,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            headers={
                "User-Agent": "SecLens/0.2 (+passive-security-review)",
                "Accept": "*/*",
            },
        )
        try:
            return response.status_code, dict(response.headers), response.url
        finally:
            response.close()
    except requests.RequestException as exc:
        raise TargetError(
            f"Request failed ({exc.__class__.__name__}). Check the URL and connection."
        ) from exc
