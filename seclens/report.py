"""Text and JSON report rendering."""

import json
from dataclasses import asdict

from .checks import CheckResult


def to_json(url: str, status_code: int, results: list[CheckResult]) -> str:
    payload = {
        "target": url,
        "http_status": status_code,
        "checks": [asdict(item) for item in results],
        "scope": "single HTTP response; passive header inspection only",
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def to_text(url: str, status_code: int, results: list[CheckResult]) -> str:
    lines = [
        "SecLens - Passive Web Security Review",
        "=" * 42,
        f"Target: {url}",
        f"HTTP status: {status_code}",
        "",
        "Findings",
        "-" * 42,
    ]
    for item in results:
        lines.append(f"[{item.status:6}] {item.name}: {item.detail}")
        if item.status == "REVIEW":
            lines.append(f"         Recommendation: {item.recommendation}")
    lines += [
        "",
        "Scope: one HTTP response only. This is informational, not a penetration test.",
    ]
    return "\n".join(lines)
