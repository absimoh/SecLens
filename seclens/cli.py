"""Command-line interface."""

import argparse
from pathlib import Path
import sys

from . import __version__
from .checks import inspect_headers
from .http import TargetError, fetch_headers
from .report import to_html, to_json, to_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seclens",
        description=(
            "Passively review common HTTP security headers on a URL "
            "you are authorized to assess."
        ),
    )
    parser.add_argument("url", help="A complete http:// or https:// URL")
    parser.add_argument(
        "--format",
        choices=("text", "json", "html"),
        default="text",
        help="Report format (default: text)",
    )
    parser.add_argument("--json", action="store_true", help="Shortcut for --format json")
    parser.add_argument("--output", type=Path, help="Save the report to a file")
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Request timeout in seconds (0.1 to 60; default: 8)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        status_code, headers, response_url = fetch_headers(args.url, timeout=args.timeout)
        results = inspect_headers(
            headers,
            is_https=response_url.lower().startswith("https://"),
        )
        report_format = "json" if args.json else args.format
        renderers = {"text": to_text, "json": to_json, "html": to_html}
        report = renderers[report_format](response_url, status_code, results)

        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(report + "\n", encoding="utf-8")
            print(f"Report saved to: {args.output}")
        else:
            print(report)
        return 0
    except (TargetError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
