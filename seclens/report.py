"""Text, JSON, and HTML report rendering."""

from datetime import datetime, timezone
from html import escape
import json

from .checks import CheckResult


def _summary(results: list[CheckResult]) -> dict[str, int]:
    return {
        status: sum(item.status == status for item in results)
        for status in ("PASS", "REVIEW", "SKIP")
    }


def to_json(url: str, status_code: int, results: list[CheckResult]) -> str:
    payload = {
        "tool": "SecLens",
        "version": "0.2.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": url,
        "http_status": status_code,
        "summary": _summary(results),
        "checks": [item.as_dict() for item in results],
        "scope": "single HTTP response; passive header inspection only",
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def to_text(url: str, status_code: int, results: list[CheckResult]) -> str:
    summary = _summary(results)
    lines = [
        "SecLens - Passive Web Security Review",
        "=" * 44,
        f"Target: {url}",
        f"HTTP status: {status_code}",
        "",
        f"Summary: {summary['PASS']} PASS | {summary['REVIEW']} REVIEW | {summary['SKIP']} SKIP",
        "",
        "Findings",
        "-" * 44,
    ]
    for item in results:
        lines.append(
            f"[{item.status:6}] [{item.severity:6}] {item.name} ({item.header})"
        )
        lines.append(f"         {item.detail}")
        if item.status == "REVIEW":
            lines.append(f"         Recommendation: {item.recommendation}")
    lines += [
        "",
        "Scope: one HTTP response only. No crawling, port scanning, or exploitation.",
        "Note: header presence does not prove that a value is secure.",
    ]
    return "\n".join(lines)


def to_html(url: str, status_code: int, results: list[CheckResult]) -> str:
    summary = _summary(results)
    rows = []
    for item in results:
        rows.append(
            "<tr>"
            f"<td>{escape(item.name)}</td>"
            f"<td><code>{escape(item.header)}</code></td>"
            f"<td><span class='status {escape(item.status.lower())}'>{escape(item.status)}</span></td>"
            f"<td>{escape(item.severity)}</td>"
            f"<td>{escape(item.detail)}</td>"
            f"<td>{escape(item.recommendation)}</td>"
            "</tr>"
        )

    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecLens Security Review</title>
<style>
:root{color-scheme:dark;--bg:#08111d;--panel:#101d2b;--text:#e8f0f7;--muted:#9aabba;--accent:#27d7a1;--line:#243647}
*{box-sizing:border-box}body{margin:0;padding:36px 18px;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,Segoe UI,sans-serif}
main{max-width:1100px;margin:auto}.top{border:1px solid var(--line);background:linear-gradient(135deg,#102334,#0c191e);padding:28px;border-radius:18px}
h1{margin:0;color:var(--accent);font-size:30px}.muted{color:var(--muted)}.target{overflow-wrap:anywhere}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}.card{background:var(--panel);border:1px solid var(--line);padding:14px 18px;border-radius:12px;min-width:120px}
.card strong{display:block;font-size:25px}.review{color:#ffc66d}.pass{color:#47dfaa}.skip{color:#9aabba}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:14px}
table{border-collapse:collapse;width:100%;min-width:850px;background:var(--panel)}th,td{text-align:left;vertical-align:top;padding:13px;border-bottom:1px solid var(--line)}
th{color:var(--accent);background:#142536}code{overflow-wrap:anywhere}.status{font-weight:700}.status.pass{color:#47dfaa}.status.review{color:#ffc66d}.status.skip{color:#9aabba}
footer{margin-top:18px;color:var(--muted);font-size:13px}
</style>
</head>
<body><main>
<section class="top"><h1>SecLens</h1><div class="muted">Passive Web Security Review</div>
<p class="target"><strong>Target:</strong> """ + escape(url) + """</p>
<p><strong>HTTP status:</strong> """ + str(status_code) + """</p></section>
<section class="cards">
<div class="card pass"><span>PASS</span><strong>""" + str(summary["PASS"]) + """</strong></div>
<div class="card review"><span>REVIEW</span><strong>""" + str(summary["REVIEW"]) + """</strong></div>
<div class="card skip"><span>SKIP</span><strong>""" + str(summary["SKIP"]) + """</strong></div>
</section>
<h2>Findings</h2><div class="table-wrap"><table>
<thead><tr><th>Check</th><th>Header</th><th>Status</th><th>Severity</th><th>Detail</th><th>Recommendation</th></tr></thead>
<tbody>""" + "".join(rows) + """</tbody></table></div>
<footer>One HTTP response only. No crawling, port scanning, or exploitation. Header presence does not prove that a value is secure.</footer>
</main></body></html>"""
