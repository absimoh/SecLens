from seclens.checks import CheckResult
from seclens.report import to_html, to_json, to_text


def sample_results():
    return [
        CheckResult(
            name="Content Security Policy",
            header="Content-Security-Policy",
            status="REVIEW",
            severity="MEDIUM",
            detail="Header missing",
            recommendation="Configure a suitable CSP.",
        )
    ]


def test_json_report_contains_summary():
    report = to_json("https://example.com", 200, sample_results())
    assert '"REVIEW": 1' in report
    assert '"http_status": 200' in report


def test_text_report_contains_target_and_recommendation():
    report = to_text("https://example.com", 200, sample_results())
    assert "https://example.com" in report
    assert "Configure a suitable CSP." in report


def test_html_report_escapes_untrusted_values():
    report = to_html("https://example.com/?q=<script>", 200, sample_results())
    assert "&lt;script&gt;" in report
    assert "<script>" not in report
