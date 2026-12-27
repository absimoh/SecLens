import json

from seclens.report import to_json
from seclens.checks import inspect_headers


def test_json_report_exposes_normalizable_check_fields():
    payload = json.loads(to_json("https://example.test", 200, inspect_headers({}, True)))
    assert payload["tool"] == "SecLens"
    assert isinstance(payload["checks"], list)
    check = payload["checks"][0]
    assert {"name", "header", "status", "severity", "detail", "recommendation"} <= set(check)
