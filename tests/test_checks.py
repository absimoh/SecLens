from seclens.checks import inspect_headers


def test_all_present_headers_are_pass():
    results = inspect_headers(
        {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
        },
        is_https=True,
    )
    assert all(item.status == "PASS" for item in results)


def test_missing_headers_need_review_on_https():
    results = inspect_headers({}, is_https=True)
    assert sum(item.status == "REVIEW" for item in results) == 5


def test_hsts_is_skipped_for_http():
    results = inspect_headers({}, is_https=False)
    assert results[0].status == "SKIP"


def test_invalid_hsts_max_age_needs_review():
    results = inspect_headers({"Strict-Transport-Security": "max-age=abc"}, True)
    assert results[0].status == "REVIEW"


def test_wrong_nosniff_value_needs_review():
    results = inspect_headers({"X-Content-Type-Options": "sniff"}, True)
    assert results[2].status == "REVIEW"


def test_header_lookup_is_case_insensitive():
    results = inspect_headers({"content-security-policy": "default-src 'self'"}, True)
    assert results[1].status == "PASS"
