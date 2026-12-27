from seclens.checks import inspect_headers


def test_present_headers_are_pass():
    results = inspect_headers(
        {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
        },
        is_https=True,
    )
    assert all(item.status == "PASS" for item in results)


def test_missing_headers_need_review():
    results = inspect_headers({}, is_https=True)
    assert sum(item.status == "REVIEW" for item in results) == 5


def test_hsts_is_skipped_for_http():
    results = inspect_headers({}, is_https=False)
    assert results[0].status == "SKIP"
