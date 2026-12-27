import pytest

from seclens.http import TargetError, validate_url


@pytest.mark.parametrize("url", ["https://example.com", "http://localhost:8000"])
def test_valid_urls(url):
    assert validate_url(url) == url


@pytest.mark.parametrize(
    "url",
    ["example.com", "ftp://example.com", "", "https:///missing-host"],
)
def test_invalid_urls(url):
    with pytest.raises(TargetError):
        validate_url(url)


def test_embedded_credentials_rejected():
    with pytest.raises(TargetError):
        validate_url("https://user:pass@example.com")
