import pytest

from seclens.http import TargetError, validate_url, fetch_headers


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


def test_invalid_port_rejected():
    with pytest.raises(TargetError):
        validate_url("https://example.com:99999")


@pytest.mark.parametrize("timeout", [0, -1, 61])
def test_timeout_bounds(timeout):
    with pytest.raises(TargetError):
        fetch_headers("https://example.com", timeout=timeout)
