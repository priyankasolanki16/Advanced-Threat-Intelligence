
from modules.ioc_normalizer import (
    normalize_ip,
    normalize_domain,
    normalize_url,
    remove_duplicates
)


def test_normalize_ip():
    assert normalize_ip("192.168.1.10") == "192.168.1.10"


def test_normalize_domain():
    assert normalize_domain("  GOOGLE.COM.  ") == "google.com"


def test_normalize_url():
    result = normalize_url("HTTPS://Example.COM/login")
    assert result == "https://example.com/login"


def test_remove_duplicates():
    result = remove_duplicates(
        ["google.com", "google.com", "example.com"]
    )
    assert result == ["google.com", "example.com"]
