
from modules.ioc_validator import (
    validate_ip,
    identify_hash,
    validate_domain,
    validate_url
)


def test_valid_ip():
    assert validate_ip("192.168.1.10") is True


def test_invalid_ip():
    assert validate_ip("999.999.999.999") is False


def test_md5_identification():
    assert identify_hash("d41d8cd98f00b204e9800998ecf8427e") == "MD5"


def test_sha1_identification():
    assert identify_hash("da39a3ee5e6b4b0d3255bfef95601890afd80709") == "SHA1"


def test_sha256_identification():
    value = (
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855"
    )
    assert identify_hash(value) == "SHA256"


def test_valid_domain():
    assert validate_domain("google.com") is True


def test_invalid_domain():
    assert validate_domain("invalid_domain") is False


def test_valid_url():
    assert validate_url("https://example.com") is True


def test_invalid_url():
    assert validate_url("invalid-url") is False
