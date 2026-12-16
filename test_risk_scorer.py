
from modules.risk_scorer import (
    calculate_risk_score,
    classify_risk
)


def test_valid_ip_risk_score():
    score = calculate_risk_score("ip", True)
    assert score == 20


def test_valid_domain_risk_score():
    score = calculate_risk_score("domain", True)
    assert score == 20


def test_valid_url_risk_score():
    score = calculate_risk_score("url", True)
    assert score == 25


def test_valid_hash_risk_score():
    score = calculate_risk_score("hash", True)
    assert isinstance(score, (int, float))


def test_invalid_ip_risk_score():
    score = calculate_risk_score("ip", False)
    assert score == 10


def test_classify_high_risk():
    assert classify_risk(20) == "High"
