
from modules.ioc_extractor import extract_iocs


def test_extract_iocs():
    sample_text = """
    Suspicious IP: 192.168.1.10
    Invalid IP: 999.999.999.999

    Domain: malware-example.com
    URL: https://suspicious-site.com/login

    MD5: d41d8cd98f00b204e9800998ecf8427e
    SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709
    SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    """

    results = extract_iocs(sample_text)

    assert "192.168.1.10" in results["ips"]
    assert "malware-example.com" in results["domains"]
    assert "https://suspicious-site.com/login" in results["urls"]
    assert "d41d8cd98f00b204e9800998ecf8427e" in results["hashes"]
