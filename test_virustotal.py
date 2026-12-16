
from modules.virustotal_client import VirusTotalClient


def test_virustotal_client_initialization():
    client = VirusTotalClient()
    assert client is not None


def test_virustotal_ip_report():
    client = VirusTotalClient()

    result = client.get_report("ip", "8.8.8.8")

    assert isinstance(result, dict)
    assert "error" not in result
    assert "data" in result

    attributes = result["data"].get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})

    assert isinstance(stats, dict)
    assert "malicious" in stats
